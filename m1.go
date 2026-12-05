package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type m1Policy struct {
	cfg    *Config
	enroll []expr.Any
	route  *netlink.Route // only set after successful exclusive creation
	rule   bool
	nft    *m1NFT
	active m1Topology
}

func (p *m1Policy) stop() error {
	if p.nft != nil {
		if err := p.nft.conn.CloseLasting(); err != nil {
			// Don't remove RPDB routes under live marking. Retry on the next
			// reconciliation (or report a failure during final shutdown).
			return fmt.Errorf("unpublishing M1 nft: %w", err)
		}
		p.nft = nil
	}
	c := *p.cfg.M1
	if p.rule {
		rules, err := m1ReadRules()
		if err != nil {
			return err
		}
		remove, err := m1RuleRemovable(c, rules)
		if err != nil {
			return err
		}
		if remove {
			if err := netlink.RuleDel(m1Rule(c)); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
				return err
			}
		}
		p.rule = false
	}
	if p.route != nil {
		routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: c.Table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		for _, route := range routes {
			if m1RouteEqual(route, *p.route) {
				if err := netlink.RouteDel(p.route); err != nil && !errors.Is(err, unix.ESRCH) {
					return err
				}
				break
			}
		}
		p.route = nil
	}
	return nil
}

func (p *m1Policy) check() (m1Topology, bool, error) {
	t, routes, topoErr := m1Observe(p.cfg)
	rules, err := m1ReadRules()
	if err != nil {
		return t, false, err
	}
	c := *p.cfg.M1
	rule, exceptions, err := m1Rules(c, rules, p.rule)
	if err != nil {
		return t, false, err
	}
	t.markExceptions = exceptions
	route, err := m1Table(c, routes, p.route)
	return t, rule && route, errors.Join(err, topoErr)
}

func (p *m1Policy) reconcile() (err error) {
	t, ready, err := p.check()
	if err != nil {
		return errors.Join(err, p.stop())
	}
	if p.nft != nil && ready && reflect.DeepEqual(t, p.active) {
		intact, err := p.nft.intact()
		if err != nil {
			return errors.Join(err, p.stop())
		}
		if intact {
			return nil
		}
	}
	if err := p.stop(); err != nil {
		return err
	}
	// Recheck after cleanup and before first mutation; do not adopt residue.
	t, _, err = p.check()
	if err != nil {
		return err
	}
	if err := m1NFTAvailable(); err != nil {
		return err
	}
	name, err := m1Nonce()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, p.stop())
		}
	}()
	c := *p.cfg.M1
	route := m1Route(c, t)
	if err = netlink.RouteAdd(route); err != nil {
		return fmt.Errorf("creating M1 route: %w", err)
	}
	p.route = route
	if err = netlink.RuleAdd(m1Rule(c)); err != nil {
		return fmt.Errorf("creating M1 RPDB rule: %w", err)
	}
	p.rule = true
	observed, ready, err := p.check()
	if err != nil {
		return err
	}
	if !ready || !reflect.DeepEqual(observed, t) {
		return fmt.Errorf("M1 topology or RPDB changed before publication")
	}
	nft, err := m1OwnedTable(m1NFTPrefix + name)
	if err != nil {
		return fmt.Errorf("creating socket-owned M1 nft table: %w", err)
	}
	p.nft = nft
	nft.render(c, t, p.enroll)
	if err = nft.conn.Flush(); err != nil {
		return fmt.Errorf("publishing M1 nft: %w", err)
	}
	p.active = t
	return nil
}

func m1Reload(old, next *Config) error {
	if next.Interface != old.Interface || !reflect.DeepEqual(next.M1, old.M1) || !reflect.DeepEqual(next.Apps, old.Apps) {
		return fmt.Errorf("M1 interface, mode, app list, and policy are immutable while running; restart required")
	}
	return nil
}

func runM1(ctx context.Context, configPath string, cfg *Config, logger *slog.Logger) (err error) {
	// Serialize M1 instances on this cgroup v2 mount without leaving a lock
	// file in cgroupfs. The legacy mode is not safe to run alongside M1.
	const root = "/sys/fs/cgroup"
	lock, err := os.Open(root)
	if err != nil {
		return err
	}
	defer lock.Close()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(lock.Fd()), &fs); err != nil {
		return err
	}
	if fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("M1 needs cgroup v2 at %s", root)
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("acquiring M1 cgroup lock: %w", err)
	}
	p := &m1Policy{cfg: cfg}
	if _, _, err := p.check(); err != nil {
		return err
	}
	if err := m1NFTAvailable(); err != nil {
		return err
	}
	nonce, err := m1Nonce()
	if err != nil {
		return err
	}
	group := filepath.Join(root, m1NFTPrefix+nonce)
	if err := os.Mkdir(group, 0755); err != nil {
		return err
	}
	info, err := os.Stat(group)
	if err != nil {
		return err
	}
	id := info.Sys().(*syscall.Stat_t).Ino
	sameGroup := func() bool {
		st, err := os.Stat(group)
		return err == nil && os.SameFile(info, st)
	}
	defer func() {
		err = errors.Join(err, p.stop())
		if sameGroup() {
			// Never move tasks to root. A populated cgroup stays inert after
			// cleanup; the operator can drain it and remove it.
			if e := unix.Rmdir(group); e != nil {
				logger.Warn("M1 cgroup not removed; drain workload then remove empty group", "group", group, "err", e)
			}
		}
	}()
	p.enroll = m1Socket(id)
	if err := p.reconcile(); err != nil {
		return err
	}
	logPublication := func() {
		logger.Info("M1 IPv4 policy active", "cgroup", group, "nft_table", p.nft.table.Name,
			"interface", cfg.Interface, "gateway", p.active.gateway, "source", p.active.source,
			"table", cfg.M1.Table, "priority", cfg.M1.Priority,
			"mark", fmt.Sprintf("%#x/%#x", cfg.M1.Mark, cfg.M1.Mask), "protocol", m1Protocol)
	}
	logPublication()
	proc := NewProcMon(cfg.Apps, logger)
	proc.enroll = func(pid uint32) error {
		if !sameGroup() {
			return fmt.Errorf("M1 cgroup identity changed")
		}
		procGroup, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
		if err != nil {
			return err
		}
		groupLine := "0::/" + filepath.Base(group)
		if line := strings.TrimSpace(string(procGroup)); line == groupLine || strings.HasPrefix(line, groupLine+"/") {
			return nil
		}
		err = os.WriteFile(filepath.Join(group, "cgroup.procs"), []byte(strconv.FormatUint(uint64(pid), 10)), 0)
		if errors.Is(err, unix.ESRCH) {
			return nil
		}
		return err
	}
	procCtx, cancel := context.WithCancel(ctx)
	procDone := make(chan struct{})
	go func() {
		defer close(procDone)
		if err := proc.Run(procCtx); err != nil && procCtx.Err() == nil {
			logger.Warn("M1 exec notifications unavailable; using periodic enrollment", "err", err)
		}
	}()
	defer func() {
		cancel()
		<-procDone
	}()
	cfgCh := WatchConfig(ctx, configPath, logger)
	ticker := time.NewTicker(cfg.Reconcile.Duration)
	defer ticker.Stop()
	degraded := false
	for {
		select {
		case <-ctx.Done():
			return nil
		case next := <-cfgCh:
			if err := m1Reload(cfg, next); err != nil {
				logger.Warn("M1 reload rejected", "err", err)
			} else {
				ticker.Reset(next.Reconcile.Duration)
			}
		case <-ticker.C:
			if !sameGroup() {
				return fmt.Errorf("M1 cgroup was removed or replaced; restart required")
			}
			previous := p.nft
			if err := p.reconcile(); err != nil {
				logger.Warn("M1 degraded; attempting host IPv4 policy fallback", "err", err)
				degraded = true
			} else if degraded || p.nft != previous {
				logPublication()
				degraded = false
			}
			if err := proc.ScanExisting(); err != nil {
				logger.Warn("M1 periodic enrollment", "err", err)
			}
		}
	}
}
