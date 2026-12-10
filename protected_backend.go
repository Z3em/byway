package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"reflect"
	"runtime"
	"strings"
	"time"

	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const protectedAge = time.Second

var (
	protectedDest4 = netip.MustParseAddr("192.0.2.99")
	protectedGW4   = netip.MustParseAddr("203.0.113.1")
	protectedSrc4  = netip.MustParseAddr("203.0.113.2")
)

// The backend witness is for the fixed, read-only offline medium and a
// distinct network namespace. The guest runner separately checks QEMU/KVM,
// isolation and an inactive/disabled old service before starting us.
func protectedOfflineGuard(configPath string) error {
	u, e, s := unix.Getresuid()
	g, f, h := unix.Getresgid()
	if runtime.GOARCH != "amd64" || u|e|s|g|f|h != 0 || configPath != "/mnt/protected.toml" {
		return fmt.Errorf("protected backend requires the fixed root-owned amd64 offline medium")
	}
	outer, e1 := os.Readlink("/proc/self/fd/3")
	current, e2 := os.Readlink("/proc/self/ns/net")
	if e1 != nil || e2 != nil || !strings.HasPrefix(outer, "net:[") || outer == current {
		return fmt.Errorf("protected backend requires a distinct outer netns on fd 3")
	}
	for _, item := range []struct {
		path string
		mode uint32
	}{{"/mnt", unix.S_IFDIR | 0555}, {configPath, unix.S_IFREG | 0444}, {"/mnt/byway", unix.S_IFREG | 0555}} {
		var st unix.Stat_t
		var fs unix.Statfs_t
		if unix.Lstat(item.path, &st) != nil || st.Uid != 0 || st.Gid != 0 || st.Mode != item.mode ||
			unix.Statfs(item.path, &fs) != nil || fs.Type != unix.ISOFS_SUPER_MAGIC || fs.Flags&unix.ST_RDONLY == 0 {
			return fmt.Errorf("unprotected offline medium object %s", item.path)
		}
	}
	exe, err := os.Stat("/proc/self/exe")
	mediaExe, e2 := os.Stat("/mnt/byway")
	if err != nil || e2 != nil || !os.SameFile(exe, mediaExe) {
		return fmt.Errorf("protected backend must run the mounted daemon image")
	}
	return nil
}

func protectedM1Config() *Config {
	passthrough := make([]string, 0, 32)
	for bit := range 32 {
		b := protectedDest4.As4()
		b[bit/8] ^= 0x80 >> (bit % 8)
		passthrough = append(passthrough, netip.PrefixFrom(netip.AddrFrom4(b), bit+1).Masked().String())
	}
	return &Config{Interface: "direct", M1: &M1Config{Priority: 217, Table: 1717, Mark: 0x100, Mask: 0x300, Passthrough: passthrough}}
}

type protectedTopology struct {
	direct, peer, host int
	mac                string
	m1                 m1Topology
}

func protectedObserve(cfg *Config) (protectedTopology, error) {
	var out protectedTopology
	direct, err := netlink.LinkByName("direct")
	if err != nil {
		return out, err
	}
	host, err := netlink.LinkByName("hostpol")
	if err != nil {
		return out, err
	}
	const up = unix.IFF_UP | unix.IFF_RUNNING | unix.IFF_LOWER_UP
	for _, link := range []netlink.Link{direct, host} {
		a := link.Attrs()
		if link.Type() != "veth" || a.RawFlags&up != up || a.MasterIndex != 0 || a.Index <= 1 || a.ParentIndex <= 0 {
			return out, fmt.Errorf("fixed standalone veth %q not ready", a.Name)
		}
	}
	out.direct, out.peer, out.host, out.mac = direct.Attrs().Index, direct.Attrs().ParentIndex, host.Attrs().Index, direct.Attrs().HardwareAddr.String()
	for i, family := range []int{unix.AF_INET, unix.AF_INET6} {
		addresses, err := netlink.AddrList(direct, family)
		if err != nil {
			return out, err
		}
		count := 0
		for _, addr := range addresses {
			if family == unix.AF_INET6 && addr.IP.IsLinkLocalUnicast() {
				continue
			}
			want := [...]string{"203.0.113.2/24", "2001:db8:10::2/64"}[i]
			if addr.IPNet == nil || addr.IPNet.String() != want || addr.Scope != unix.RT_SCOPE_UNIVERSE ||
				addr.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED|unix.IFA_F_DEPRECATED) != 0 ||
				uint64(addr.ValidLft) != uint64(^uint32(0)) || uint64(addr.PreferedLft) != uint64(^uint32(0)) {
				return out, fmt.Errorf("fixed direct family %d source not permanently preferred", family)
			}
			count++
		}
		if count != 1 {
			return out, fmt.Errorf("missing or ambiguous direct family %d source", family)
		}
	}
	r4, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return out, err
	}
	r6, err := netlink.RouteListFiltered(unix.AF_INET6, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return out, err
	}
	var onLink, defaults int
	for _, r := range r6 {
		if m1Prefix(r.Dst) == netip.MustParsePrefix("2001:db8:10::/64") {
			if r.LinkIndex != out.direct || r.Type != unix.RTN_UNICAST || r.Gw != nil ||
				len(r.MultiPath) != 0 || r.Protocol != unix.RTPROT_KERNEL || r.Flags != 0 ||
				r.Encap != nil || r.Via != nil {
				return out, fmt.Errorf("unexpected IPv6 gateway-subnet route")
			}
			onLink++
		}
	}
	for _, r := range r4 {
		if r.Table != unix.RT_TABLE_MAIN || r.LinkIndex != out.direct || m1Prefix(r.Dst).IsValid() && m1Prefix(r.Dst).Bits() != 0 {
			continue
		}
		if m1IP(r.Gw) != protectedGW4 || m1IP(r.Src) != protectedSrc4 || r.Priority != 100 {
			return out, fmt.Errorf("unexpected direct IPv4 default")
		}
		defaults++
	}
	if onLink != 1 || defaults != 1 {
		return out, fmt.Errorf("missing or ambiguous direct topology")
	}
	addr4, err := netlink.AddrList(direct, unix.AF_INET)
	if err != nil {
		return out, err
	}
	out.m1, err = m1Plan(*cfg.M1, out.direct, r4, addr4)
	if err != nil {
		return out, err
	}
	rules, err := m1ReadRules()
	if err != nil {
		return out, err
	}
	// Observe the exact synthetic later inverted host path as well as the
	// effective unmarked lookups; a successful direct lookup is not enough.
	foundHost := 0
	for _, r := range rules {
		if r.table != 1818 && r.priority != 500 {
			continue
		}
		if r.protocol == unix.RTPROT_BOOT {
			r.protocol = 0
		}
		if r != (m1RuleInfo{table: 1818, priority: 500, mark: 0xca6c, mask: ^uint32(0), action: unix.FR_ACT_TO_TBL, invert: true}) {
			return out, fmt.Errorf("unexpected IPv4 host rule")
		}
		foundHost++
	}
	if foundHost != 1 {
		return out, fmt.Errorf("missing or duplicate IPv4 host rule")
	}
	return out, nil
}

func protectedPath(dst, src, gw netip.Addr, idx int, mark uint32) error {
	path, err := netlink.RouteGetWithOptions(net.IP(dst.AsSlice()), &netlink.RouteGetOptions{Mark: mark})
	if err != nil {
		return err
	}
	if len(path) != 1 || path[0].LinkIndex != idx || m1IP(path[0].Src) != src || m1IP(path[0].Gw) != gw {
		return fmt.Errorf("unexpected path for %s mark=%#x", dst, mark)
	}
	return nil
}

func (t protectedTopology) paths(active bool) error {
	err := errors.Join(
		protectedPath(protectedDest4, netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("198.51.100.1"), t.host, 0),
		protectedPath(protectedDest6.Addr(), netip.MustParseAddr("2001:db8:20::2"), netip.MustParseAddr("2001:db8:20::1"), t.host, 0),
	)
	if err != nil || !active {
		return err
	}
	return errors.Join(
		protectedPath(protectedDest4, protectedSrc4, protectedGW4, t.direct, 0x100),
		protectedPath(protectedDest4, protectedSrc4, protectedGW4, t.direct, protectedMark6|0x100),
		protectedPath(protectedDest6.Addr(), protectedSrc6, protectedGW6, t.direct, protectedMark6),
	)
}

type protectedBackend struct {
	group      protectedGroup
	v4, v6     protectedReservation
	nft        *m1NFT
	nftTried   bool
	hook       *os.File
	hookID     uint32
	watch      int
	config     *Config
	top        protectedTopology
	exceptions []m1MarkException
}

func (b *protectedBackend) stop() error {
	if b.watch >= 0 {
		_ = unix.Close(b.watch)
	}
	// Both marking mechanisms close before withdrawing either rule.
	var u4, u6 error
	if b.nft != nil {
		u4 = b.nft.conn.CloseLasting()
	}
	if b.nftTried && u4 == nil {
		u4 = m1NFTAvailableFor(250 * time.Millisecond) // verifies absence; never remove a foreign table
	}
	if b.hook != nil {
		u6 = errors.Join(b.hook.Close(), protectedHookCheck(b.group.direct, 0))
	}
	if u4 == nil {
		u4 = b.v4.stop()
	}
	if u6 == nil {
		u6 = b.v6.stop()
	}
	return errors.Join(u4, u6, b.group.stop(u4 == nil && u6 == nil))
}

func (b *protectedBackend) establish(ctx context.Context) error {
	start := time.Now()
	fresh := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if time.Since(start) >= protectedAge {
			return fmt.Errorf("startup policy evidence expired")
		}
		return nil
	}
	watch, err := protectedWatch()
	if err != nil {
		return err
	}
	b.watch = watch
	b.top, err = protectedObserve(b.config)
	if err != nil {
		return err
	}
	if err := b.top.paths(false); err != nil {
		return err
	}
	cfg := *b.config.M1
	route := m1Route(cfg, b.top.m1)
	check4 := func(r, q bool) error {
		rows, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: cfg.Table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		var expected *netlink.Route
		if r {
			expected = route
		}
		foundRoute, err := m1Table(cfg, rows, expected)
		if err != nil {
			return err
		}
		rules, err := m1ReadRules()
		if err != nil {
			return err
		}
		foundRule, exceptions, err := m1Rules(cfg, rules, q)
		if err != nil {
			return err
		}
		if foundRoute != r || foundRule != q || !reflect.DeepEqual(exceptions, b.exceptions) {
			return fmt.Errorf("IPv4 reservation or mark exception readback changed")
		}
		return nil
	}
	rules, err := m1ReadRules()
	if err != nil {
		return err
	}
	_, b.exceptions, err = m1Rules(cfg, rules, false)
	if err != nil {
		return err
	}
	b.v4 = protectedReservation{check: check4, edit: func(rule, add bool) error {
		switch {
		case rule && add:
			return netlink.RuleAdd(m1Rule(cfg))
		case rule:
			return netlink.RuleDel(m1Rule(cfg))
		case add:
			return netlink.RouteAdd(route)
		default:
			return netlink.RouteDel(route)
		}
	}}
	p6 := protectedV6{index: uint32(b.top.direct)}
	b.v6 = protectedReservation{check: p6.check, edit: p6.edit}
	if err := errors.Join(b.v4.check(false, false), b.v6.check(false, false), protectedNFTAvailable(),
		protectedGroupAvailable(), protectedWatchQuiet(b.watch), fresh()); err != nil {
		return err
	}
	nonce, err := m1Nonce()
	if err != nil {
		return err
	}
	if err := b.group.create(nonce); err != nil {
		return err
	}
	id, err := protectedOwnedGroup(b.group.direct)
	if err != nil {
		return err
	}
	if err := protectedHookCheck(b.group.direct, 0); err != nil {
		return err
	}
	if err := protectedWatchQuiet(b.watch); err != nil {
		return err
	}
	// Our own exclusive route/rule edits cause notifications. This is
	// deliberately not a trust window: admission is always unwired. Arm a
	// fresh continuous observer before obtaining readiness readback.
	_ = unix.Close(b.watch)
	b.watch = -1
	if err := b.v4.start(fresh); err != nil {
		return fmt.Errorf("IPv4 reservation: %w", err)
	}
	if err := b.v6.start(fresh); err != nil {
		return fmt.Errorf("IPv6 reservation: %w", err)
	}
	if err := fresh(); err != nil {
		return err
	}
	b.watch, err = protectedWatch()
	if err != nil {
		return err
	}
	b.nftTried = true
	b.nft, err = m1OwnedTableFor(m1NFTPrefix+nonce, 250*time.Millisecond)
	if err != nil {
		return err
	}
	enroll := m1Socket(id)
	enroll[0].(*expr.Socket).Level = 2
	t := b.top.m1
	t.markExceptions = b.exceptions
	b.nft.expected = make(map[string][][]expr.Any)
	b.nft.render(cfg, t, enroll)
	if err := b.nft.conn.Flush(); err != nil {
		return fmt.Errorf("publish protected IPv4 nft/SNAT: %w", err)
	}
	if err := fresh(); err != nil {
		return err
	}
	b.hook, b.hookID, err = protectedHookOpen(b.group.direct)
	if err != nil {
		return err
	}
	return b.verify()
}

func (b *protectedBackend) verify() error {
	if err := protectedWatchQuiet(b.watch); err != nil {
		return err
	}
	if err := b.readback(""); err != nil {
		return err
	}
	return protectedWatchQuiet(b.watch)
}

// No watch consumption here. The serialized owner observes the watch
// independently while a preflight readback is in progress.
func (b *protectedBackend) readback(member string) error {
	return b.readbackPolicy(func() error { return protectedGroupMembers(b.group.direct, member) })
}

func (b *protectedBackend) readbackPolicy(direct func() error) error {
	now := time.Now()
	t, err := protectedObserve(b.config)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(t, b.top) {
		return fmt.Errorf("fixed topology or IPv4 plan changed")
	}
	if err := errors.Join(protectedEmptyGroup(b.group.parent), direct(),
		b.v4.check(true, true), protectedNFTCheck(b.nft),
		b.v6.check(true, true), protectedHookCheck(b.group.direct, b.hookID), t.paths(true)); err != nil {
		return err
	}
	if time.Since(now) >= protectedAge {
		return fmt.Errorf("protected readback evidence expired")
	}
	return nil
}

func runProtected(ctx context.Context, configPath string, log *slog.Logger) (err error) {
	log.Info("protected backend", "state", "before", "admission", "unwired")
	b := &protectedBackend{watch: -1, config: protectedM1Config()}
	defer func() {
		log.Info("protected backend", "state", "closed", "admission", "unwired", "cause", err)
		cleanup := b.stop()
		if cleanup != nil {
			err = errors.Join(err, fmt.Errorf("protected cleanup uncertain; discard overlay: %w", cleanup))
		}
		log.Info("protected backend", "state", "cleanup", "verified", cleanup == nil)
	}()
	if err := protectedOfflineGuard(configPath); err != nil {
		return err
	}
	// Process-local, under exclusive startup dispatch. No kernel setting.
	if err := netlink.SetSocketTimeout(250 * time.Millisecond); err != nil {
		return err
	}
	if err := b.establish(ctx); err != nil {
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}
	if ctx.Err() != nil {
		return nil
	}
	log.Info("protected backend", "state", "ready", "admission", "unwired",
		"group", b.group.direct.Name(), "nft_table", b.nft.table.Name, "program_id", b.hookID)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := b.verify(); err != nil {
				return fmt.Errorf("protected policy invalidated: %w", err)
			}
		}
	}
}
