//go:build linux && amd64 && byway_dualstack_fixture && byway_ipv6_evidence_fixture

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	nl "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type dsFamily uint8

const (
	dsUnverified dsFamily = iota
	dsDisabled
	dsDirect
)

type dsRoamGate struct{ closed bool }

const dsRoamAge = time.Second

func (g *dsRoamGate) admit(authority bool, observed, now time.Time, state [2]dsFamily, launch func() error) error {
	if g.closed || !authority || observed.IsZero() || now.Before(observed) || now.Sub(observed) >= dsRoamAge ||
		(state[0] != dsDisabled && state[0] != dsDirect) ||
		(state[1] != dsDisabled && state[1] != dsDirect) {
		g.closed = true
		return errors.New("roaming admission closed; no host fallback claim")
	}
	if err := launch(); err != nil {
		g.closed = true
		return err
	}
	return nil
}

func TestDualStackRoamingGate(t *testing.T) {
	now := time.Unix(100, 0)
	for _, v4 := range []dsFamily{dsDisabled, dsDirect} {
		for _, v6 := range []dsFamily{dsDisabled, dsDirect} {
			var g dsRoamGate
			called := false
			if err := g.admit(true, now, now, [2]dsFamily{v4, v6}, func() error { called = true; return nil }); err != nil || !called {
				t.Fatalf("known pair %v,%v: called=%v err=%v", v4, v6, called, err)
			}
		}
	}
	for _, tc := range []struct {
		name string
		auth bool
		age  time.Duration
		pair [2]dsFamily
		ack  error
	}{
		{"reserved-priority-collision", true, 0, [2]dsFamily{dsUnverified, dsDisabled}, nil},
		{"observer-gap", false, 0, [2]dsFamily{dsDisabled, dsDirect}, nil},
		{"lost-policy-ack", true, 0, [2]dsFamily{dsDirect, dsUnverified}, nil},
		{"stale-evidence", true, dsRoamAge, [2]dsFamily{dsDisabled, dsDisabled}, nil},
		{"bad-placement", true, 0, [2]dsFamily{dsDisabled, dsDisabled}, errors.New("placement ACK missing")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var g dsRoamGate
			if err := g.admit(tc.auth, now.Add(-tc.age), now, tc.pair, func() error {
				if tc.ack == nil {
					t.Fatal("unverified entry invoked launcher")
				}
				return tc.ack
			}); err == nil || !g.closed {
				t.Fatal("fault did not latch")
			}
			if err := g.admit(true, now, now, [2]dsFamily{dsDirect, dsDirect}, func() error {
				t.Fatal("clean topology reopened admission")
				return nil
			}); err == nil {
				t.Fatal("fault did not remain closed")
			}
		})
	}
	// A foreign rule at the reservation does not become an owned deletion.
	c := *dsConfig()
	foreign := m1RuleIdentity(c)
	foreign.protocol++
	if _, _, err := m1Rules(c, []m1RuleInfo{foreign}, false); err == nil {
		t.Fatal("accepted collision")
	}
	if remove, err := m1RuleRemovable(c, []m1RuleInfo{foreign}); remove || err != nil {
		t.Fatalf("foreign collision offered to deletion: %v, %v", remove, err)
	}
}

// Query effective attachments, including ancestors: success and a zero
// count are required when disabled. In the fixed exclusive fixture, a
// positive holder ACK and a live pinned PID accompany the count of one.
// dsRoamHookCount reports the effective marking hooks attached to group. The
// kernel's query struct is 64 bytes inside a 152-byte union bpf_attr, so the
// buffer must match that size: the kernel fills revision at offset 56 and
// rejects a short uattr tail.
func dsRoamHookCount(group *os.File) (uint32, error) {
	var attr [152]byte
	binary.LittleEndian.PutUint32(attr[0:], uint32(group.Fd()))
	binary.LittleEndian.PutUint32(attr[4:], uint32(unix.BPF_CGROUP_INET_SOCK_CREATE))
	binary.LittleEndian.PutUint32(attr[8:], uint32(unix.BPF_F_QUERY_EFFECTIVE))
	_, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_PROG_QUERY, uintptr(unsafe.Pointer(&attr[0])), uintptr(len(attr)))
	if errno != 0 {
		return 0, errno
	}
	return binary.LittleEndian.Uint32(attr[24:]), nil
}

type dsRoamPair = [2]bool

func TestDualStackRoamingEntry(t *testing.T) {
	const childCase = "BYWAY_DUALSTACK_TEST_ENTRY"
	if mode := os.Getenv(childCase); mode != "" {
		t.Run("entry", func(t *testing.T) {
			observer := "invalid"
			root := t.TempDir()
			if mode != "invalid-observer" {
				observer = strconv.Itoa(os.Getpid())
			}
			if mode == "not-cgroup2" {
				if err := os.Mkdir(root+"/direct", 0755); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("BYWAY_DUALSTACK_OBSERVER", observer)
			// The latter cases exercise the real pidfd and group-open
			// path. None reaches netlink or needs a privileged cgroup.
			dsRoamingGuest(t, root, nil, nil, 0, nil)
		})
		return
	}
	for _, tc := range [][2]string{
		{"invalid-observer", "roaming preparation: observer PID"},
		{"missing-group", "/direct: no such file or directory"},
		{"not-cgroup2", "direct group is not on cgroup2"},
	} {
		t.Run(tc[0], func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run", "^TestDualStackRoamingEntry$")
			cmd.Env = append(os.Environ(), childCase+"="+tc[0])
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), tc[1]) ||
				strings.Contains(string(out), "fatal error:") || strings.Contains(string(out), "panic:") {
				t.Fatalf("want clean pre-network refusal %q: %v\n%s", tc[1], err, out)
			}
		})
	}
}

// Do the actual pre-network entry checks without entering the policy
// controller's closure frame or calling testing helpers during preparation.
func dsRoamPrepare(cg, observerText string, original os.FileInfo) (int, *os.File, error) {
	observer, err := strconv.Atoi(observerText)
	if err != nil || observer <= 1 {
		return -1, nil, fmt.Errorf("observer PID missing or invalid (parse error: %v)", err)
	}
	fd, err := unix.PidfdOpen(observer, 0)
	if err != nil {
		return -1, nil, fmt.Errorf("open observer pidfd: %w", err)
	}
	fail := func(err error) (int, *os.File, error) {
		_ = unix.Close(fd)
		return -1, nil, err
	}
	n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
	if err != nil || n != 0 {
		return fail(fmt.Errorf("observer is not live: poll=%d err=%v", n, err))
	}
	group, err := os.Open(cg + "/direct")
	if err != nil {
		return fail(err)
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(group.Fd()), &fs); err != nil {
		_ = group.Close()
		return fail(fmt.Errorf("inspect direct group filesystem: %w", err))
	}
	if fs.Type != unix.CGROUP2_SUPER_MAGIC {
		_ = group.Close()
		return fail(errors.New("direct group is not on cgroup2"))
	}
	info, err := group.Stat()
	if err != nil || original == nil || !info.IsDir() || !os.SameFile(original, info) {
		_ = group.Close()
		return fail(fmt.Errorf("direct group identity not verified: %v", err))
	}
	return fd, group, nil
}

func dsRoamingGuest(t *testing.T, cg string, ns *os.File, original os.FileInfo, index int, cfg *M1Config) {
	observerFD, group, err := dsRoamPrepare(cg, os.Getenv("BYWAY_DUALSTACK_OBSERVER"), original)
	if err != nil {
		t.Fatalf("DUALSTACK roaming preparation: %v", err)
	}
	defer unix.Close(observerFD)
	defer group.Close()
	t.Log("DUALSTACK event=roam_prepared")
	dsRoamRun(t, cg, ns, original, index, cfg, observerFD, group)
}

func dsRoamRun(t *testing.T, cg string, ns *os.File, original os.FileInfo, index int, cfg *M1Config, observerFD int, group *os.File) {
	tcp := os.Getenv("BYWAY_DUALSTACK_PHASE") == "tcp"
	phase := os.Getenv("BYWAY_DUALSTACK_PHASE")
	loss := phase == "observer-loss"
	orderly := phase == "orderly-stop"
	notify := phase == "ipv6-notify"
	runtimeLab := phase == "runtime"
	launchV4 := phase == "launch-v4"
	launchV7 := phase == "launch-v7" || dsLaunchV8()
	witnessed := loss || orderly || notify || runtimeLab || launchV4 || launchV7
	var gate dsRoamGate
	require := func(err error) {
		if err != nil {
			gate.closed = true
			t.Fatalf("DUALSTACK roaming controller: %v", err)
		}
	}
	check := func(ok bool, why string) {
		if !ok {
			require(errors.New(why))
		}
	}
	pidfd := func(pid int) int {
		fd, err := unix.PidfdOpen(pid, 0)
		require(err)
		return fd
	}
	live := func(fd int) {
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
		require(err)
		check(n == 0, "observer or holder exited")
	}
	direct := cg + "/direct"
	dl, err := netlink.LinkByName("direct")
	require(err)
	check(dl.Attrs().Index == index, "direct link replaced before roaming")
	peerIndex := dl.Attrs().ParentIndex
	mac := dl.Attrs().HardwareAddr.String()
	p := &m1Policy{cfg: &Config{Interface: "direct", M1: cfg},
		enroll: m1Socket(original.Sys().(*syscall.Stat_t).Ino)}
	p.enroll[0].(*expr.Socket).Level = 2
	s := evStage{plan: dsIPv6Plan(uint32(index))} // reservation identity only while idle
	var hook, child *dsChild
	hookFD := -1
	owned4, cleanup6 := false, false
	var nftName string

	policy4 := func(on bool) error {
		routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		rules, err := m1ReadRules()
		if err != nil {
			return err
		}
		rule, _, rerr := m1Rules(*cfg, rules, on)
		route, terr := m1Table(*cfg, routes, p.route)
		if err := errors.Join(rerr, terr); err != nil {
			return err
		}
		if rule != on || route != on {
			return errors.New("unexpected M1 reservation readback")
		}
		return nil
	}
	nft4 := func(on bool) error {
		n, err := nftables.New(nftables.WithSockOptions(func(c *nl.Conn) error {
			return c.SetDeadline(time.Now().Add(dsRoamAge))
		}))
		if err != nil {
			return err
		}
		current := ""
		if on {
			current = nftName
		}
		if err := m1NFTConflict(n, current); err != nil {
			return err
		}
		if on {
			ok, err := p.nft.intact()
			if err != nil || !ok {
				return fmt.Errorf("M1 nft not intact: %v", err)
			}
		}
		return nil
	}
	stop4 := func() error {
		owned4 = false // no retry on ambiguous unpublish or deletion
		if err := policy4(true); err != nil {
			// Closing our private publishing socket does not delete any
			// uncertain routing state. Leave that to namespace disposal.
			return errors.Join(err, p.nft.conn.CloseLasting())
		}
		if err := p.stop(); err != nil {
			return err // do not claim absence on failed unpublish
		}
		return errors.Join(policy4(false), nft4(false))
	}
	stop6 := func() error {
		cleanup6 = false // no repeat of an uncertain withdrawal
		h := hook
		hook = nil
		var request, wait error
		if h != nil {
			request = h.in.Close()
		}
		withdrawal := s.rollback(nil) // independent of holder completion
		if h != nil {
			if witnessed {
				wait = dsLossReap(h, false)
			} else {
				wait = h.cmd.Wait()
			}
			if hookFD >= 0 {
				_ = unix.Close(hookFD)
				hookFD = -1
			}
		}
		return errors.Join(request, withdrawal, wait)
	}
	closeChild := func() error {
		c := child
		child = nil
		return c.close()
	}
	contain := func() error {
		gate.closed = true
		var drain, v4, v6 error
		if child != nil {
			// On fault do not send another command or wait for a stage ACK.
			if witnessed {
				c := child
				child = nil
				if orderly || runtimeLab {
					// The no-socket child exits cooperatively on EOF.
					drain = errors.Join(c.in.Close(), dsLossReap(c, false))
				} else {
					drain = dsLossReap(c, true)
				}
			} else {
				_ = child.cmd.Process.Kill()
				drain = closeChild()
			}
		}
		if owned4 {
			v4 = stop4()
		}
		if cleanup6 {
			v6 = stop6()
		}
		return errors.Join(drain, v4, v6)
	}
	unsafeToWithdraw := false
	defer func() {
		if unsafeToWithdraw {
			if launchV7 {
				t.Errorf("%s launch state uncertain; leave isolated resources for overlay disposal", dsLaunchVersion())
			} else {
				t.Error("V4 launch state uncertain; leave isolated resources for overlay disposal")
			}
			return
		}
		if err := contain(); err != nil {
			t.Errorf("DUALSTACK roaming containment incomplete; discard overlay: %v", err)
		}
	}()

	topology := func() dsRoamPair {
		dl, err := netlink.LinkByName("direct")
		require(err)
		a := dl.Attrs()
		check(a.Index == index && a.ParentIndex == peerIndex && a.HardwareAddr.String() == mac &&
			a.RawFlags&(unix.IFF_UP|unix.IFF_RUNNING|unix.IFF_LOWER_UP) == unix.IFF_UP|unix.IFF_RUNNING|unix.IFF_LOWER_UP &&
			a.MasterIndex == 0, "direct link identity or carrier lost")
		var found dsRoamPair
		for i, family := range []int{unix.AF_INET, unix.AF_INET6} {
			addrs, err := netlink.AddrList(dl, family)
			require(err)
			want := [...]string{"203.0.113.2/24", "2001:db8:10::2/64"}[i]
			for _, a := range addrs {
				if a.IP.IsLinkLocalUnicast() && family == unix.AF_INET6 {
					continue
				}
				unusable := unix.IFA_F_TENTATIVE | unix.IFA_F_DADFAILED | unix.IFA_F_DEPRECATED
				if (notify || runtimeLab) && family == unix.AF_INET6 {
					unusable &^= unix.IFA_F_DEPRECATED // separately read the exact source's lifetime
				}
				check(!found[i] && a.IPNet != nil && a.IPNet.String() == want &&
					a.Scope == unix.RT_SCOPE_UNIVERSE &&
					a.Flags&unusable == 0,
					"unexpected or unusable direct address")
				found[i] = true
			}
		}
		check(found[0], "fixture IPv4 source lost (not the scripted default withdrawal)")
		routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		require(err)
		found[0] = false
		for _, r := range routes {
			if r.LinkIndex != index || m1Prefix(r.Dst).IsValid() && m1Prefix(r.Dst).Bits() != 0 {
				continue
			}
			check(!found[0] && m1IP(r.Gw) == netip.MustParseAddr("203.0.113.1") &&
				m1IP(r.Src) == netip.MustParseAddr("203.0.113.2") && r.Priority == 100 &&
				r.Type == unix.RTN_UNICAST && r.Flags == 0 && len(r.MultiPath) == 0 &&
				r.Encap == nil && r.Via == nil && r.Tos == 0, "unexpected direct IPv4 default")
			found[0] = true
		}
		v6, err := netlink.RouteListFiltered(unix.AF_INET6, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		require(err)
		prefix := netip.MustParsePrefix("2001:db8:10::/64")
		onLink := false
		for _, r := range v6 {
			if m1Prefix(r.Dst) != prefix {
				continue
			}
			check(!onLink && r.LinkIndex == index && r.Type == unix.RTN_UNICAST &&
				r.Gw == nil && len(r.MultiPath) == 0 && r.Protocol == unix.RTPROT_KERNEL,
				"unexpected IPv6 gateway-subnet route")
			onLink = true
		}
		check(onLink == found[1], "IPv6 source and on-link route disagree")
		return found
	}
	authority := func() {
		live(observerFD)
		paths := []string{cg, direct, cg + "/control"}
		if tcp || witnessed {
			paths = append(paths, cg+"/host")
		}
		for _, path := range paths {
			info, err := os.Lstat(path)
			require(err)
			st := info.Sys().(*syscall.Stat_t)
			check(info.IsDir() && st.Uid == 0 && st.Gid == 0 && info.Mode().Perm()&0022 == 0,
				"fixture group not protected")
			if path == direct {
				check(os.SameFile(original, info), "direct group replaced")
			}
			procs, err := os.Lstat(path + "/cgroup.procs")
			require(err)
			st = procs.Sys().(*syscall.Stat_t)
			check(st.Uid == 0 && st.Gid == 0 && procs.Mode().Perm() == 0644, "placement file not protected")
		}
	}
	verify := func(wantTopo, effects dsRoamPair) time.Time {
		check(!gate.closed, "roaming scope closed")
		now := time.Now()
		authority()
		check(topology() == wantTopo, "unexpected roaming topology")
		require(policy4(effects[0]))
		require(nft4(effects[0]))
		if effects[0] {
			active, ready, err := p.check()
			require(err)
			check(ready && reflect.DeepEqual(active, p.active), "M1 active topology drift")
		}
		require(s.check(effects[1], effects[1]))
		count, err := dsRoamHookCount(group)
		require(err)
		if effects[1] {
			check(count == 1 && hookFD >= 0, "IPv6 attachment missing or ambiguous")
			live(hookFD)
		} else {
			check(count == 0, "disabled IPv6 has effective marking hook")
		}
		for i, dst := range []string{dsTarget4.String(), dsTarget6.Addr().String()} {
			path, err := netlink.RouteGet(net.ParseIP(dst))
			require(err)
			check(len(path) == 1 && m1IP(path[0].Src).String() ==
				[...]string{"198.51.100.2", "2001:db8:20::2"}[i] && path[0].LinkIndex != index,
				"unmarked fixture host path changed")
		}
		authority()
		check(time.Since(now) < dsRoamAge, "roaming evidence expired")
		return now
	}
	ip := func(args ...string) {
		ctx, cancel := context.WithTimeout(context.Background(), dsRoamAge)
		defer cancel()
		b, err := exec.CommandContext(ctx, "/usr/sbin/ip", args...).CombinedOutput()
		if err != nil {
			require(fmt.Errorf("scripted topology edit %v failed: %w: %s", args, err, b))
		}
	}
	set4 := func(action string) {
		ip("-4", "route", action, "default", "via", "203.0.113.1", "dev", "direct", "src", "203.0.113.2", "metric", "100")
	}
	set6 := func(action string) {
		ip("-6", "addr", action, "2001:db8:10::2/64", "dev", "direct", "nodad")
	}
	start4 := func(observed time.Time) {
		check(time.Since(observed) < dsRoamAge, "expired IPv4 evidence before reconcile")
		require(p.reconcile()) // fresh actual M1 plan, exclusive RTNL and owned nft
		nftName = p.nft.table.Name
		owned4 = true
		if tcp {
			require(dsTCPWitness(p))
		} else if !witnessed {
			require(dsWitness(p))
		}
		check(time.Since(observed) < dsRoamAge, "expired IPv4 evidence at publish readback")
	}
	start6 := func(observed time.Time) {
		s = evStage{plan: dsIPv6Plan(uint32(index))}
		s.plan.UseBefore = observed.Add(dsRoamAge)
		cleanup6 = true
		require(s.install(nil))
		check(time.Now().Before(s.plan.UseBefore), "expired IPv6 evidence before attach")
		cmd := exec.Command("/mnt/loader", direct)
		cmd.ExtraFiles = []*os.File{ns}
		h, err := dsStart(cmd)
		require(err)
		hook = h
		hookFD = pidfd(hook.cmd.Process.Pid)
		require(hook.expect("DUALSTACK_LINK_READY"))
		check(time.Now().Before(s.plan.UseBefore), "expired IPv6 evidence at attach ACK")
	}
	launch := func(group, epoch string, state dsRoamPair, observed time.Time) {
		pair := [2]dsFamily{dsDisabled, dsDisabled}
		for i, active := range state {
			if active {
				pair[i] = dsDirect
			}
		}
		require(gate.admit(true, observed, time.Now(), pair, func() error {
			var err error
			child, err = dsStart(exec.Command("/bin/bash", "/mnt/launch.sh", cg, group, epoch))
			if err != nil {
				return err
			}
			if err := child.expect("READY"); err != nil {
				return err
			}
			if time.Since(observed) >= dsRoamAge {
				return errors.New("entry placement ACK after evidence expiry")
			}
			return nil
		}))
		t.Logf("DUALSTACK event=roam_entry epoch=%s group=%s pid=%d direct4=%t direct6=%t",
			epoch, group, child.cmd.Process.Pid, state[0], state[1])
	}
	run := func(epoch string, state dsRoamPair) {
		observed := verify(state, state)
		procs, err := os.ReadFile(direct + "/cgroup.procs")
		require(err)
		check(len(procs) == 0, "direct group not empty before entry")
		launch("direct", epoch, state, observed)
	}
	stage := func(name string, topo, policy dsRoamPair) {
		observed := verify(topo, policy)
		procs, err := os.ReadFile(direct + "/cgroup.procs")
		require(err)
		check(strings.TrimSpace(string(procs)) == strconv.Itoa(child.cmd.Process.Pid), "sender placement changed")
		if tcp || notify {
			check(time.Since(observed) < dsRoamAge, "expired evidence before traffic stage")
		}
		require(child.stage(name))
		live(observerFD)
		t.Logf("DUALSTACK event=roam_stage stage=%s pid=%d direct4=%t direct6=%t", name, child.cmd.Process.Pid, policy[0], policy[1])
	}
	counts := func(want []uint64) {
		got, err := dsCounts(p, "dualstack_witness")
		require(err)
		check(slices.Equal(got, want), fmt.Sprintf("M1 packet mark counts %v, want %v", got, want))
	}
	neither, only4, only6, both := dsRoamPair{}, dsRoamPair{true, false}, dsRoamPair{false, true}, dsRoamPair{true, true}
	if launchV7 {
		start4(verify(both, neither))
		dsLaunchV7Run(t, cg, func() { start6(verify(both, only4)) },
			func(v6 bool) {
				if v6 {
					verify(both, both)
				} else {
					verify(both, only4)
				}
			}, &unsafeToWithdraw, func() int {
				if hook == nil {
					return 0
				}
				return hook.cmd.Process.Pid // exact owned IPv6 link holder, reaped by stop6
			})
		return
	}
	if launchV4 {
		start4(verify(both, neither))
		dsLaunchV4Run(t, cg, func() { start6(verify(both, only4)) },
			func(v6 bool) {
				if v6 {
					verify(both, both)
				} else {
					verify(both, only4)
				}
			},
			func() { require(errors.Join(stop4(), stop6())); verify(both, neither) },
			func() { start4(verify(both, neither)); start6(verify(both, only4)) },
			uint32(index), contain, &unsafeToWithdraw)
		return
	}
	if runtimeLab {
		fd, err := dsNotifyOpen()
		require(err)
		defer unix.Close(fd)
		t.Logf("DUALSTACK event=runtime_armed group=RTNLGRP_IPV6_IFADDR ifindex=%d address=%s", index, dsNotifySource)
		work, err := dsLossWork()
		require(err)
		start4(verify(both, neither))
		start6(verify(both, only4))
		run(phase, both)
		childFD := pidfd(child.cmd.Process.Pid)
		defer unix.Close(childFD)
		require(dsLossPublishReady(work, child.cmd.Process.Pid, hook.cmd.Process.Pid, nftName))
		id := 0
		step := 0
		d := dsRuntimeDispatch{gate: &gate, contain: contain}
		capture := func() (time.Time, bool, error) {
			if err := dsStopLive(childFD); err != nil {
				return time.Time{}, false, err
			}
			preferred := step != 1
			wake, err := dsNotifyReceive(fd, uint32(index), !preferred, false, 8*time.Millisecond)
			if err != nil {
				return time.Time{}, false, err
			}
			observed := time.Now()
			changed := ""
			if !wake {
				err := dsNotifyReadPreference(uint32(index), preferred)
				if errors.Is(err, dsNotifyPreferenceMismatch) {
					// No permit when dumps see a change first. Allow only the
					// matching event to explain it, never timer-driven repair.
					wake, err = dsNotifyReceive(fd, uint32(index), !preferred, false, 60*time.Millisecond)
					if !wake && err == nil {
						err = errors.New("unexplained source preference drift")
					}
				}
				if err != nil {
					return time.Time{}, false, err
				}
			}
			if wake {
				if step >= 2 {
					return time.Time{}, false, errors.New("unexpected wake after fixed recovery")
				}
				observed = time.Now()
				if err := dsNotifyReadPreference(uint32(index), !preferred); err != nil {
					return time.Time{}, false, err
				}
				step++
				if step == 1 {
					changed = "deprecated"
					verify(both, both)
					check(time.Since(observed) < dsRoamAge, "expired deprecation capture")
					require(stop6())
				} else {
					changed = "restored"
					verify(both, only4)
					start6(observed)
					require(dsLossPublish(work, "recovery", child.cmd.Process.Pid, hook.cmd.Process.Pid, nftName))
				}
				preferred = !preferred
			}
			effects := only4
			if preferred {
				effects = both
			}
			verify(both, effects)
			procs, err := os.ReadFile(direct + "/cgroup.procs")
			if err != nil || string(procs) != strconv.Itoa(child.cmd.Process.Pid)+"\n" {
				return time.Time{}, false, fmt.Errorf("runtime child placement lost: %v", err)
			}
			if changed != "" {
				t.Logf("DUALSTACK event=runtime_reconciled stage=%s child=%d source=RTM_NEWADDR ifindex=%d address=%s",
					changed, child.cmd.Process.Pid, index, dsNotifySource)
				require(dsLossWrite(work, changed, true))
			}
			return observed, preferred, nil
		}
		issue := func(preferred bool) error {
			id++
			if id > 30 {
				return errors.New("fixed runtime attempt budget exhausted")
			}
			family := 4 + 2*((id-1)%2)
			start, err := dsRuntimeClock()
			if err != nil {
				return err
			}
			t.Logf("DUALSTACK event=runtime_permit id=%d child=%d family=%d start=%d ipv6_direct=%t",
				id, child.cmd.Process.Pid, family, start, preferred)
			result, err := dsRuntimeAttempt(child, id)
			if err != nil {
				return err
			}
			end, err := dsRuntimeClock()
			if err != nil {
				return err
			}
			t.Logf("DUALSTACK event=runtime_result id=%d status=%s end=%d", id, result, end)
			f, err := os.OpenFile(work+"/attempts", os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(f, "%d %d %d\n", id, start, end)
			return errors.Join(err, f.Close())
		}
		for until := time.Now().Add(13 * time.Second); time.Now().Before(until); time.Sleep(170 * time.Millisecond) {
			stop, err := dsRuntimeMarker(work + "/stop")
			require(err)
			if stop {
				check(step == 2, "stop before fixed runtime transitions")
				live(childFD)
				got, err := dsNotifyReceive(fd, uint32(index), false, false, 8*time.Millisecond)
				require(err)
				check(!got, "unexpected final address wakeup before stop")
				require(dsNotifyReadPreference(uint32(index), true))
				verify(both, both)
			}
			done, err := d.turn(stop, capture, issue, func() {
				if stop {
					t.Log("DUALSTACK event=runtime_latched source=wrapper_stop permits=closed")
				}
			})
			require(err)
			if done {
				t.Log("DUALSTACK event=runtime_drained_withdrawn ipv4=absent ipv6=absent")
				require(dsLossWrite(work, "contained", true))
				require(dsStopAwait(work+"/verdict", observerFD, 5*time.Second))
				require(dsLossChallenge(&gate))
				t.Log("DUALSTACK event=runtime_gate_refused callbacks=0 rearm=false")
				return
			}
		}
		require(errors.New("runtime epoch exceeded budget"))
	}
	if notify {
		fd, err := dsNotifyOpen()
		require(err)
		defer unix.Close(fd)
		t.Logf("DUALSTACK event=ipv6_notify_armed group=RTNLGRP_IPV6_IFADDR ifindex=%d source=%s", index, dsNotifySource)
		start4(verify(both, neither))
		start6(verify(both, only4))
		got, err := dsNotifyReceive(fd, uint32(index), true, false, 25*time.Millisecond)
		require(err)
		check(!got, "own policy publication triggered address transition")
		t.Log("DUALSTACK event=ipv6_notify_publication_no_wake")
		run(phase, both)
		work, err := dsLossWork()
		require(err)
		require(dsLossPublishReady(work, child.cmd.Process.Pid, hook.cmd.Process.Pid, nftName))
		require(dsStopAwaitWitness(work, observerFD))
		require(dsNotifyReadPreference(uint32(index), true))
		probe := func(name string, effects dsRoamPair, count uint64) {
			require(dsNotifyReadPreference(uint32(index), effects[1]))
			stage(name, both, effects)
			for _, chain := range []string{"output", "postrouting"} {
				c, err := dsCounts(p, chain)
				require(err)
				check(slices.Equal(c, []uint64{0, count}), "expected untouched M1 marking/SNAT and one fresh IPv4 packet")
			}
			if name == "restored" {
				pending, err := dsNotifyReceive(fd, uint32(index), true, false, 25*time.Millisecond)
				require(err)
				check(!pending, "unexpected address wakeup during exclusive restore")
			}
			t.Logf("DUALSTACK event=ipv6_notify_probe stage=%s child=%d m1=unchanged ipv6_direct=%t", name, child.cmd.Process.Pid, effects[1])
			require(dsLossWrite(work, name, true))
		}
		probe("initial", both, 1)
		wake := func(name string, preferred bool) time.Time {
			got, err := dsNotifyReceive(fd, uint32(index), preferred, false, 4*time.Second)
			require(err)
			check(got, "missing exact IPv6 address notification")
			observed := time.Now()
			require(dsNotifyReadPreference(uint32(index), preferred))
			t.Logf("DUALSTACK event=ipv6_notify_wake stage=%s type=RTM_NEWADDR ifindex=%d source=%s preferred=%t evidence=fresh_dump",
				name, index, dsNotifySource, preferred)
			return observed
		}
		observed := wake("deprecated", false)
		verify(both, both) // exact owned route must still be removable
		check(time.Since(observed) < dsRoamAge, "expired deprecation evidence")
		require(stop6())
		probe("deprecated", only4, 2)
		observed = wake("restored", true)
		verify(both, only4)
		start6(observed)
		require(dsLossPublish(work, "recovery", child.cmd.Process.Pid, hook.cmd.Process.Pid, nftName))
		probe("restored", both, 3)
		got, err = dsNotifyReceive(fd, uint32(index), true, true, 4*time.Second)
		require(err)
		check(got, "missing real datagram for one-shot truncation")
		gate.closed = true
		t.Log("DUALSTACK event=ipv6_notify_latched cause=induced_receive_truncation flags=MSG_TRUNC")
		require(contain())
		require(dsLossWrite(work, "contained", true))
		require(dsStopAwait(work+"/verdict", observerFD, 5*time.Second))
		require(dsNotifyReadPreference(uint32(index), true))
		require(dsLossChallenge(&gate))
		t.Log("DUALSTACK event=ipv6_notify_gate_refused callbacks=0 rearm=false topology=preferred")
		return
	}
	if witnessed {
		start4(verify(both, neither))
		start6(verify(both, only4))
		run(phase, both)
		work, err := dsLossWork()
		require(err)
		require(dsLossPublishReady(work, child.cmd.Process.Pid, hook.cmd.Process.Pid, nftName))
		event := "observer_loss"
		if orderly {
			event = "orderly_stop"
			childFD := pidfd(child.cmd.Process.Pid)
			defer unix.Close(childFD)
			require(dsStopAwait(work+"/stop", observerFD, 5*time.Second))
			gate.closed = true
			t.Logf("DUALSTACK event=orderly_stop_latched controller=%d observer=%s source=wrapper_request observer_pidfd=live",
				os.Getpid(), os.Getenv("BYWAY_DUALSTACK_OBSERVER"))
			live(childFD)
		} else {
			// The real observer pidfd from dsRoamPrepare is the only success
			// trigger. A timeout, poll error, or earlier authority loss fails.
			events, err := dsLossWaitExit(observerFD, 5*time.Second)
			require(err)
			gate.closed = true
			t.Logf("DUALSTACK event=observer_loss_latched pid=%s source=observer_pidfd revents=%#x",
				os.Getenv("BYWAY_DUALSTACK_OBSERVER"), events)
		}
		// Treat holder loss as an unrelated failure, even if it races the
		// intended fault. Deferred containment is the exact same path.
		live(hookFD)
		require(contain())
		require(dsLossChallenge(&gate))
		t.Logf("DUALSTACK event=%s_gate_refused callbacks=0", event)
		if orderly {
			live(observerFD)
		}
		require(dsLossWrite(work, "contained", true))
		if orderly {
			require(dsStopAwait(work+"/verdict", observerFD, 5*time.Second))
		} else {
			require(dsLossWaitVerdict(work))
		}
		return
	}
	if tcp {
		verify(both, neither)
		set6("del")
		start4(verify(only4, neither))
		run("tcp4", only4)
		stage("partial", only4, only4)
		require(dsTCPCounts(t, p, []int{0, 1}, 2))
		require(closeChild())
		verify(only4, only4)
		require(stop4())
		set4("del")
		set6("add")
		start6(verify(only6, neither))
		run("tcp6", only6)
		stage("partial", only6, only6)
		require(closeChild())
		verify(only6, only6)
		require(stop6())
		set6("del")
		run("tcp0", neither)
		stage("neither", neither, neither)
		verify(neither, neither)
		set6("add")
		start6(verify(only6, neither))
		stage("restore6", only6, only6)
		verify(only6, only6)
		set4("add")
		start4(verify(both, only6))
		stage("restore4", both, both)
		require(dsTCPCounts(t, p, []int{2, 3}, 2))
		verify(both, both)
		require(stop6())
		verify(both, only4)
		set6("del")
		stage("withdraw6", only4, only4)
		require(dsTCPCounts(t, p, []int{2, 3, 4, 5}, 4))
		require(closeChild())
		verify(only4, only4)
		set6("add")
		start6(verify(both, only4))
		verify(both, both)
		require(dsTCPPlacement(cg, "absent", "absent", 42, "placement refused"))
		require(dsTCPPlacement(cg, "control", "tcp-wrong", 1, "reason=pre_socket_checks"))
		for _, c := range [][2]string{{"host", "tcp-host"}, {"control", "tcp-unmanaged"}} {
			launch(c[0], c[1], neither, verify(both, both))
			require(child.stage("control"))
			require(closeChild())
		}
		require(dsTCPCounts(t, p, []int{2, 3, 4, 5, 6, 7, 8, 9}, 4))
		verify(both, both)
		gate.closed = true
		require(errors.Join(stop6(), stop4()))
		return
	}
	verify(both, neither)
	set6("del")
	start4(verify(only4, neither))
	run("roam4", only4)
	stage("partial", only4, only4)
	counts([]uint64{4, 0})
	require(closeChild())
	verify(only4, only4)
	require(stop4())
	verify(only4, neither)
	set4("del")
	verify(neither, neither)
	set6("add")
	start6(verify(only6, neither))
	run("roam6", only6)
	stage("partial", only6, only6)
	require(closeChild())
	verify(only6, only6)
	require(stop6())
	verify(only6, neither)
	set6("del")
	run("roam0", neither)
	stage("neither", neither, neither)
	verify(neither, neither)
	set6("add")
	start6(verify(only6, neither))
	stage("restore6", only6, only6)
	verify(only6, only6)
	set4("add")
	start4(verify(both, only6))
	stage("restore4", both, both)
	counts([]uint64{2, 2})
	verify(both, both)
	require(stop6())
	verify(both, only4)
	set6("del")
	stage("withdraw6", only4, only4)
	counts([]uint64{6, 2})
	require(closeChild())
	verify(only4, only4)
	gate.closed = true
	require(stop4())
}
