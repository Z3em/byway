//go:build linux && amd64 && byway_dualstack_fixture && byway_ipv6_evidence_fixture

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	dsB = 0x10000
	dsM = 0x100
	dsE = 0xca6c
)

var dsTarget4 = netip.MustParseAddr("192.0.2.99")
var dsTarget6 = netip.MustParsePrefix("2001:db8:99::1/128")

func dsConfig() *M1Config {
	return &M1Config{Priority: 217, Table: 1717, Mark: dsM, Mask: 0x300, Passthrough: dsComplement(dsTarget4)}
}

func dsIPv6Plan(index uint32) ipv6Plan {
	return ipv6Plan{
		Route: ipv6RouteIntent{Table: 1718, Prefix: dsTarget6, IfIndex: index,
			Gateway: netip.MustParseAddr("2001:db8:10::1"), Source: netip.MustParseAddr("2001:db8:10::2"), OnLink: true},
		Rule: ipv6RuleIntent{Table: 1718, Priority: 218, Destination: dsTarget6,
			Mark: dsB, Mask: ipv6FullMask, LocalOutputOnly: true},
		UseBefore: time.Now().Add(5 * time.Second), // synthetic intent, not a production grant
	}
}

// Each excluded subtree is the sibling at one node along the path to /32.
func dsComplement(a netip.Addr) []string {
	out := make([]string, 0, 32)
	for i := range 32 {
		b := a.As4()
		b[i/8] ^= 0x80 >> (i % 8)
		out = append(out, netip.PrefixFrom(netip.AddrFrom4(b), i+1).Masked().String())
	}
	return out
}

func TestDualStackComplement(t *testing.T) {
	list := dsComplement(dsTarget4)
	c := dsConfig()
	if err := c.validate(time.Second); err != nil {
		t.Fatal(err)
	}
	ps := make([]netip.Prefix, 0, 32)
	var covered uint64
	for _, s := range list {
		p := netip.MustParsePrefix(s)
		if p.Contains(dsTarget4) || slices.ContainsFunc(ps, p.Overlaps) {
			t.Fatalf("overlapping or target-covering prefix %s", p)
		}
		ps = append(ps, p)
		covered += 1 << (32 - p.Bits())
	}
	if len(ps) != 32 || covered != (1<<32)-1 {
		t.Fatalf("wrong complement: %d prefixes, %d addresses", len(ps), covered)
	}
}

type dsChild struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Scanner
}

func dsStart(cmd *exec.Cmd) (*dsChild, error) {
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		_ = in.Close()
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		_ = in.Close()
		_ = out.Close()
		return nil, err
	}
	return &dsChild{cmd, in, bufio.NewScanner(out)}, nil
}

func (c *dsChild) expect(s string) error {
	if !c.out.Scan() || c.out.Text() != s {
		return fmt.Errorf("wanted %q, got %q: %v", s, c.out.Text(), c.out.Err())
	}
	return nil
}

func (c *dsChild) close() error {
	return errors.Join(c.in.Close(), c.cmd.Wait())
}

func (c *dsChild) stage(s string) error {
	if _, err := fmt.Fprintln(c.in, s); err != nil {
		return err
	}
	return c.expect(s)
}

// Readiness is checked before invoking the launcher, not inferred from peer
// packets or from successful exec. Host admission uses the same gate.
func dsAdmit(v4, v6 bool, launch func() error) error {
	if !v4 || !v6 {
		return fmt.Errorf("both families must be ready before entry (v4=%t v6=%t)", v4, v6)
	}
	return launch()
}

func TestDualStackAdmission(t *testing.T) {
	for _, ready := range [][2]bool{{false, false}, {false, true}, {true, false}, {true, true}} {
		called := 0
		err := dsAdmit(ready[0], ready[1], func() error { called++; return nil })
		want := ready[0] && ready[1]
		if (err == nil) != want || (called == 1) != want {
			t.Fatalf("readiness %v: called=%d err=%v", ready, called, err)
		}
	}
}

func dsWitness(p *m1Policy) error {
	w := p.nft.conn.AddChain(&nftables.Chain{
		Name: "dualstack_witness", Table: p.nft.table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityRef(-89),
	})
	for _, mark := range []uint32{dsM, dsB | dsM} {
		p.nft.conn.AddRule(&nftables.Rule{Table: p.nft.table, Chain: w, Exprs: []expr.Any{
			m1IPLoad(16), m1Cmp(expr.CmpOpEq, dsTarget4.AsSlice()),
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1}, m1Cmp(expr.CmpOpEq, m1U32(mark)),
			&expr.Counter{},
		}})
	}
	return p.nft.conn.Flush()
}

func dsCounts(p *m1Policy, chain string) ([]uint64, error) {
	if err := p.nft.raw.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return nil, err
	}
	rules, err := p.nft.conn.GetRules(p.nft.table, &nftables.Chain{Name: chain, Table: p.nft.table})
	if err != nil {
		return nil, err
	}
	var counts []uint64
	for _, rule := range rules {
		for _, e := range rule.Exprs {
			if c, ok := e.(*expr.Counter); ok {
				counts = append(counts, c.Packets)
			}
		}
	}
	if len(counts) != 2 {
		return nil, fmt.Errorf("unexpected %s counters: %v", chain, counts)
	}
	return counts, nil
}

// Invoked by the mechanical smoke, inside its already isolated topology.
// No real cgroup enrollment or BPF: inject B on the mapped socket explicitly.
func dsMechanicalGuard(t *testing.T) {
	t.Helper()
	if os.Getenv("BYWAY_DUALSTACK_MECHANICAL") != "1" {
		t.Skip("mechanical namespace runner only")
	}
	for fd, kind := range []string{"net", "user"} {
		outer, e1 := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd+3))
		current, e2 := os.Readlink("/proc/self/ns/" + kind)
		if e1 != nil || e2 != nil || !strings.HasPrefix(outer, kind+":[") || outer == current {
			t.Fatal("requires distinct user and network namespaces")
		}
	}
}

func TestDualStackMechanical(t *testing.T) {
	dsMechanicalGuard(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	link, err := netlink.LinkByName("direct")
	must(err)
	s := evStage{plan: dsIPv6Plan(uint32(link.Attrs().Index))}
	p := &m1Policy{cfg: &Config{Interface: "direct", M1: dsConfig()}}
	defer func() {
		if err := errors.Join(p.stop(), s.rollback(nil)); err != nil {
			t.Error(err)
		}
	}()
	must(p.reconcile())
	must(dsWitness(p))
	must(s.install(nil))
	send := func(family int, mark uint32, address string) {
		fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		must(err)
		defer unix.Close(fd)
		must(unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(mark)))
		a := netip.MustParseAddr(address)
		var dst unix.Sockaddr = &unix.SockaddrInet6{Port: 39173, Addr: a.As16()}
		if family == unix.AF_INET {
			dst = &unix.SockaddrInet4{Port: 39173, Addr: a.As4()}
		}
		must(unix.Sendto(fd, []byte("mechanical"), 0, dst))
	}
	send(unix.AF_INET, 0, dsTarget4.String())
	send(unix.AF_INET6, dsB, "::ffff:"+dsTarget4.String())
	send(unix.AF_INET, 0, "192.0.2.100")
	send(unix.AF_INET6, dsB, "::ffff:192.0.2.100")
	for _, chain := range []string{"output", "postrouting", "dualstack_witness"} {
		counts, err := dsCounts(p, chain)
		must(err)
		want := []uint64{0, 2}
		if chain == "dualstack_witness" {
			want = []uint64{1, 1}
		}
		if !slices.Equal(counts, want) {
			t.Fatalf("mechanical %s: got %v want %v", chain, counts, want)
		}
		t.Logf("%s: %v", chain, counts)
	}
	must(s.rollback(nil))
}

func TestDualStackGuest(t *testing.T) {
	cg := os.Getenv("BYWAY_DUALSTACK_GROUP")
	if cg == "" {
		t.Skip("offline dual-stack CD only")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ip := func(args ...string) string {
		t.Helper()
		b, err := exec.Command("/usr/sbin/ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %v: %s (%v)", args, b, err)
		}
		return strings.TrimSpace(string(b))
	}
	out, err := exec.Command("/usr/bin/systemd-detect-virt", "--vm").Output()
	if err != nil || (string(out) != "qemu\n" && string(out) != "kvm\n") ||
		os.Geteuid() != 0 || os.Getenv("BYWAY_IPV6_LAB") != "disposable-qemu" ||
		!regexp.MustCompile(`^/sys/fs/cgroup/byway-dualstack\.[[:alnum:]]{8}$`).MatchString(cg) ||
		os.Args[0] != "/mnt/dual.test" {
		t.Fatal("requires guarded guest CD and group")
	}
	out, err = exec.Command("/usr/bin/findmnt", "-rn", "-M", "/mnt", "-t", "iso9660", "-o", "OPTIONS").Output()
	must(err)
	if !strings.Contains(","+strings.TrimSpace(string(out))+",", ",ro,") {
		t.Fatal("requires read-only ISO")
	}
	outer, e1 := os.Readlink("/proc/self/fd/3")
	current, e2 := os.Readlink("/proc/self/ns/net")
	if e1 != nil || e2 != nil || !strings.HasPrefix(outer, "net:[") || outer == current ||
		len(strings.Split(ip("-o", "link", "show"), "\n")) != 3 {
		t.Fatal("requires distinct fixture topology")
	}
	ns := os.NewFile(3, "outer-netns")
	unix.CloseOnExec(3)
	defer ns.Close()
	member, err := os.ReadFile("/proc/self/cgroup")
	must(err)
	phase := os.Getenv("BYWAY_DUALSTACK_PHASE")
	if phase == "launch-v7" || dsLaunchV8() {
		must(netlink.SetSocketTimeout(dsRoamAge))
		if os.Getenv("BYWAY_DUALSTACK_LOSS_ACTION") != "" {
			must(dsLaunchV7Diagnostic(cg, current, strings.TrimSpace(string(member))))
			return
		}
	}
	if phase == "observer-loss" || phase == "orderly-stop" || phase == "ipv6-notify" || phase == "runtime" || phase == "launch-v4" {
		must(netlink.SetSocketTimeout(dsRoamAge))
		if os.Getenv("BYWAY_DUALSTACK_LOSS_ACTION") != "" {
			if phase == "launch-v4" {
				must(dsLaunchV4Diagnostic(cg, current, strings.TrimSpace(string(member))))
			} else {
				must(dsLossDiagnostic(cg, current, strings.TrimSpace(string(member))))
			}
			return
		}
	}
	if strings.TrimSpace(string(member)) != "0::"+strings.TrimPrefix(cg, "/sys/fs/cgroup")+"/control" {
		t.Fatal("not in fixture controller group")
	}
	direct := cg + "/direct"
	info, err := os.Stat(direct)
	must(err)
	dl, err := netlink.LinkByName("direct")
	must(err)
	cfg := dsConfig()
	must(cfg.validate(time.Second))

	if phase == "tcp" || phase == "observer-loss" || phase == "orderly-stop" || phase == "ipv6-notify" || phase == "runtime" || phase == "launch-v4" || phase == "launch-v7" || dsLaunchV8() {
		dsRoamingGuest(t, cg, ns, info, dl.Attrs().Index, cfg)
		return
	}

	for _, epoch := range []string{"v4first", "v6first"} {
		if !t.Run(epoch, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			p := &m1Policy{cfg: &Config{Interface: "direct", M1: cfg},
				enroll: m1Socket(info.Sys().(*syscall.Stat_t).Ino)}
			p.enroll[0].(*expr.Socket).Level = 2
			s := evStage{plan: dsIPv6Plan(uint32(dl.Attrs().Index))}
			var hook *dsChild
			stop6 := func() error {
				h := hook
				hook = nil
				if h == nil {
					return s.rollback(nil)
				}
				// Request detach by closing the holder's input, but
				// withdraw owned routing even if the holder stalls.
				request := h.in.Close()
				withdrawal := s.rollback(nil)
				return errors.Join(request, withdrawal, h.cmd.Wait())
			}
			stop4 := func() error {
				// M1 owns deletion ordering; verify full reservation absence afterward.
				var table string
				if p.nft != nil {
					table = p.nft.table.Name
				}
				if err := p.stop(); err != nil {
					return err
				}
				if table != "" {
					n, err := nftables.New()
					if err != nil {
						return err
					}
					tables, err := n.ListTables()
					if err != nil {
						return err
					}
					for _, got := range tables {
						if got.Family == nftables.TableFamilyIPv4 && got.Name == table {
							return fmt.Errorf("owned IPv4 nft table remains")
						}
					}
				}
				_, ready, err := p.check()
				if ready {
					return fmt.Errorf("IPv4 reservation remains")
				}
				return err
			}
			defer func() {
				if err := errors.Join(stop4(), stop6()); err != nil {
					t.Errorf("cleanup uncertain; discard overlay: %v", err)
				}
			}()
			ready := func() (bool, bool, error) {
				currentGroup, err := os.Stat(direct)
				if err != nil || !os.SameFile(info, currentGroup) {
					return false, false, fmt.Errorf("direct cgroup unavailable or replaced: %v", err)
				}
				_, ready4, err := p.check()
				if err != nil {
					return false, false, err
				}
				if p.nft != nil {
					intact, e := p.nft.intact()
					if e != nil {
						return false, false, e
					}
					ready4 = ready4 && intact
				} else {
					ready4 = false
				}
				if err := s.check(s.routeOwned, s.ruleOwned); err != nil {
					return false, false, err
				}
				if hook != nil {
					fd, err := unix.PidfdOpen(hook.cmd.Process.Pid, 0)
					if err != nil {
						return false, false, err
					}
					n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
					_ = unix.Close(fd)
					if err != nil || n != 0 {
						return false, false, fmt.Errorf("link holder not live: poll=%d err=%v", n, err)
					}
				}
				return ready4, s.routeOwned && s.ruleOwned && hook != nil, nil
			}
			partial := func(want4, want6 bool) {
				a, b, err := ready()
				must(err)
				if a != want4 || b != want6 || dsAdmit(a, b, func() error {
					t.Fatal("partial startup invoked launcher")
					return nil
				}) == nil {
					t.Fatal("partial startup did not refuse")
				}
				t.Logf("partial startup refused before exec: v4=%t v6=%t", a, b)
			}
			start4 := func() {
				must(p.reconcile())
				must(dsWitness(p))
			}
			start6 := func() {
				must(s.install(nil))
				cmd := exec.Command("/mnt/loader", direct)
				cmd.ExtraFiles = []*os.File{ns}
				var err error
				hook, err = dsStart(cmd)
				must(err)
				must(hook.expect("DUALSTACK_LINK_READY"))
			}
			if epoch == "v4first" {
				start4()
				partial(true, false)
				start6()
			} else {
				start6()
				partial(false, true)
				start4()
			}
			for _, test := range []struct {
				mark  uint32
				table string
			}{{dsE, "254"}, {dsB | dsE, "1818"}, {dsB | dsM, "1717"}, {dsB, "1818"}} {
				r := ip("-4", "-N", "route", "get", "fibmatch", dsTarget4.String(), "mark", fmt.Sprintf("%#x", test.mark))
				if strings.Contains(" "+r+" ", " table "+test.table+" ") != (test.table != "254") ||
					test.table == "254" && strings.Contains(" "+r+" ", " table ") {
					t.Fatalf("counterfactual mark %#x: expected table %s: %s", test.mark, test.table, r)
				}
				t.Logf("counterfactual lookup only mark=%#x: %s", test.mark, r)
			}
			launch := func(group, name string) (child *dsChild) {
				a, b, err := ready()
				must(err)
				must(dsAdmit(a, b, func() error {
					child, err = dsStart(exec.Command("/bin/bash", "/mnt/launch.sh", cg, group, name))
					return err
				}))
				return
			}
			if epoch == "v4first" {
				a, b, err := ready()
				must(err)
				must(dsAdmit(a, b, func() error {
					cmd := exec.Command("/bin/bash", "/mnt/launch.sh", cg, "absent", "absent")
					cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
					var exit *exec.ExitError
					if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != 42 {
						return fmt.Errorf("expected absent placement refusal: %v", err)
					}
					return nil
				}))
				for _, c := range [][2]string{{"host", "host"}, {"control", "unmanaged"}} {
					run := func() {
						child := launch(c[0], c[1])
						defer func() { must(child.close()) }()
						must(child.expect("READY"))
						must(child.stage("control"))
					}
					run()
				}
			}
			child := launch("direct", epoch)
			defer func() {
				must(child.close())
				procs, err := os.ReadFile(direct + "/cgroup.procs")
				must(err)
				if len(procs) != 0 {
					t.Fatal("direct group did not drain; refuse another epoch")
				}
			}()
			must(child.expect("READY"))
			must(child.stage("start"))
			must(child.stage("child"))
			for _, chain := range []string{"output", "postrouting", "dualstack_witness"} {
				counts, err := dsCounts(p, chain)
				must(err)
				want := []uint64{0, 8}
				if chain == "dualstack_witness" {
					want = []uint64{4, 4}
				}
				if !slices.Equal(counts, want) {
					t.Fatalf("%s counters got %v want %v", chain, counts, want)
				}
				t.Logf("%s counts %v", chain, counts)
			}
			if epoch == "v4first" {
				must(stop4())
			} else {
				must(stop6())
			}
			must(child.stage("middle"))
			if epoch == "v4first" {
				must(stop6())
			} else {
				counts, err := dsCounts(p, "dualstack_witness")
				must(err)
				if !slices.Equal(counts, []uint64{8, 4}) {
					t.Fatalf("after v6 withdrawal: expected only M, got %v", counts)
				}
				must(stop4())
			}
			must(child.stage("end"))
			t.Logf("same-PID withdrawal phases complete: pid=%d", child.cmd.Process.Pid)
		}) {
			return // never open a new epoch after an uncertain failure
		}
	}
	t.Run("roaming", func(t *testing.T) { dsRoamingGuest(t, cg, ns, info, dl.Attrs().Index, cfg) })
}
