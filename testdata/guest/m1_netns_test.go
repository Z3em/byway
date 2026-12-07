package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestM1Namespace(t *testing.T) {
	if os.Getenv("BYWAY_M1_NETNS") != "1" {
		t.Skip("set BYWAY_M1_NETNS=1 to run disposable user/network namespaces")
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	parentNetNS, err := os.Open("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer parentNetNS.Close()
	args := []string{"--user", "--map-root-user", "--net"}
	if os.Getenv("BYWAY_M2_GUEST") == "1" {
		m2CheckGuest(t)
		args = []string{"--net"}
	}
	cmd := exec.CommandContext(ctx, "unshare", append(args, bin, "-test.run=^TestM1NamespaceChild$", "-test.v")...)
	cmd.Env = append(os.Environ(), "BYWAY_M1_NS_PARENT="+nsIdentity(t))
	cmd.ExtraFiles = []*os.File{parentNetNS}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated test: %v\n%s", err, out)
	} else {
		t.Logf("%s", out)
	}
}

func nsCommand(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
	return string(out)
}

// Verify distinct network namespaces before executing any fixture commands
// even if invoked directly with the child environment variable.
func nsIdentity(t *testing.T) string {
	t.Helper()
	own, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	return own
}

func nsCheck(t *testing.T, parent string) {
	t.Helper()
	if !strings.HasPrefix(parent, "net:[") || nsIdentity(t) == parent {
		t.Fatal("fixture requires independent network namespace")
	}
}

func nsPeer(t *testing.T) string {
	t.Helper()
	peer := exec.Command("unshare", "--net", "sleep", "30")
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Process.Kill(); _ = peer.Wait() })
	pid := fmt.Sprint(peer.Process.Pid)
	selfNS := nsIdentity(t)
	deadline := time.Now().Add(time.Second)
	for {
		ns, err := os.Readlink("/proc/" + pid + "/ns/net")
		if err == nil && ns != selfNS {
			return pid
		}
		if time.Now().After(deadline) {
			t.Fatal("peer namespace did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func nsM1Policy() *m1Policy {
	return &m1Policy{cfg: &Config{Interface: "direct", M1: &M1Config{
		Priority: 217, Table: 1717, Mark: 0x100, Mask: 0x300, Passthrough: []string{"198.18.0.53/32"},
	}}, enroll: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		m1Bits(m1U32(0x20), m1U32(0)), m1Cmp(expr.CmpOpEq, m1U32(0x20)),
	}}
}

func TestM1RecoveryChild(t *testing.T) {
	mode := os.Getenv("BYWAY_M1_RECOVERY_CHILD")
	if mode == "" {
		t.Skip("started by recovery fixture")
	}
	parent := os.Getenv("BYWAY_M1_NS_PARENT")
	nsCheck(t, parent)
	// Require both the outer (host) namespace and the actual fixture namespace
	// as inherited handles before applying any policy in this process.
	outside, err := os.Readlink("/proc/self/fd/3")
	if err != nil || outside != parent {
		t.Fatal("recovery requires the outer namespace FD")
	}
	inside, err := os.Readlink("/proc/self/fd/4")
	if err != nil || inside != nsIdentity(t) {
		t.Fatal("recovery requires the fixture namespace FD")
	}
	p := nsM1Policy()
	err = p.reconcile()
	if mode == "refuse" {
		if err == nil || !strings.Contains(err.Error(), "RPDB conflict") || p.nft != nil || p.rule || p.route != nil {
			_ = p.stop()
			t.Fatalf("restart did not refuse policy residue: %v", err)
		}
		fmt.Print("blocked\n")
		return
	}
	if mode != "serve" || err != nil {
		_ = p.stop()
		t.Fatalf("publish recovery fixture: mode %q: %v", mode, err)
	}
	defer func() {
		if err := p.stop(); err != nil {
			t.Error(err)
		}
	}()
	fmt.Print("ready\n")
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}

func nsCrashRecovery(t *testing.T, bin string, ip func(string) string, probes func(string)) {
	t.Helper()
	outside, err := os.Open("/proc/self/fd/3")
	if err != nil {
		t.Fatal(err)
	}
	defer outside.Close()
	inside, err := os.Open("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer inside.Close()
	start := func(mode, want string) (*exec.Cmd, io.WriteCloser) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		t.Cleanup(cancel)
		cmd := exec.CommandContext(ctx, bin, "-test.run=^TestM1RecoveryChild$")
		cmd.Env = append(os.Environ(), "BYWAY_M1_RECOVERY_CHILD="+mode)
		cmd.ExtraFiles = []*os.File{outside, inside}
		cmd.Stderr = os.Stderr
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = stdin.Close()
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		})
		reply := make([]byte, len(want))
		if _, err := io.ReadFull(stdout, reply); err != nil || string(reply) != want {
			t.Fatalf("recovery subprocess %s did not report %q: %q, %v", mode, want, reply, err)
		}
		return cmd, stdin
	}
	rulesBefore, routesBefore := ip("-4 rule show"), ip("-4 route show table all")
	probes("10.77.2.2")
	owner, _ := start("serve", "ready\n")
	probes("10.77.1.2")
	rulesActive, routesActive := ip("-4 rule show"), ip("-4 route show table all")
	if rulesActive == rulesBefore || routesActive == routesBefore {
		t.Fatal("recovery test did not publish the owned IP rule and route")
	}
	if err := owner.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	var killed *exec.ExitError
	if err := owner.Wait(); !errors.As(err, &killed) || killed.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("unexpected owner exit after forced crash: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := m1NFTAvailable()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("socket-owned nft table survived owner exit: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ip("-4 rule show") != rulesActive || ip("-4 route show table all") != routesActive {
		t.Fatal("crash did not leave the expected IP rule and route residue")
	}
	probes("10.77.2.2") // fresh traffic after crash; no conntrack flush
	t.Log("SIGKILL removed the nft table; fresh flows used host policy with route/rule residue still present")
	blocked, _ := start("refuse", "blocked\n")
	if err := blocked.Wait(); err != nil {
		t.Fatal(err)
	}
	if ip("-4 rule show") != rulesActive || ip("-4 route show table all") != routesActive {
		t.Fatal("refused restart unexpectedly modified reserved state")
	}
	t.Log("a fresh process refused the residue without modifying it")

	// Emulate the documented operator rollback: positively identify the
	// original objects before deleting them, never flush the reserved table.
	p := nsM1Policy()
	topology, routes, err := m1Observe(p.cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg := *p.cfg.M1
	route := m1Route(cfg, topology)
	if found, err := m1Table(cfg, routes, route); err != nil || !found {
		t.Fatalf("cannot identify the exact stranded route: %v", err)
	}
	rules, err := m1ReadRules()
	if err != nil {
		t.Fatal(err)
	}
	if found, err := m1RuleRemovable(cfg, rules); err != nil || !found {
		t.Fatalf("cannot identify the exact stranded rule: %v", err)
	}
	if err := netlink.RuleDel(m1Rule(cfg)); err != nil {
		t.Fatal(err)
	}
	if err := netlink.RouteDel(route); err != nil {
		t.Fatal(err)
	}
	if ip("-4 rule show") != rulesBefore || ip("-4 route show table all") != routesBefore {
		t.Fatal("manual cleanup did not restore the precrash host policy")
	}
	restarted, stdin := start("serve", "ready\n")
	probes("10.77.1.2")
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := m1NFTAvailable(); err != nil {
		t.Fatal(err)
	}
	if ip("-4 rule show") != rulesBefore || ip("-4 route show table all") != routesBefore {
		t.Fatal("clean stop after restart did not restore precrash policy")
	}
	probes("10.77.2.2")
	t.Log("exact cleanup permitted restart and clean stop restored the baseline")
}

func TestM1NamespaceChild(t *testing.T) {
	if os.Getenv("BYWAY_M1_NS_PARENT") == "" {
		t.Skip("started by namespace harness")
	}
	nsCheck(t, os.Getenv("BYWAY_M1_NS_PARENT"))
	// Require the harness to have passed a genuine parent namespace FD.
	// The environment string alone is not a guard for Sysctl/netlink writes.
	parentLink, err := os.Readlink("/proc/self/fd/3")
	if err != nil || parentLink != os.Getenv("BYWAY_M1_NS_PARENT") {
		t.Fatal("fixture requires the harness parent namespace FD")
	}
	ip := func(args string) string { return nsCommand(t, "ip", strings.Fields(args)...) }
	peerPID, selfNS := nsPeer(t), nsIdentity(t)
	pip := func(args string) string {
		return nsCommand(t, "nsenter", append([]string{"-t", peerPID, "-n", "--", "ip"}, strings.Fields(args)...)...)
	}
	ip("link set lo up")
	pip("link set lo up")
	for i, link := range []string{"direct", "vpn"} {
		dev := link + "p"
		ip("link add " + link + " type veth peer name " + dev)
		ip("link set " + dev + " netns " + peerPID)
		pip(fmt.Sprintf("addr add 10.77.%d.1/24 dev %s", i+1, dev))
		pip("link set " + dev + " up")
		ip(fmt.Sprintf("addr add 10.77.%d.2/24 dev %s", i+1, link))
		ip("link set " + link + " up")
	}
	pip("addr add 198.18.0.1/32 dev lo")
	pip("addr add 198.18.0.2/32 dev lo")
	pip("addr add 198.18.0.53/32 dev lo")
	pip("-6 addr add 2001:db8:1::1/128 dev lo nodad")
	pip("-6 addr add 2001:db8:2::1/64 dev vpnp nodad")
	ip("-6 addr add 2001:db8:2::2/64 dev vpn nodad")
	ip("-6 route add default via 2001:db8:2::1")
	ip("route add default via 10.77.1.1 dev direct")
	ip("route add default via 10.77.2.1 dev vpn table 51820")
	ip("rule add priority 900 lookup main suppress_prefixlength 0")
	vpnRule := func(op, mark string) { ip("rule " + op + " priority 1000 not fwmark " + mark + " lookup 51820") }
	vpnRule("add", "0xca6c")
	ip("route add 198.18.0.2/32 via 10.77.1.1 dev direct")

	forwardPID := nsPeer(t)
	fip := func(args string) string {
		return nsCommand(t, "nsenter", append([]string{"-t", forwardPID, "-n", "--", "ip"}, strings.Fields(args)...)...)
	}
	ip("link add transit type veth peer name transitp")
	ip("link set transitp netns " + forwardPID)
	ip("addr add 10.77.3.1/24 dev transit")
	ip("link set transit up")
	fip("addr add 10.77.3.2/24 dev transitp")
	fip("link set transitp up")
	fip("route add default via 10.77.3.1")
	pip("route add 10.77.3.0/24 via 10.77.1.2 dev directp")
	// This sysctl is per-network-namespace; nsCheck ran before mutations.
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0); err != nil {
		t.Fatal(err)
	}

	bin, _ := os.Executable()
	server := exec.Command("nsenter", "-t", peerPID, "-n", "--", bin, "-test.run=^TestM1EchoChild$")
	server.Env = append(os.Environ(), "BYWAY_M1_ECHO="+selfNS)
	log, err := server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	server.Stderr = os.Stderr
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Process.Kill(); _ = server.Wait() }()
	ready := make([]byte, len("ready\n"))
	if _, err := io.ReadFull(log, ready); err != nil || string(ready) != "ready\n" {
		t.Fatalf("server not ready: %q, %v", ready, err)
	}
	listenM1Echo(t, "tcp4", "127.0.0.53:53")
	listenM1Echo(t, "udp4", "127.0.0.53:53")

	p := nsM1Policy()
	defer func() {
		if err := p.stop(); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	}()
	probes := func(expectDirect string) {
		for _, proto := range []string{"tcp4", "udp4", "unconnected"} {
			nsProbe(t, proto, "198.18.0.1:53", 0x20, "", expectDirect)
			nsProbe(t, proto, "198.18.0.1:53", 0, "", "10.77.2.2")
		}
	}
	probes("10.77.2.2")

	// Scope of observed conflict checks, including a colliding inverted selector
	// and foreign identities at the chosen priority/table.
	for _, conflict := range []string{"rule add priority 217 lookup 111", "rule add priority 1001 not fwmark 0xc96c table 51820",
		"route add blackhole 192.0.2.0/24 table 1717"} {
		ip(conflict)
		if err := p.reconcile(); err == nil || p.nft != nil || p.rule || p.route != nil {
			t.Fatalf("did not reject pre-existing conflict %q: %v", conflict, err)
		}
		ip(strings.Replace(conflict, " add ", " del ", 1))
	}

	apply := func() {
		t.Helper()
		if err := p.reconcile(); err != nil {
			t.Fatal(err)
		}
		if p.nft == nil {
			t.Fatal("no publication")
		}
	}
	// A malformed fixture enrollment expression must fail atomically and
	// roll back the already-installed route/rule.
	enroll := p.enroll
	p.enroll = []expr.Any{m1Cmp(expr.CmpOpEq, make([]byte, 17))}
	if err := p.reconcile(); err == nil || p.nft != nil || p.rule || p.route != nil {
		t.Fatalf("failed publication did not roll back: %v", err)
	}
	if out := ip("rule show"); strings.Contains(out, "1717") {
		t.Fatalf("failed publication left RPDB state: %s", out)
	}
	if err := m1NFTAvailable(); err != nil {
		t.Fatal(err)
	}
	t.Run("kernel accepts socket renderer without cgroup writes", func(t *testing.T) {
		p.enroll = m1Socket(0xfedcba9876543210)
		if err := p.reconcile(); err != nil {
			t.Fatal(err)
		}
		if err := p.stop(); err != nil {
			t.Fatal(err)
		}
	})
	p.enroll = enroll
	apply()
	stable := p.nft
	apply()
	if p.nft != stable {
		t.Fatal("stable reconcile unexpectedly republished")
	}
	foreignNFT := &nftables.Conn{}
	foreignNFT.DelTable(p.nft.table)
	if err := foreignNFT.Flush(); err == nil {
		t.Fatal("second netlink socket unexpectedly deleted M1 table")
	}
	conflictNFT := &nftables.Conn{}
	conflictTable := conflictNFT.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: m1NFTPrefix + "foreign"})
	if err := conflictNFT.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := p.reconcile(); err == nil || p.nft != nil {
		t.Fatal("did not degrade on foreign reserved nft table")
	}
	if _, err := conflictNFT.ListTable(conflictTable.Name); err != nil {
		t.Fatalf("lost foreign nft table: %v", err)
	}
	conflictNFT.DelTable(conflictTable)
	if err := conflictNFT.Flush(); err != nil {
		t.Fatal(err)
	}
	apply()
	watchNFT := &nftables.Conn{}
	watchTable := watchNFT.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "fixture_observer"})
	watchChain := watchNFT.AddChain(&nftables.Chain{Name: "observe", Table: watchTable, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityRef(99)})
	watchNFT.AddRule(&nftables.Rule{Table: watchTable, Chain: watchChain, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1}, m1Cmp(expr.CmpOpEq, m1U32(0x120)), &expr.Counter{},
	}})
	// Deliberately put the M1 value on forwarded packets to verify that
	// postrouting's local socket/source checks do not trust packet mark alone.
	transit, err := netlink.LinkByName("transit")
	if err != nil {
		t.Fatal(err)
	}
	pre := watchNFT.AddChain(&nftables.Chain{Name: "transit_mark", Table: watchTable, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityRef(-90)})
	watchNFT.AddRule(&nftables.Rule{Table: watchTable, Chain: pre, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIF, Register: 1}, m1Cmp(expr.CmpOpEq, m1U32(uint32(transit.Attrs().Index))),
		&expr.Immediate{Register: 1, Data: m1U32(0x120)}, &expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: 1},
	}})
	dnat := watchNFT.AddChain(&nftables.Chain{Name: "host_redirect", Table: watchTable, Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityRef(-100)})
	watchNFT.AddRule(&nftables.Rule{Table: watchTable, Chain: dnat, Exprs: []expr.Any{
		m1IPLoad(16), m1Cmp(expr.CmpOpEq, []byte{198, 18, 0, 90}),
		&expr.Immediate{Register: 1, Data: []byte{198, 18, 0, 1}},
		&expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1},
	}})
	watchNFT.AddRule(&nftables.Rule{Table: watchTable, Chain: watchChain, Exprs: []expr.Any{
		&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1}, m1Cmp(expr.CmpOpEq, []byte{1}),
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1}, m1Cmp(expr.CmpOpEq, m1U32(0x20)), &expr.Counter{},
	}})
	if err := watchNFT.Flush(); err != nil {
		t.Fatal(err)
	}
	probes("10.77.1.2")
	readCounters := func(c *nftables.Conn, table *nftables.Table, chain *nftables.Chain) []uint64 {
		t.Helper()
		rules, err := c.GetRules(table, chain)
		if err != nil {
			t.Fatal(err)
		}
		var counts []uint64
		for _, rule := range rules {
			for _, e := range rule.Exprs {
				if counter, ok := e.(*expr.Counter); ok {
					counts = append(counts, counter.Packets)
				}
			}
		}
		return counts
	}
	if seen := readCounters(watchNFT, watchTable, watchChain); len(seen) != 2 || seen[0] == 0 {
		t.Fatalf("no packet observed with both original foreign and M1 mark bits: %v", seen)
	}
	counters := func() []uint64 {
		return readCounters(p.nft.conn, p.nft.table, &nftables.Chain{Name: "postrouting", Table: p.nft.table})
	}
	outputCounters := func() []uint64 {
		return readCounters(p.nft.conn, p.nft.table, &nftables.Chain{Name: "output", Table: p.nft.table})
	}
	probeExempt := func(mark int) {
		t.Helper()
		outBefore, natBefore := outputCounters(), counters()
		for _, proto := range []string{"tcp4", "udp4", "unconnected"} {
			nsProbe(t, proto, "198.18.0.1:53", mark, "", "10.77.1.2")
		}
		if !reflect.DeepEqual(outBefore, outputCounters()) || !reflect.DeepEqual(natBefore, counters()) {
			t.Fatalf("exempt mark %#x hit M1 marking or SNAT", mark)
		}
	}
	probeExempt(0xca6c) // enrolled by the synthetic predicate, guarded by its existing reserved bits
	before := counters()
	if len(before) != 2 || before[0] == 0 || before[1] == 0 {
		t.Fatalf("expected TCP and UDP SNAT: %v", before)
	}
	for _, proto := range []string{"tcp4", "udp4"} {
		nsProbe(t, proto, "198.18.0.53:53", 0x20, "", "10.77.2.2") // explicit resolver passthrough
		nsProbe(t, proto, "198.18.0.90:53", 0x20, "", "10.77.2.2") // host DNAT
		nsProbe(t, proto, "127.0.0.53:53", 0x20, "", "127.0.0.1")
		nsProbe(t, proto, "10.77.2.1:53", 0x20, "", "10.77.2.2") // connected on another interface
		nsProbe(t, proto, "198.18.0.1:53", 0x20, "10.77.1.2", "10.77.1.2")
		nsProbe(t, proto, "198.18.0.1:53", 0, "", "10.77.2.2")
		listenM1EchoMarked(t, proto, "10.77.2.2:5454", 0x20)
	}
	nsProbe(t, "tcp6", "[2001:db8:1::1]:53", 0x20, "", "2001:db8:2::2")
	nsProbe(t, "udp6", "[2001:db8:1::1]:53", 0x20, "", "2001:db8:2::2")
	repliesBefore := readCounters(watchNFT, watchTable, watchChain)
	inbound := exec.Command("nsenter", "-t", peerPID, "-n", "--", bin, "-test.run=^TestM1InboundChild$")
	inbound.Env = append(os.Environ(), "BYWAY_M1_INBOUND="+selfNS)
	if out, err := inbound.CombinedOutput(); err != nil {
		t.Fatalf("inbound reply fixture: %v: %s", err, out)
	}
	repliesAfter := readCounters(watchNFT, watchTable, watchChain)
	if repliesBefore[0] != repliesAfter[0] || repliesBefore[1] >= repliesAfter[1] {
		t.Fatalf("expected replies with original, not M1 mark: %v -> %v", repliesBefore, repliesAfter)
	}
	forward := exec.Command("nsenter", "-t", forwardPID, "-n", "--", bin, "-test.run=^TestM1ForwardChild$")
	forward.Env = append(os.Environ(), "BYWAY_M1_FORWARD="+selfNS)
	if out, err := forward.CombinedOutput(); err != nil {
		t.Fatalf("forwarded traffic fixture: %v: %s", err, out)
	}
	if after := readCounters(watchNFT, watchTable, watchChain); after[0] <= repliesAfter[0] {
		t.Fatalf("no forwarded test packets were observed with M1 bits: %v -> %v", repliesAfter, after)
	}
	if after := counters(); !reflect.DeepEqual(before, after) {
		t.Fatalf("uplink-bound or unmanaged flows hit SNAT: %v -> %v", before, after)
	}

	// Simulate external VPN reconfiguration, including an exception with
	// zero reserved bits. The serialized refresh must replace the policy
	// snapshot, not continue marking with stale exceptions.
	current := "0xca6c"
	for _, mark := range []string{"0xc86c", "0xc84c", "0xca6c"} {
		previous := p.nft
		vpnRule("del", current)
		vpnRule("add", mark)
		apply()
		if p.nft == previous {
			t.Fatalf("did not refresh marking after exception changed to %s", mark)
		}
		switch mark {
		case "0xc86c":
			probeExempt(0xc86c) // enrolled, requires the generated raw-mark return
			// Leave marking published while the M1 lookup falls through.
			// Ordinary traffic must still select the VPN; the original
			// exception must still skip it.
			if err := netlink.RouteDel(p.route); err != nil {
				t.Fatal(err)
			}
			probeExempt(0xc86c)
			outBefore := outputCounters()
			probes("10.77.2.2")
			if outAfter := outputCounters(); len(outAfter) != 2 || outAfter[0] <= outBefore[0] || outAfter[1] <= outBefore[1] {
				t.Fatalf("fallthrough did not exercise M1 marking: %v -> %v", outBefore, outAfter)
			}
			apply()
		case "0xc84c":
			probeExempt(0xc84c) // unmanaged
		}
		probes("10.77.1.2")
		current = mark
	}

	// A newly connected host route becomes an exclusion, without hardcoded
	// address ranges. Removing it allows direct traffic again.
	ip("route add 198.18.0.1/32 dev vpn table 888")
	apply()
	probes("10.77.2.2")
	ip("route del 198.18.0.1/32 dev vpn table 888")
	apply()
	probes("10.77.1.2")
	ip("link set direct down")
	if err := p.reconcile(); err == nil || p.nft != nil {
		t.Fatalf("did not degrade on link loss: %v", err)
	}
	probes("10.77.2.2")
	ip("link set direct up")
	if !strings.Contains(ip("route show default"), "10.77.1.1") {
		ip("route add default via 10.77.1.1 dev direct")
	}
	apply()
	probes("10.77.1.2")
	ip("rule add priority 1001 not fwmark 0xc96c table 51820")
	if err := p.reconcile(); err == nil || p.nft != nil {
		t.Fatalf("did not degrade on new conflict: %v", err)
	}
	if out := ip("rule show"); !strings.Contains(out, "1001:") {
		t.Fatalf("lost foreign rule: %s", out)
	}
	ip("rule del priority 1001")
	apply()
	// A foreign route in the reserved table forces degradation, but must
	// not block removal of our exact rule or route, or be removed on retry.
	ip("route add blackhole 192.0.2.0/24 table 1717")
	if err := p.reconcile(); err == nil || p.nft != nil || p.rule || p.route != nil {
		t.Fatalf("reserved-table conflict did not quiesce fully: %v", err)
	}
	if routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: 1717}, netlink.RT_FILTER_TABLE); err != nil ||
		len(routes) != 1 || routes[0].Type != unix.RTN_BLACKHOLE {
		t.Fatalf("cleanup did not preserve foreign route: %v, %v", routes, err)
	}
	if rules := ip("rule show"); strings.Contains(rules, "217:") {
		t.Fatalf("cleanup left the M1 RPDB rule: %s", rules)
	}
	ip("route del blackhole 192.0.2.0/24 table 1717")
	if err := p.stop(); err != nil {
		t.Fatal(err)
	}
	if routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: 1717}, netlink.RT_FILTER_TABLE); err != nil || len(routes) != 0 {
		t.Fatalf("cleanup retry found leftover routes: %v, %v", routes, err)
	}
	if rules := ip("rule show"); strings.Contains(rules, "217:") {
		t.Fatalf("cleanup retry found the M1 RPDB rule: %s", rules)
	}
	probes("10.77.2.2")
	if err := m1NFTAvailable(); err != nil {
		t.Fatal(err)
	}
	t.Run("forced crash, residue refusal, and restart", func(t *testing.T) {
		nsCrashRecovery(t, bin, ip, probes)
	})
	if os.Getenv("BYWAY_M2_GUEST") == "1" {
		t.Run("M2 self-move then privilege drop before first socket", m2GuestFixture)
	}
}

func nsMark(mark int) func(string, string, syscall.RawConn) error {
	if mark == 0 {
		return nil
	}
	return func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		err := raw.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
		})
		return errors.Join(err, sockErr)
	}
}

func nsProbe(t *testing.T, proto, remote string, mark int, source, want string) {
	t.Helper()
	control := nsMark(mark)
	var reply string
	if proto == "unconnected" {
		lc := net.ListenConfig{Control: control}
		c, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		dst, err := net.ResolveUDPAddr("udp4", remote)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := c.WriteTo([]byte("x"), dst); err != nil {
			t.Fatal(err)
		}
		var b [128]byte
		n, _, err := c.ReadFrom(b[:])
		if err != nil {
			t.Fatalf("unconnected UDP %s mark %#x: %v", remote, mark, err)
		}
		reply = string(b[:n])
	} else {
		d := net.Dialer{Timeout: time.Second, Control: control}
		if source != "" {
			if strings.HasPrefix(proto, "tcp") {
				d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(source)}
			} else {
				d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(source)}
			}
		}
		c, err := d.Dial(proto, remote)
		if err != nil {
			t.Fatalf("%s %s mark %#x: %v", proto, remote, mark, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		var b [128]byte
		n, err := c.Read(b[:])
		if err != nil {
			t.Fatalf("%s %s mark %#x: %v", proto, remote, mark, err)
		}
		reply = string(b[:n])
	}
	if reply != want {
		t.Fatalf("%s %s mark %#x: peer saw %s, want %s", proto, remote, mark, reply, want)
	}
}

func TestM1InboundChild(t *testing.T) {
	if os.Getenv("BYWAY_M1_INBOUND") == "" {
		t.Skip("started by namespace harness")
	}
	nsCheck(t, os.Getenv("BYWAY_M1_INBOUND"))
	for _, proto := range []string{"tcp4", "udp4"} {
		nsProbe(t, proto, "10.77.2.2:5454", 0, "198.18.0.1", "198.18.0.1")
	}
}

func TestM1ForwardChild(t *testing.T) {
	if os.Getenv("BYWAY_M1_FORWARD") == "" {
		t.Skip("started by namespace harness")
	}
	nsCheck(t, os.Getenv("BYWAY_M1_FORWARD"))
	for _, proto := range []string{"tcp4", "udp4"} {
		nsProbe(t, proto, "198.18.0.2:53", 0, "", "10.77.3.2")
	}
}

func TestM1EchoChild(t *testing.T) {
	if os.Getenv("BYWAY_M1_ECHO") == "" {
		t.Skip("started by namespace harness")
	}
	nsCheck(t, os.Getenv("BYWAY_M1_ECHO"))
	for _, proto := range []string{"tcp4", "udp4", "tcp6", "udp6"} {
		addr := "0.0.0.0:53"
		if proto == "tcp6" {
			addr = "[::]:53"
		} else if proto == "udp6" {
			addr = "[2001:db8:1::1]:53"
		}
		listenM1Echo(t, proto, addr)
	}
	// Server must reply with the address queried. Wildcard UDP would pick
	// a source based on the reverse route, so the UDP fixture binds each IP.
	fmt.Println("ready")
	time.Sleep(29 * time.Second)
}

func listenM1Echo(t *testing.T, proto, addr string) {
	t.Helper()
	listenM1EchoMarked(t, proto, addr, 0)
}

func listenM1EchoMarked(t *testing.T, proto, addr string, mark int) {
	t.Helper()
	lc := net.ListenConfig{Control: nsMark(mark)}
	if strings.HasPrefix(proto, "tcp") {
		l, err := lc.Listen(context.Background(), proto, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					var b [1]byte
					if _, err := io.ReadFull(c, b[:]); err == nil {
						host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
						_, _ = io.WriteString(c, host)
					}
				}()
			}
		}()
		return
	}
	if addr == "0.0.0.0:53" {
		for _, a := range []string{"198.18.0.1", "198.18.0.2", "198.18.0.53", "10.77.2.1"} {
			listenM1Echo(t, proto, a+":53")
		}
		return
	}
	c, err := lc.ListenPacket(context.Background(), proto, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		var b [128]byte
		for {
			_, src, err := c.ReadFrom(b[:])
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(src.String())
			_, _ = c.WriteTo([]byte(host), src)
		}
	}()
}
