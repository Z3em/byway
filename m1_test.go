package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestM1Config(t *testing.T) {
	dir := t.TempDir()
	path, app := filepath.Join(dir, "test.toml"), filepath.Join(dir, "app")
	if err := os.WriteFile(app, nil, 0700); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("interface = 'fixture'\napps = [%q]\n", app)
	policy := "[m1]\npriority = 217\ntable = 1717\nmark = 0x100\nmask = 0x300\npassthrough = ['198.51.100.53/32']\n"
	read := func(body string) (*Config, error) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return LoadConfig(path)
	}
	if cfg, err := read(base + "legacy_unknown_key = 1\n"); err != nil || cfg.M1 != nil {
		t.Fatalf("legacy changed: %+v, %v", cfg, err)
	}
	c, err := read(base + policy)
	if err != nil || c.M1.Mark != 0x100 {
		t.Fatalf("valid M1 config: %+v, %v", c, err)
	}
	for _, tt := range []struct{ from, to string }{
		{"priority = 217", "priority = 0"}, {"priority = 217", "priority = 32766"},
		{"table = 1717", "table = 100"}, {"table = 1717", "table = 254"},
		{"mark = 0x100", "mark = 0"}, {"mask = 0x300", "mask = 0x400"},
		{"198.51.100.53/32", "198.51.100.53/24"}, {"198.51.100.53/32", "2001:db8::/32"},
		{"198.51.100.53/32", "0.0.0.0/0"}, {"[m1]", "[m1]\nunknown = 1"}, {"mask = 0x300", ""},
	} {
		if _, err := read(base + strings.Replace(policy, tt.from, tt.to, 1)); err == nil {
			t.Errorf("accepted invalid replacement %q -> %q", tt.from, tt.to)
		}
	}
	if _, err := read(base + "reconcile = '-1s'\n" + policy); err == nil {
		t.Error("accepted negative M1 poll interval")
	}
	next := *c
	next.Reconcile.Duration = time.Second
	if err := m1Reload(c, &next); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.M1 = nil },
		func(c *Config) { c.M1.Priority-- },
		func(c *Config) { c.M1.Passthrough = nil },
		func(c *Config) { c.Interface = "other" },
		func(c *Config) { c.Apps = append(c.Apps, "/new-app") },
	} {
		next = *c
		p := *c.M1
		next.M1 = &p
		mutate(&next)
		if err := m1Reload(c, &next); err == nil {
			t.Fatal("accepted immutable reload")
		}
		if c.M1.Priority != 217 || len(c.Apps) != 1 || c.Interface != "fixture" {
			t.Fatal("rejected reload changed last good state")
		}
	}
}

func TestM1RPDBOwnership(t *testing.T) {
	c := M1Config{Priority: 217, Table: 1717, Mark: 0x100, Mask: 0x300}
	local := m1RuleInfo{table: unix.RT_TABLE_LOCAL, protocol: unix.RTPROT_KERNEL, action: unix.FR_ACT_TO_TBL}
	vpn := m1RuleInfo{table: 777, priority: 1000, mark: 0x400, mask: 0x400, extra: true}
	own := m1RuleIdentity(c)
	if found, _, err := m1Rules(c, []m1RuleInfo{local, vpn}, false); err != nil || found {
		t.Fatalf("disjoint VPN selector: %t, %v", found, err)
	}
	if found, _, err := m1Rules(c, []m1RuleInfo{local, own, vpn}, true); err != nil || !found {
		t.Fatalf("valid active state: %t, %v", found, err)
	}
	for _, foreign := range []m1RuleInfo{
		own,
		{table: 444, priority: uint32(c.Priority)},
		{table: 444, priority: uint32(c.Priority - 1)},
		{table: 1717, priority: 1200},
		{gotoPriority: uint32(c.Priority), priority: 1000},
		{table: 777, priority: 1000, mask: ^uint32(0), mark: 0x400, extra: true},
		{table: 51820, priority: 1000, mask: ^uint32(0), mark: 0xc96c, invert: true, action: unix.FR_ACT_TO_TBL},
		{table: 51820, priority: 1000, mask: ^uint32(0), mark: 0xca6c, action: unix.FR_ACT_TO_TBL},
		{table: 51820, priority: 1000, mask: ^uint32(0), mark: 0xca6c, invert: true, action: unix.FR_ACT_TO_TBL, iif: "lo"},
		{table: 51820, priority: 1000, mask: ^uint32(0), mark: 0xca6c, invert: true, action: unix.FR_ACT_TO_TBL, extra: true},
		{table: 51820, priority: 1000, mask: ^uint32(0), mark: 0xca6c, invert: true, action: unix.FR_ACT_BLACKHOLE},
		{table: 51820, priority: 1000, mask: 0x120, mark: 0x420, invert: true, action: unix.FR_ACT_TO_TBL},
	} {
		if _, _, err := m1Rules(c, []m1RuleInfo{local, foreign}, false); err == nil {
			t.Errorf("accepted conflicting foreign policy %+v", foreign)
		}
	}
	exact := m1RuleInfo{table: 51820, priority: 1000, mask: ^uint32(0), mark: 0xca6c, invert: true, action: unix.FR_ACT_TO_TBL}
	if _, exceptions, err := m1Rules(c, []m1RuleInfo{local, exact}, false); err != nil ||
		len(exceptions) != 1 || exceptions[0] != (m1MarkException{0xca6c, ^uint32(0)}) {
		t.Fatalf("expected full-width exception: %v, %v", exceptions, err)
	}
	exempt := exact
	exempt.mark, exempt.mask = 0x20, 0x120
	if _, exceptions, err := m1Rules(c, []m1RuleInfo{local, exact, exempt, exempt}, false); err != nil ||
		len(exceptions) != 2 || exceptions[0] != (m1MarkException{0x20, 0x120}) ||
		exceptions[1] != (m1MarkException{0xca6c, ^uint32(0)}) {
		t.Fatalf("expected sorted, deduplicated mark exceptions: %v, %v", exceptions, err)
	}
	foreign := own
	foreign.extra = true
	if del, err := m1RuleRemovable(c, []m1RuleInfo{foreign}); del || err != nil {
		t.Fatalf("would remove modified/foreign rule: %t, %v", del, err)
	}
	if del, err := m1RuleRemovable(c, []m1RuleInfo{foreign, own}); del || err == nil {
		t.Fatalf("would delete with ambiguous ownership: %t, %v", del, err)
	}
	if del, err := m1RuleRemovable(c, []m1RuleInfo{local, own, vpn}); !del || err != nil {
		t.Fatalf("failed to recognize own rule: %t, %v", del, err)
	}
	inverted := own
	inverted.invert = true
	if found, _, err := m1Rules(c, []m1RuleInfo{local, inverted}, true); found || err == nil {
		t.Fatalf("adopted inverted identity: %t, %v", found, err)
	}
	if del, err := m1RuleRemovable(c, []m1RuleInfo{inverted}); del || err != nil {
		t.Fatalf("would remove inverted identity: %t, %v", del, err)
	}
	if del, err := m1RuleRemovable(c, []m1RuleInfo{inverted, own}); del || err == nil {
		t.Fatalf("would delete with ambiguous inversion: %t, %v", del, err)
	}
}

func TestM1Topology(t *testing.T) {
	network := func(s string) *net.IPNet {
		t.Helper()
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	c := M1Config{Table: 1717, Passthrough: []string{"198.51.100.53/32"}}
	routes := []netlink.Route{
		{Table: 254, LinkIndex: 2, Gw: net.ParseIP("192.0.2.1"), Type: unix.RTN_UNICAST},
		{Table: 254, LinkIndex: 2, Dst: network("192.0.2.0/24"), Scope: netlink.SCOPE_LINK, Type: unix.RTN_UNICAST},
		{Table: 777, LinkIndex: 3, Dst: network("203.0.113.0/24")},
		{Table: 254, LinkIndex: 3, Dst: network("10.20.0.0/24"), Gw: net.ParseIP("192.0.2.3")},
	}
	as := []netlink.Addr{{IPNet: network("192.0.2.2/24")}}
	top, err := m1Plan(c, 2, routes, as)
	if err != nil {
		t.Fatal(err)
	}
	if top.source.String() != "192.0.2.2" || top.gateway.String() != "192.0.2.1" {
		t.Fatalf("unexpected topology: %+v", top)
	}
	for _, dst := range []string{"192.0.2.0/24", "203.0.113.0/24", "198.51.100.53/32", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"} {
		if !slices.Contains(top.excluded, netip.MustParsePrefix(dst)) {
			t.Errorf("missing exclusion %s", dst)
		}
	}
	if slices.Contains(top.excluded, netip.MustParsePrefix("10.20.0.0/24")) {
		t.Fatal("routed private subnet must not be excluded purely by its address")
	}
	for _, rr := range [][]netlink.Route{routes[:1], routes[1:], append(slices.Clone(routes), routes[0])} {
		if _, err := m1Plan(c, 2, rr, as); err == nil {
			t.Fatal("accepted missing gateway/default or ambiguous default")
		}
	}
	as = append(as, netlink.Addr{IPNet: network("192.0.2.3/24")})
	if _, err := m1Plan(c, 2, routes, as); err == nil {
		t.Fatal("accepted ambiguous uplink source")
	}
	routes[0].Src = net.ParseIP("192.0.2.2")
	if top, err = m1Plan(c, 2, routes, as); err != nil || len(top.sources) != 2 {
		t.Fatalf("configured preferred source should preserve both uplink addresses: %+v %v", top, err)
	}
	r := m1Route(c, top)
	if _, err := m1Table(c, []netlink.Route{*r}, nil); err == nil {
		t.Fatal("adopted existing route")
	}
	if found, err := m1Table(c, []netlink.Route{*r}, r); !found || err != nil {
		t.Fatalf("did not verify own route: %t, %v", found, err)
	}
	linkDown := *r
	linkDown.Flags = unix.RTNH_F_LINKDOWN
	if !m1RouteEqual(linkDown, *r) {
		t.Fatal("carrier-loss annotation obscured ownership of the same route")
	}
	other := *r
	other.Protocol = unix.RTPROT_STATIC
	if _, err := m1Table(c, []netlink.Route{other}, r); err == nil {
		t.Fatal("accepted replacement route with foreign protocol")
	}
}

func TestM1SocketRenderer(t *testing.T) {
	const id = 0xfedcba9876543210
	selector := m1Socket(id)
	s := selector[0].(*expr.Socket)
	cmp := selector[1].(*expr.Cmp)
	if s.Level != 1 || s.Key != expr.SocketKeyCgroupv2 || s.Register != cmp.Register ||
		len(cmp.Data) != 8 || binary.NativeEndian.Uint64(cmp.Data) != id {
		t.Fatalf("incorrect socket cgroup selector: %+v %+v", s, cmp)
	}
}
