package main

import (
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func discoverAddr(ip, cidr, label string, dev, flags int) netlink.Addr {
	_, n, _ := net.ParseCIDR(cidr)
	return netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(ip), Mask: n.Mask},
		LinkIndex: dev, Label: label, Flags: flags}
}

func TestPersonalDirectConfigV2(t *testing.T) {
	direct := strings.Replace(personalTestConfig, `policy = "host"`, `policy = "direct"`, 1)
	base := func(extra string) string {
		return direct + "\n[protected.direct]\nversion = 2\ninterface = \"uplink0\"\n" + extra
	}
	for _, opt := range []string{
		"",
		"gateway = \"192.0.2.1\"\n",
		"dedicated_source = \"192.0.2.17\"\n",
		"gateway = \"192.0.2.1\"\ndedicated_source = \"192.0.2.17\"\n",
	} {
		cfg, err := decodeConfig(strings.NewReader(base(opt)))
		if err != nil || cfg.Protected.Direct == nil || cfg.Protected.Direct.Version != 2 ||
			cfg.Protected.Direct.Interface != "uplink0" {
			t.Fatalf("valid v2 config %q rejected: %v", opt, err)
		}
	}
	for _, invalid := range []string{
		"interface = \"lo\"\n",
		"version = 2\ninterface = \"uplink0\"\nversion = 3\n",
		"gateway = \"::ffff:192.0.2.1\"\n",
		"dedicated_source = \"169.254.1.1\"\n",
		"gateway = \"192.0.2.1\"\ndedicated_source = \"192.0.2.1\"\n",
		"gateway = \"not-an-ip\"\n",
	} {
		if _, err := decodeConfig(strings.NewReader(base(invalid))); err == nil {
			t.Errorf("accepted unsupported v2 config %q", invalid)
		}
	}
	// An interface name too long to carry the IFA_LABEL marker fails closed.
	long := direct + "\n[protected.direct]\nversion = 2\ninterface = \"wlx001122334455\"\n"
	if _, err := decodeConfig(strings.NewReader(long)); err == nil {
		t.Fatal("accepted v2 interface too long for the source label marker")
	}
}

func TestPersonalDirectConfigV3(t *testing.T) {
	direct := strings.Replace(personalTestConfig, `policy = "host"`, `policy = "direct"`, 1)
	section := "\n[protected.direct]\nversion = 3\ninterface = \"uplink0\"\n"
	cfg, err := decodeConfig(strings.NewReader(direct + section))
	if err != nil || cfg.Protected.Direct == nil || cfg.Protected.Direct.Version != 3 ||
		cfg.Protected.Direct.Interface != "uplink0" || cfg.Protected.Direct.Gateway != "" ||
		cfg.Protected.Direct.DedicatedSource != "" {
		t.Fatalf("valid v3 config rejected: %+v, %v", cfg.Protected.Direct, err)
	}
	for _, invalid := range []string{
		section + "gateway = \"192.0.2.1\"\n",
		section + "dedicated_source = \"192.0.2.17\"\n",
		section + "gateway = \"192.0.2.1\"\ndedicated_source = \"192.0.2.17\"\n",
		strings.Replace(section, "uplink0", "lo", 1),
	} {
		if _, err := decodeConfig(strings.NewReader(direct + invalid)); err == nil {
			t.Errorf("accepted unsupported v3 config %q", invalid)
		}
	}
}

func TestPersonalDirectConfigV4(t *testing.T) {
	direct := strings.Replace(personalTestConfig, `policy = "host"`, `policy = "direct"`, 1)
	section := "\n[protected.direct]\nversion = 4\ninterface = \"uplink0\"\n"
	cfg, err := decodeConfig(strings.NewReader(direct + section))
	if err != nil || cfg.Protected.Direct == nil || cfg.Protected.Direct.Version != 4 ||
		cfg.Protected.Direct.Interface != "uplink0" || cfg.Protected.Direct.Gateway != "" ||
		cfg.Protected.Direct.DedicatedSource != "" {
		t.Fatalf("valid v4 config rejected: %+v, %v", cfg.Protected.Direct, err)
	}
	for _, invalid := range []string{
		section + "gateway = \"192.0.2.1\"\n",
		section + "dedicated_source = \"192.0.2.17\"\n",
		section + "gateway = \"192.0.2.1\"\ndedicated_source = \"192.0.2.17\"\n",
		strings.Replace(section, "uplink0", "lo", 1),
		strings.Replace(section, "version = 4", "version = 5", 1),
	} {
		if _, err := decodeConfig(strings.NewReader(direct + invalid)); err == nil {
			t.Errorf("accepted unsupported v4 config %q", invalid)
		}
	}
}

func TestPersonalDirectSharedIPPredicate(t *testing.T) {
	for version, want := range map[int]bool{1: false, 2: false, 3: true, 4: true, 5: false} {
		if got := directSharedIP(version); got != want {
			t.Errorf("directSharedIP(%d) = %t, want %t", version, got, want)
		}
	}
}

func TestPersonalDirectDiscoverOrdinarySource(t *testing.T) {
	const dev = 7
	ordinary := discoverAddr("192.0.2.10", "192.0.2.0/24", "uplink0", dev, 0)
	secondary := discoverAddr("192.0.2.11", "192.0.2.0/24", "uplink0", dev, unix.IFA_F_SECONDARY)
	tentative := discoverAddr("192.0.2.12", "192.0.2.0/24", "uplink0", dev, unix.IFA_F_TENTATIVE)
	deprecated := discoverAddr("192.0.2.13", "192.0.2.0/24", "uplink0", dev, unix.IFA_F_DEPRECATED)
	linklocal := discoverAddr("169.254.1.1", "169.254.0.0/16", "uplink0", dev, 0)

	src := netip.MustParseAddr("192.0.2.10")
	if got, err := directDiscoverOrdinarySource([]netlink.Addr{ordinary, secondary}, dev); err != nil || got != src {
		t.Fatalf("ordinary primary not discovered: %v, %v", got, err)
	}
	for name, addrs := range map[string][]netlink.Addr{
		"none":           {},
		"only secondary": {secondary},
		"two primaries":  {ordinary, discoverAddr("192.0.3.10", "192.0.3.0/24", "uplink0", dev, 0)},
		"tentative":      {tentative},
		"deprecated":     {deprecated},
		"link-local":     {linklocal},
		"other device":   {discoverAddr("192.0.2.10", "192.0.2.0/24", "uplink0", 9, 0)},
	} {
		if _, err := directDiscoverOrdinarySource(addrs, dev); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestPersonalDirectPinProfileV3(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.10")
	gw := netip.MustParseAddr("192.0.2.1")
	resolved, err := directPinProfile(PersonalDirectConfig{Version: 3, Interface: "uplink0"}, src, gw)
	if err != nil || resolved.DedicatedSource != "192.0.2.10" || resolved.Gateway != "192.0.2.1" {
		t.Fatalf("v3 resolve failed: %+v, %v", resolved, err)
	}
	if err := directDiscoveryPinned(resolved, src, gw); err != nil {
		t.Fatalf("matching v3 discovery distrusted: %v", err)
	}
	for name, p := range map[string]PersonalDirectConfig{
		"source drift": {Version: 3, Interface: "uplink0", Gateway: "192.0.2.1", DedicatedSource: "192.0.2.18"},
		"gateway drift": {Version: 3, Interface: "uplink0", Gateway: "192.0.2.9", DedicatedSource: "192.0.2.10"},
	} {
		if err := directDiscoveryPinned(p, src, gw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestPersonalDirectSourceLabel(t *testing.T) {
	if got := directSourceLabel("wlan0"); got != "wlan0:byway" {
		t.Fatalf("source label = %q, want wlan0:byway", got)
	}
	for _, ifname := range []string{"eth0", "wlan0", "enp0s31f6"} {
		if err := directSourceLabelOK(ifname); err != nil {
			t.Errorf("short interface %q rejected: %v", ifname, err)
		}
	}
	for _, ifname := range []string{"wlx001122334455", "verylonginterface"} {
		if err := directSourceLabelOK(ifname); err == nil {
			t.Errorf("over-long interface %q accepted for the IFA_LABEL marker", ifname)
		}
	}
}

func TestPersonalDirectDiscoverSource(t *testing.T) {
	const dev, ifname = 7, "uplink0"
	label := directSourceLabel(ifname)
	src := netip.MustParseAddr("192.0.2.17")
	ordinary := discoverAddr("192.0.2.10", "192.0.2.0/24", ifname, dev, 0)
	designated := discoverAddr("192.0.2.17", "192.0.2.0/32", label, dev, unix.IFA_F_NOPREFIXROUTE)

	got, err := directDiscoverSource([]netlink.Addr{ordinary, designated}, dev, ifname)
	if err != nil || got != src {
		t.Fatalf("designated source not discovered: %v, %v", got, err)
	}
	// The ordinary primary (default label = interface name) is never selected.
	if _, err := directDiscoverSource([]netlink.Addr{ordinary}, dev, ifname); err == nil {
		t.Fatal("ordinary unlabelled primary accepted as the designated source")
	}
	// Marker on a different device is not selected.
	other := discoverAddr("192.0.2.17", "192.0.2.0/32", label, 9, unix.IFA_F_NOPREFIXROUTE)
	if _, err := directDiscoverSource([]netlink.Addr{ordinary, other}, dev, ifname); err == nil {
		t.Fatal("marker on another device accepted")
	}
	// Two designated addresses are ambiguous.
	two := discoverAddr("192.0.2.18", "192.0.2.0/32", label, dev, unix.IFA_F_NOPREFIXROUTE)
	if _, err := directDiscoverSource([]netlink.Addr{ordinary, designated, two}, dev, ifname); err == nil {
		t.Fatal("two designated sources accepted")
	}
	// A designated address that is not a usable global-unicast IPv4 fails.
	linklocal := discoverAddr("169.254.1.1", "169.254.0.0/32", label, dev, unix.IFA_F_NOPREFIXROUTE)
	if _, err := directDiscoverSource([]netlink.Addr{ordinary, linklocal}, dev, ifname); err == nil {
		t.Fatal("non-global-unicast designated source accepted")
	}
	// An IPv6 address carrying the marker is not a usable IPv4 source.
	v6 := netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("2001:db8::1"), Mask: net.CIDRMask(128, 128)},
		LinkIndex: dev, Label: label}
	if _, err := directDiscoverSource([]netlink.Addr{ordinary, v6}, dev, ifname); err == nil {
		t.Fatal("IPv6 designated source accepted")
	}
}

func discoverRoute(dst, gw string, dev, table int, scope netlink.Scope, typ, flags int) netlink.Route {
	r := netlink.Route{Family: unix.AF_INET, Table: table, LinkIndex: dev, Type: typ, Scope: scope, Flags: flags}
	if dst != "" {
		_, n, _ := net.ParseCIDR(dst)
		r.Dst = n
	}
	if gw != "" {
		r.Gw = net.ParseIP(gw)
	}
	return r
}

func TestPersonalDirectDiscoverGateway(t *testing.T) {
	const dev = 7
	src := netip.MustParseAddr("192.0.2.17")
	onlink := discoverRoute("192.0.2.0/24", "", dev, unix.RT_TABLE_MAIN, unix.RT_SCOPE_LINK, unix.RTN_UNICAST, 0)
	def := discoverRoute("", "192.0.2.1", dev, unix.RT_TABLE_MAIN, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, 0)
	want := netip.MustParseAddr("192.0.2.1")

	if got, err := directDiscoverGateway([]netlink.Route{onlink, def}, dev, src); err != nil || got != want {
		t.Fatalf("single on-link gateway not discovered: %v, %v", got, err)
	}
	// A subnet-specific router neither nominates nor conflicts with a default gateway.
	host := discoverRoute("198.51.100.0/24", "192.0.2.2", dev, unix.RT_TABLE_MAIN, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, 0)
	if got, err := directDiscoverGateway([]netlink.Route{onlink, def, host}, dev, src); err != nil || got != want {
		t.Fatalf("deduplicated gateway not discovered: %v, %v", got, err)
	}
	for name, routes := range map[string][]netlink.Route{
		"absent":        {onlink},
		"subnet only":   {onlink, host},
		"ambiguous":     {onlink, def, discoverRoute("", "192.0.2.2", dev, unix.RT_TABLE_MAIN, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, 0)},
		"gatewayless":   {onlink, discoverRoute("", "", dev, unix.RT_TABLE_MAIN, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, 0)},
		"multipath":     {onlink, {Family: unix.AF_INET, Table: unix.RT_TABLE_MAIN, LinkIndex: dev, Type: unix.RTN_UNICAST, Scope: unix.RT_SCOPE_UNIVERSE, MultiPath: []*netlink.NexthopInfo{{Gw: net.ParseIP("192.0.2.1")}}}},
		"not-on-link":   {onlink, discoverRoute("", "198.51.100.1", dev, unix.RT_TABLE_MAIN, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, 0)},
		"multicast-gw":  {onlink, discoverRoute("", "224.0.0.1", dev, unix.RT_TABLE_MAIN, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, 0)},
		"source-as-gw":  {onlink, discoverRoute("", src.String(), dev, unix.RT_TABLE_MAIN, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, 0)},
		"encap":         {onlink, {Family: unix.AF_INET, Table: unix.RT_TABLE_MAIN, LinkIndex: dev, Type: unix.RTN_UNICAST, Scope: unix.RT_SCOPE_UNIVERSE, Gw: net.ParseIP("192.0.2.1"), Encap: &netlink.MPLSEncap{}}},
		"foreign-table": {onlink, discoverRoute("", "192.0.2.1", dev, 300, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, 0)},
	} {
		if _, err := directDiscoverGateway(routes, dev, src); err == nil {
			t.Errorf("%s gateway accepted", name)
		}
	}
}

func TestPersonalDirectPinProfile(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.17")
	gw := netip.MustParseAddr("192.0.2.1")
	p := PersonalDirectConfig{Version: 2, Interface: "uplink0"}
	resolved, err := directPinProfile(p, src, gw)
	if err != nil || resolved.DedicatedSource != "192.0.2.17" || resolved.Gateway != "192.0.2.1" {
		t.Fatalf("unpinned resolve failed: %+v, %v", resolved, err)
	}
	// Matching pins are accepted as exact assertions.
	pinned, err := directPinProfile(PersonalDirectConfig{Version: 2, Interface: "uplink0", Gateway: "192.0.2.1", DedicatedSource: "192.0.2.17"}, src, gw)
	if err != nil || pinned.Gateway != "192.0.2.1" || pinned.DedicatedSource != "192.0.2.17" {
		t.Fatalf("matching pins rejected: %+v, %v", pinned, err)
	}
	// A mismatched pin fails closed; it never re-pins.
	for name, p := range map[string]PersonalDirectConfig{
		"gateway": {Version: 2, Interface: "uplink0", Gateway: "192.0.2.9"},
		"source":  {Version: 2, Interface: "uplink0", DedicatedSource: "192.0.2.18"},
	} {
		if _, err := directPinProfile(p, src, gw); err == nil {
			t.Errorf("%s mismatch accepted", name)
		}
	}
}

func TestPersonalDirectDiscoveryTrust(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.17")
	gw := netip.MustParseAddr("192.0.2.1")
	pinned := PersonalDirectConfig{Version: 2, Interface: "uplink0", Gateway: "192.0.2.1", DedicatedSource: "192.0.2.17"}
	if err := directDiscoveryPinned(pinned, src, gw); err != nil {
		t.Fatalf("matching pinned discovery distrusted: %v", err)
	}
	// Any drift between a fresh discovery and the pinned values fails closed.
	for name, p := range map[string]PersonalDirectConfig{
		"source drift":  {Version: 2, Interface: "uplink0", Gateway: "192.0.2.1", DedicatedSource: "192.0.2.18"},
		"gateway drift": {Version: 2, Interface: "uplink0", Gateway: "192.0.2.9", DedicatedSource: "192.0.2.17"},
	} {
		if err := directDiscoveryPinned(p, src, gw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
