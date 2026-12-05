package main

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	nl "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	rtnl "github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

type M1Config struct {
	Priority    int      `toml:"priority"`
	Table       int      `toml:"table"`
	Mark        uint32   `toml:"mark"`
	Mask        uint32   `toml:"mask"`
	Passthrough []string `toml:"passthrough"`
}

func (c M1Config) validate(interval time.Duration) error {
	if c.Priority <= 0 || c.Priority >= 32766 {
		return fmt.Errorf("m1.priority must be in 1..32765 and precede existing non-local rules")
	}
	if c.Table <= 0 || uint64(c.Table) >= 1<<32 || c.Table >= 252 && c.Table <= 255 || c.Table == routeTable {
		return fmt.Errorf("m1.table must be a non-reserved IPv4 table other than legacy table %d", routeTable)
	}
	if c.Mark == 0 || c.Mark&c.Mask != c.Mark {
		return fmt.Errorf("m1.mark must be nonzero and contained in m1.mask")
	}
	if interval < 100*time.Millisecond {
		return fmt.Errorf("M1 reconcile interval must be at least 100ms")
	}
	for _, entry := range c.Passthrough {
		p, err := netip.ParsePrefix(entry)
		if err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() == 0 {
			return fmt.Errorf("invalid M1 passthrough %q: expected canonical non-default IPv4 prefix", entry)
		}
	}
	return nil
}

// Versioned ownership tag; table and rule priority must also be unused.
const m1Protocol = 241

func m1Rule(c M1Config) *netlink.Rule {
	r := netlink.NewRule()
	r.Family, r.Table, r.Priority = unix.AF_INET, c.Table, c.Priority
	r.Mark, r.Mask, r.Protocol = c.Mark, &c.Mask, m1Protocol
	r.IifName = "lo" // RPDB convention: only locally originated traffic
	r.Type = unix.FR_ACT_TO_TBL
	return r
}

type m1RuleInfo struct {
	table, priority, mark, mask, gotoPriority uint32
	protocol, action                          byte
	iif                                       string
	invert                                    bool
	extra                                     bool // any additional selector, flag or unknown attribute
}

// vishvananda RuleList discards the action, most flags and newer attributes.
// Read the identity directly so an otherwise similar rule is not adopted
// or mistaken for our rule when deleting.
func m1ReadRules() ([]m1RuleInfo, error) {
	const headerLen = 12 // struct fib_rule_hdr
	req := rtnl.NewNetlinkRequest(unix.RTM_GETRULE, unix.NLM_F_DUMP)
	req.AddData(&rtnl.RtMsg{RtMsg: unix.RtMsg{Family: unix.AF_INET}})
	// Execute rejects interrupted dumps, including interruption flagged
	// only on NLMSG_DONE.
	messages, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWRULE)
	if err != nil {
		return nil, err
	}
	rules := make([]m1RuleInfo, 0, len(messages))
	for _, h := range messages {
		if len(h) < headerLen || h[0] != unix.AF_INET {
			return nil, fmt.Errorf("unexpected IPv4 RPDB dump response")
		}
		flags := binary.NativeEndian.Uint32(h[8:12])
		r := m1RuleInfo{
			table: uint32(h[4]), action: h[7],
			invert: flags&unix.FIB_RULE_INVERT != 0,
			extra: h[1] != 0 || h[2] != 0 || h[3] != 0 || h[5] != 0 || h[6] != 0 ||
				flags&^unix.FIB_RULE_INVERT != 0,
		}
		d, err := nl.NewAttributeDecoder(h[headerLen:])
		if err != nil {
			return nil, err
		}
		hasMask := false
		for d.Next() {
			switch d.Type() {
			case unix.FRA_TABLE:
				r.table = d.Uint32()
			case unix.FRA_PRIORITY:
				r.priority = d.Uint32()
			case unix.FRA_FWMARK:
				r.mark = d.Uint32()
			case unix.FRA_FWMASK:
				r.mask, hasMask = d.Uint32(), true
			case unix.FRA_GOTO:
				r.gotoPriority = d.Uint32()
				r.extra = true
			case unix.FRA_IIFNAME:
				r.iif = strings.TrimSuffix(d.String(), "\x00")
			case unix.FRA_PROTOCOL:
				r.protocol = d.Uint8()
			case unix.FRA_SUPPRESS_IFGROUP, unix.FRA_SUPPRESS_PREFIXLEN:
				r.extra = d.Uint32() != ^uint32(0) || r.extra
			case unix.FRA_PAD:
			default:
				r.extra = true
			}
		}
		if err := d.Err(); err != nil {
			return nil, err
		}
		if !hasMask && r.mark != 0 {
			r.mask = ^uint32(0)
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func m1RuleIdentity(c M1Config) m1RuleInfo {
	return m1RuleInfo{table: uint32(c.Table), priority: uint32(c.Priority), mark: c.Mark, mask: c.Mask,
		protocol: m1Protocol, action: unix.FR_ACT_TO_TBL, iif: "lo"}
}

type m1MarkException struct{ mark, mask uint32 }

func m1Rules(c M1Config, rules []m1RuleInfo, owned bool) (bool, []m1MarkException, error) {
	local := m1RuleInfo{table: unix.RT_TABLE_LOCAL, protocol: unix.RTPROT_KERNEL, action: unix.FR_ACT_TO_TBL}
	want := m1RuleIdentity(c)
	foundLocal, found := false, false
	var exceptions []m1MarkException
	for _, rule := range rules {
		if !foundLocal && rule == local {
			foundLocal = true
			continue
		}
		if owned && !found && rule == want {
			found = true
			continue
		}
		if rule.table == want.table || rule.priority <= want.priority || rule.gotoPriority == want.priority {
			return false, nil, fmt.Errorf("M1 IPv4 RPDB conflict at priority %d, table %d", rule.priority, rule.table)
		}
		intersection := rule.mask & c.Mask
		if intersection == 0 {
			continue
		}
		// Only a plain later inverted lookup can overlap. A changed packet
		// must always miss its raw equality (i.e. still select the VPN).
		if !rule.invert || rule.extra || rule.iif != "" || rule.action != unix.FR_ACT_TO_TBL ||
			rule.table == 0 || rule.mark&^rule.mask != 0 || (c.Mark^rule.mark)&intersection == 0 {
			return false, nil, fmt.Errorf("M1 reserved mask conflicts with IPv4 RPDB rule at priority %d", rule.priority)
		}
		exceptions = append(exceptions, m1MarkException{rule.mark, rule.mask})
	}
	if !foundLocal {
		return false, nil, fmt.Errorf("M1 requires the standard first IPv4 local lookup")
	}
	slices.SortFunc(exceptions, func(a, b m1MarkException) int {
		if a.mask != b.mask {
			return cmp.Compare(a.mask, b.mask)
		}
		return cmp.Compare(a.mark, b.mark)
	})
	return found, slices.Compact(exceptions), nil
}

func m1RuleRemovable(c M1Config, rules []m1RuleInfo) (bool, error) {
	want := m1RuleIdentity(c)
	matches, exact := 0, 0
	for _, rule := range rules {
		if rule == want {
			exact++
		}
		// DELRULE can wildcard extra selectors/flags. Refuse to delete an
		// exact rule if another rule could also match the deletion request.
		rule.extra, rule.gotoPriority, rule.invert = false, 0, false
		if rule == want {
			matches++
		}
	}
	if exact > 0 && matches != 1 {
		return false, fmt.Errorf("ambiguous M1 RPDB rule ownership")
	}
	return exact == 1, nil
}

type m1Topology struct {
	index          int
	gateway        netip.Addr
	source         netip.Addr
	sources        []netip.Addr
	excluded       []netip.Prefix
	markExceptions []m1MarkException
}

var m1Special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func sortUnique[T interface{ netip.Addr | netip.Prefix }](v []T, cmp func(T, T) int) []T {
	slices.SortFunc(v, cmp)
	return slices.Compact(v)
}

func m1IP(ip net.IP) netip.Addr {
	addr, _ := netip.AddrFromSlice(ip)
	return addr.Unmap()
}

func m1Prefix(n *net.IPNet) netip.Prefix {
	if n == nil {
		return netip.Prefix{}
	}
	bits, _ := n.Mask.Size()
	return netip.PrefixFrom(m1IP(n.IP), bits).Masked()
}

func m1Observe(cfg *Config) (m1Topology, []netlink.Route, error) {
	routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return m1Topology{}, nil, err
	}
	link, err := netlink.LinkByName(cfg.Interface)
	if err != nil {
		return m1Topology{}, routes, err
	}
	attrs := link.Attrs()
	if attrs.RawFlags&(unix.IFF_UP|unix.IFF_RUNNING|unix.IFF_LOWER_UP) != unix.IFF_UP|unix.IFF_RUNNING|unix.IFF_LOWER_UP ||
		attrs.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || attrs.MasterIndex != 0 {
		return m1Topology{}, routes, fmt.Errorf("M1 uplink must be up, running and standalone")
	}
	addrs, err := netlink.AddrList(link, unix.AF_INET)
	if err != nil {
		return m1Topology{}, routes, err
	}
	t, err := m1Plan(*cfg.M1, attrs.Index, routes, addrs)
	return t, routes, err
}

func m1Plan(cfg M1Config, idx int, routes []netlink.Route, addrs []netlink.Addr) (m1Topology, error) {
	t := m1Topology{index: idx, excluded: slices.Clone(m1Special)}
	for _, s := range cfg.Passthrough {
		t.excluded = append(t.excluded, netip.MustParsePrefix(s))
	}
	var selected *netlink.Route
	ambiguous := false
	for i := range routes {
		r := &routes[i]
		p := m1Prefix(r.Dst)
		if p.IsValid() && p.Bits() > 0 {
			// Include gatewayless non-default routes from all IPv4 tables
			// (including tunnel peers) and link-scoped destinations.
			direct := r.Gw == nil
			if len(r.MultiPath) != 0 {
				direct = slices.ContainsFunc(r.MultiPath, func(n *netlink.NexthopInfo) bool { return n.Gw == nil })
			}
			if direct || r.Scope == netlink.SCOPE_LINK {
				t.excluded = append(t.excluded, p)
			}
			continue
		}
		if r.Table != unix.RT_TABLE_MAIN || r.LinkIndex != idx {
			continue
		}
		if selected == nil || r.Priority < selected.Priority {
			selected, ambiguous = r, false
		} else if r.Priority == selected.Priority {
			ambiguous = true
		}
	}
	if selected == nil || ambiguous || selected.Type != unix.RTN_UNICAST || selected.Flags != 0 ||
		selected.Encap != nil || selected.Via != nil || selected.Tos != 0 || len(selected.MultiPath) != 0 {
		return t, fmt.Errorf("M1 needs an unambiguous single-hop main-table IPv4 default on the uplink")
	}
	t.gateway = m1IP(selected.Gw)
	if !t.gateway.IsGlobalUnicast() {
		return t, fmt.Errorf("M1 needs a unicast IPv4 gateway on the uplink")
	}
	reachable := false
	for _, r := range routes {
		if r.Table == unix.RT_TABLE_MAIN && r.LinkIndex == idx && r.Scope == netlink.SCOPE_LINK &&
			r.Type == unix.RTN_UNICAST && r.Gw == nil && r.Flags == 0 && m1Prefix(r.Dst).Contains(t.gateway) {
			reachable = true
		}
	}
	if !reachable {
		return t, fmt.Errorf("M1 gateway is not covered by a live on-link main-table route")
	}
	var candidates []netip.Addr
	for _, a := range addrs {
		if a.IPNet == nil {
			continue
		}
		ip := m1IP(a.IP)
		if !ip.IsGlobalUnicast() || a.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) != 0 {
			continue
		}
		t.sources = append(t.sources, ip) // preserve even a deprecated address if already bound
		if a.Scope == unix.RT_SCOPE_UNIVERSE && m1Prefix(a.IPNet).Contains(t.gateway) && a.Flags&unix.IFA_F_DEPRECATED == 0 {
			candidates = append(candidates, ip)
		}
	}
	if src := m1IP(selected.Src); src.IsValid() {
		if slices.Contains(candidates, src) {
			t.source = src
		}
	} else if len(candidates) == 1 {
		t.source = candidates[0]
	}
	if !t.source.IsValid() {
		return t, fmt.Errorf("M1 needs one preferred uplink source on the gateway subnet (or an explicit route preferred source)")
	}
	t.sources = sortUnique(t.sources, netip.Addr.Compare)
	t.excluded = sortUnique(t.excluded, func(a, b netip.Prefix) int {
		if n := a.Addr().Compare(b.Addr()); n != 0 {
			return n
		}
		return a.Bits() - b.Bits()
	})
	return t, nil
}

func m1Route(c M1Config, t m1Topology) *netlink.Route {
	return &netlink.Route{
		Family: unix.AF_INET, Table: c.Table, LinkIndex: t.index,
		Gw: t.gateway.AsSlice(), Src: t.source.AsSlice(),
		Type: unix.RTN_UNICAST, Protocol: m1Protocol,
	}
}

func m1RouteEqual(got, want netlink.Route) bool {
	// Linux may report the default as nil or an explicit /0.
	if p := m1Prefix(got.Dst); p.IsValid() && p.Bits() == 0 {
		got.Dst = nil
	}
	// Losing carrier can annotate the same route, rather than deleting it.
	// Ignore these kernel-runtime flags for identity, not for uplink choice.
	got.Flags &^= unix.RTNH_F_LINKDOWN | unix.RTNH_F_DEAD
	got.Gw, want.Gw = got.Gw.To4(), want.Gw.To4()
	got.Src, want.Src = got.Src.To4(), want.Src.To4()
	return reflect.DeepEqual(got, want)
}

func m1Table(c M1Config, routes []netlink.Route, owned *netlink.Route) (bool, error) {
	found := false
	for _, r := range routes {
		if r.Table != c.Table {
			continue
		}
		if owned == nil || found || !m1RouteEqual(r, *owned) {
			return false, fmt.Errorf("foreign IPv4 route in reserved M1 table %d", c.Table)
		}
		found = true
	}
	return found, nil
}
