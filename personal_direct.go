package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"runtime"
	"strings"
	"sync"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	directTable    = 23001
	directPriority = 110
	directProtocol = 240
)

// directSharedIP reports whether a direct profile version routes over the
// shared ordinary primary IPv4 address rather than a reserved dedicated /32.
// v3 (strict) and v4 (best-effort) are shared-IP; v1/v2 reserve a dedicated
// source and are unchanged.
func directSharedIP(version int) bool { return version == 3 || version == 4 }

type personalDirect struct {
	mu         sync.Mutex
	profile    PersonalDirectConfig
	rtnl       *netlink.Handle
	index      int
	parent     int
	mac        string
	discovered bool // v2 discovery profile: re-verify the pinned source/gateway on each check
	nft        []directNFT
	group      *os.File
	hook       *os.File
	hookID     uint32
}

func openPersonalDirect(profile PersonalDirectConfig) (*personalDirect, error) {
	if err := profile.validate(); err != nil {
		return nil, err
	}
	if runtime.GOARCH != "amd64" {
		return nil, errors.New("IPv4 direct requires Linux amd64 socket-create BPF")
	}
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE, unix.NETLINK_NETFILTER, unix.NETLINK_XFRM)
	if err != nil {
		return nil, err
	}
	d := &personalDirect{rtnl: h}
	if err := h.SetSocketTimeout(directBudget); err != nil {
		h.Close()
		return nil, err
	}
	resolved, err := resolvePersonalDirect(h, profile)
	if err != nil {
		h.Close()
		return nil, fmt.Errorf("direct profile discovery refused: %w", err)
	}
	d.profile = resolved
	d.discovered = profile.Version != 1
	if err := d.check(false); err != nil {
		h.Close()
		return nil, fmt.Errorf("direct profile startup refused: %w", err)
	}
	if !directSharedIP(d.profile.Version) {
		if err := d.checkOldOwnership(); err != nil {
			h.Close()
			return nil, fmt.Errorf("direct profile startup refused: %w", err)
		}
	}
	return d, nil
}

func directRouteRule(terminal bool) *netlink.Rule {
	r := netlink.NewRule()
	mask := directRuleMask
	r.Family, r.Priority, r.Mark, r.Mask, r.Protocol, r.IifName = unix.AF_INET, directPriority, directMark, &mask, directProtocol, "lo"
	r.Type, r.Table = unix.FR_ACT_TO_TBL, directTable
	if terminal {
		r.Priority++
		r.Type, r.Table = unix.FR_ACT_UNREACHABLE, 0
	}
	return r
}

func (d *personalDirect) route() *netlink.Route {
	return &netlink.Route{Family: unix.AF_INET, Table: directTable, LinkIndex: d.index,
		Gw: net.ParseIP(d.profile.Gateway), Src: net.ParseIP(d.profile.DedicatedSource),
		Type: unix.RTN_UNICAST, Protocol: directProtocol}
}

func directExactRule(row []byte, attrs protectedAttrs, priority uint32, installed bool) bool {
	if len(row) < 12 || row[0] != unix.AF_INET || row[1] != 0 || row[2] != 0 || row[3] != 0 ||
		row[5] != 0 || row[6] != 0 || binary.NativeEndian.Uint32(row[8:12]) != 0 {
		return false
	}
	want := protectedAttrs{}
	if priority != 0 {
		want[unix.FRA_PRIORITY] = m1U32(priority)
	}
	table, action := uint32(0), byte(unix.FR_ACT_TO_TBL)
	switch priority {
	case 0, 32766, 32767:
		table = map[uint32]uint32{0: unix.RT_TABLE_LOCAL, 32766: unix.RT_TABLE_MAIN, 32767: unix.RT_TABLE_DEFAULT}[priority]
		want[unix.FRA_PROTOCOL] = []byte{unix.RTPROT_KERNEL}
	case directPriority, directPriority + 1:
		if !installed {
			return false
		}
		r := directRouteRule(priority != directPriority)
		table, action = uint32(r.Table), r.Type
		want[unix.FRA_PROTOCOL] = []byte{directProtocol}
		want[unix.FRA_IIFNAME] = []byte("lo\x00")
		want[unix.FRA_FWMARK], want[unix.FRA_FWMASK] = m1U32(r.Mark), m1U32(*r.Mask)
	default:
		return false
	}
	want[unix.FRA_TABLE] = m1U32(table)
	if table >= 256 {
		table = unix.RT_TABLE_COMPAT
	}
	if reflect.DeepEqual(attrs[unix.FRA_SUPPRESS_PREFIXLEN], m1U32(^uint32(0))) {
		want[unix.FRA_SUPPRESS_PREFIXLEN] = m1U32(^uint32(0))
	}
	return row[4] == byte(table) && row[7] == action && reflect.DeepEqual(attrs, want)
}

// directConcreteTable reports whether a later policy rule may target table t.
// The direct profile owns directTable; the legacy routeTable is reserved across
// modes. The standard special tables are not concrete lookup targets. Main is
// additionally admitted by directLaterRule for the suppress-prefixlength shape
// only, so it remains rejected here.
func directConcreteTable(table uint32) bool {
	switch table {
	case 0, unix.RT_TABLE_COMPAT, unix.RT_TABLE_DEFAULT, unix.RT_TABLE_MAIN, unix.RT_TABLE_LOCAL,
		unix.RT_TABLE_MAX, directTable, routeTable:
		return false
	}
	return true
}

// directReservedMark reports whether a later rule's fwmark value collides with
// the mark space Byway reserves. Byway's RPDB rule matches
// (mark & directRuleMask) == directMark; directWireMark differs from directMark
// only in the provenance bit that lies outside directRuleMask, so it reduces to
// the same reserved value. An implicit full mask is compared by value, not
// required to be disjoint from the reserved mask.
func directReservedMark(mark uint32) bool {
	return mark&directRuleMask == directMark
}

// directLaterRule validates a single non-owned IPv4 policy rule that runs
// strictly after Byway's own lookup (110) and terminal (111) rules. It admits
// only a well-formed concrete non-owned table lookup in one of three selector
// shapes: selector-free, suppress-prefixlength only, or inverted fwmark only.
// It returns the admitted target table.
func directLaterRule(row []byte, a protectedAttrs, priority uint32) (uint32, error) {
	if len(row) < 12 || row[0] != unix.AF_INET || row[1] != 0 || row[2] != 0 || row[3] != 0 ||
		row[5] != 0 || row[6] != 0 || row[7] != unix.FR_ACT_TO_TBL {
		return 0, fmt.Errorf("unsupported later IPv4 policy rule at priority %d", priority)
	}
	flags := binary.NativeEndian.Uint32(row[8:12])
	hasMark, hasMask, hasSuppress := false, false, false
	var mark, mask, suppress, table uint32
	haveTable := false
	for key, val := range a {
		switch key {
		case unix.FRA_TABLE:
			if len(val) != 4 {
				return 0, fmt.Errorf("malformed later IPv4 policy rule table at priority %d", priority)
			}
			table, haveTable = binary.NativeEndian.Uint32(val), true
		case unix.FRA_PRIORITY:
			if len(val) != 4 || binary.NativeEndian.Uint32(val) != priority {
				return 0, fmt.Errorf("malformed later IPv4 policy rule priority at priority %d", priority)
			}
		case unix.FRA_FWMARK:
			if len(val) != 4 {
				return 0, fmt.Errorf("malformed later IPv4 policy rule mark at priority %d", priority)
			}
			mark, hasMark = binary.NativeEndian.Uint32(val), true
		case unix.FRA_FWMASK:
			if len(val) != 4 {
				return 0, fmt.Errorf("malformed later IPv4 policy rule mask at priority %d", priority)
			}
			mask, hasMask = binary.NativeEndian.Uint32(val), true
		case unix.FRA_SUPPRESS_PREFIXLEN:
			if len(val) != 4 {
				return 0, fmt.Errorf("malformed later IPv4 policy rule suppress-prefixlength at priority %d", priority)
			}
			suppress, hasSuppress = binary.NativeEndian.Uint32(val), true
		case unix.FRA_PROTOCOL:
			if len(val) != 1 {
				return 0, fmt.Errorf("malformed later IPv4 policy rule protocol at priority %d", priority)
			}
		default:
			return 0, fmt.Errorf("unsupported later IPv4 policy rule attribute %#x at priority %d", key, priority)
		}
	}
	if !haveTable {
		return 0, fmt.Errorf("later IPv4 policy rule at priority %d lacks a concrete table", priority)
	}
	// The kernel always emits FRA_SUPPRESS_PREFIXLEN; ^uint32(0) is the
	// disabled sentinel, not an active selector.
	suppressActive := hasSuppress && suppress != ^uint32(0)
	switch {
	case hasMark || hasMask:
		if flags != unix.FIB_RULE_INVERT || suppressActive {
			return 0, fmt.Errorf("unsupported later IPv4 policy rule mark selector at priority %d", priority)
		}
		// A nonzero mark is always dumped with its (possibly implicit full)
		// mask; a mask alone is a mark of zero. A mark without its mask is
		// never produced by the kernel and is refused.
		if hasMark && !hasMask || mask == 0 || mark&^mask != 0 {
			return 0, fmt.Errorf("malformed later IPv4 policy rule mark at priority %d", priority)
		}
		if directReservedMark(mark) {
			return 0, fmt.Errorf("reserved mark collision in later IPv4 policy rule at priority %d", priority)
		}
	case suppressActive:
		if flags != 0 || suppress > 32 {
			return 0, fmt.Errorf("unsupported later IPv4 policy rule suppress-prefixlength at priority %d", priority)
		}
	default:
		if flags != 0 {
			return 0, fmt.Errorf("unsupported later IPv4 policy rule at priority %d", priority)
		}
	}
	if table < 256 {
		if row[4] != byte(table) {
			return 0, fmt.Errorf("contradictory later IPv4 policy rule table at priority %d", priority)
		}
	} else if row[4] != byte(unix.RT_TABLE_COMPAT) {
		return 0, fmt.Errorf("contradictory later IPv4 policy rule table at priority %d", priority)
	}
	// The workstation's later suppress-prefixlength rule looks up main. Permit
	// only that shape here: main is otherwise reserved and never a concrete
	// non-owned target, and local/default/compat/direct/legacy tables stay
	// rejected for every shape.
	if table == unix.RT_TABLE_MAIN {
		if !suppressActive {
			return 0, fmt.Errorf("reserved table collision in later IPv4 policy rule at priority %d (table %d)", priority, table)
		}
	} else if !directConcreteTable(table) {
		return 0, fmt.Errorf("reserved table collision in later IPv4 policy rule at priority %d (table %d)", priority, table)
	}
	return table, nil
}

// checkRoutes verifies the owned direct route table and the exact local/main/
// default rules, admits bounded non-owned rules strictly after the terminal
// failure rule, and returns the deduplicated admitted target tables for the
// source-selection admission check.
func (d *personalDirect) checkRoutes(installed bool) ([]int, error) {
	routes, err := d.rtnl.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: directTable}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, err
	}
	if !installed && len(routes) != 0 || installed && (len(routes) != 1 || !m1RouteEqual(routes[0], *d.route())) {
		return nil, errors.New("reserved direct IPv4 route table is not exact (no adoption)")
	}
	seen := map[uint32]bool{}
	var admitted []int
	admittedSet := map[uint32]bool{}
	err = protectedExchange(unix.NETLINK_ROUTE, unix.RTM_GETRULE, unix.NLM_F_DUMP,
		[]byte{unix.AF_INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, func(b []byte, port uint32) (bool, error) {
			rows, done, err := protectedFrame(b, unix.RTM_NEWRULE, unix.AF_INET, 12, port)
			if err != nil {
				return false, err
			}
			for _, row := range rows {
				a, err := protectedAttributes(row[12:])
				if err != nil {
					return false, err
				}
				p := uint32(0)
				if v, ok := a[unix.FRA_PRIORITY]; ok {
					if len(v) != 4 {
						return false, errors.New("malformed IPv4 RPDB priority")
					}
					p = binary.NativeEndian.Uint32(v)
				}
				if seen[p] {
					return false, fmt.Errorf("duplicate IPv4 policy rule at priority %d", p)
				}
				seen[p] = true
				switch {
				case p == 0 || p == 32766 || p == 32767 || p == directPriority || p == directPriority+1:
					if !directExactRule(row, a, p, installed) {
						return false, fmt.Errorf("unsupported or conflicting IPv4 policy rule at priority %d", p)
					}
				case p > directPriority+1 && p < 32766:
					table, err := directLaterRule(row, a, p)
					if err != nil {
						return false, err
					}
					if !admittedSet[table] {
						admittedSet[table] = true
						admitted = append(admitted, int(table))
					}
				default:
					return false, fmt.Errorf("unsupported IPv4 policy rule at priority %d", p)
				}
			}
			return done, nil
		})
	if err != nil {
		return nil, err
	}
	if !seen[0] || !seen[32766] || !seen[32767] || seen[directPriority] != installed || seen[directPriority+1] != installed {
		return nil, errors.New("missing exact IPv4 RPDB lookup or terminal failure rule")
	}
	return admitted, nil
}

func directAddressOK(addresses []netlink.Addr, source net.IP, index int) bool {
	const bad = unix.IFA_F_TENTATIVE | unix.IFA_F_DADFAILED | unix.IFA_F_DEPRECATED
	count := 0
	ordinary := false
	for _, a := range addresses {
		if a.IPNet == nil {
			return false
		}
		if a.IP.Equal(source) {
			ones, bits := a.Mask.Size()
			if count != 0 || a.LinkIndex != index || a.Scope != unix.RT_SCOPE_UNIVERSE || ones != 32 || bits != 32 ||
				a.Flags&unix.IFA_F_NOPREFIXROUTE == 0 || a.Flags&bad != 0 ||
				a.Peer != nil && !a.Peer.IP.Equal(source) || !ordinary {
				return false
			}
			count++
		} else if a.LinkIndex == index && a.Scope == unix.RT_SCOPE_UNIVERSE && a.IP.IsGlobalUnicast() &&
			a.Flags&(unix.IFA_F_SECONDARY|bad) == 0 {
			// A distinct ordinary primary must precede the dedicated
			// /32 in the kernel's address order for fallback selection.
			ordinary = true
		}
	}
	return count == 1
}

// directSourceEligible reports whether addr is an ordinary primary address on
// dev that Linux source selection may choose and that is not the dedicated
// source. It mirrors the directAddressOK ordinary-primary predicate, so a
// secondary, tentative, dad-failed, deprecated, non-unicast, or dedicated
// address is never eligible.
func directSourceEligible(addr netlink.Addr, source net.IP, dev int) bool {
	const bad = unix.IFA_F_TENTATIVE | unix.IFA_F_DADFAILED | unix.IFA_F_DEPRECATED
	return addr.IPNet != nil && addr.LinkIndex == dev && addr.Scope == unix.RT_SCOPE_UNIVERSE &&
		addr.IP.IsGlobalUnicast() && addr.Flags&(unix.IFA_F_SECONDARY|bad) == 0 && !addr.IP.Equal(source)
}

// directRouteSourceOK reports whether a single route in an admitted target
// table can select the dedicated source, either as an explicit preferred
// source or by implicit selection. It fails closed on any route whose source
// selection cannot be bounded to an ordinary address on the actual egress
// device. Linux uses the preferred source (RTA_PREFSRC) when present;
// otherwise inet_select_addr prefers a primary on the route's output device
// whose prefix covers the next hop, then falls back to the first primary.
// An addressless device has no such choice and the kernel can
// then select another device's address (including the dedicated /32 on the
// uplink), so implicit selection without an eligible ordinary egress address
// is rejected.
func directRouteSourceOK(route netlink.Route, source net.IP, addresses []netlink.Addr) error {
	if route.Type != unix.RTN_UNICAST || len(route.MultiPath) != 0 || route.Encap != nil ||
		route.Via != nil || route.NewDst != nil {
		return errors.New("unverifiable route source selection")
	}
	dev := route.LinkIndex
	if dev == 0 {
		return errors.New("unpinned route egress")
	}
	if route.Src != nil {
		if route.Src.Equal(source) {
			return errors.New("ordinary route preferred source")
		}
		// A preferred source is usable only when it is an ordinary primary on
		// the actual egress device; a preferred source from another device is
		// not the source Linux would (or safely could) select.
		for _, addr := range addresses {
			if addr.IP.Equal(route.Src) && directSourceEligible(addr, source, dev) {
				return nil
			}
		}
		return errors.New("unverifiable route preferred source on egress")
	}
	if route.Gw.Equal(source) {
		return errors.New("implicit source selection could prefer the dedicated next-hop address")
	}
	if route.Scope != unix.RT_SCOPE_UNIVERSE && route.Scope != unix.RT_SCOPE_LINK {
		return errors.New("unsupported implicit route source scope")
	}
	// Implicit selection is bounded to the egress device only when that device
	// has an eligible ordinary primary. The dedicated /32 is noprefixroute and
	// follows the ordinary primary on the uplink (proven by directAddressOK)
	// and is absent from every other device, so the first eligible primary is
	// never the dedicated source.
	for _, addr := range addresses {
		if directSourceEligible(addr, source, dev) {
			return nil
		}
	}
	return errors.New("unverifiable implicit source selection")
}

// checkAdmittedTable verifies that an ordinary routing table does not select
// the dedicated source, except for its exact kernel local /32.
func (d *personalDirect) checkAdmittedTable(table int, addresses []netlink.Addr) error {
	routes, err := d.rtnl.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return err
	}
	source := net.ParseIP(d.profile.DedicatedSource)
	for _, route := range routes {
		if table == unix.RT_TABLE_LOCAL && route.Protocol == unix.RTPROT_KERNEL &&
			(route.Type == unix.RTN_LOCAL || route.Type == unix.RTN_BROADCAST) &&
			route.LinkIndex > 0 && route.Src.To4() != nil && len(route.Gw) == 0 &&
			len(route.MultiPath) == 0 && route.Encap == nil && route.Via == nil && route.NewDst == nil {
			if !route.Src.Equal(source) || (route.Type == unix.RTN_LOCAL && route.LinkIndex == d.index &&
				route.Dst != nil && route.Dst.String() == d.profile.DedicatedSource+"/32") {
				continue
			}
		}
		if err := directRouteSourceOK(route, source, addresses); err != nil {
			return fmt.Errorf("dedicated source in admitted table %d: %w", table, err)
		}
	}
	return nil
}

func (d *personalDirect) checkTopology() error {
	link, err := d.rtnl.LinkByName(d.profile.Interface)
	if err != nil {
		return err
	}
	a := link.Attrs()
	if (link.Type() != "device" && link.Type() != "veth") || a.EncapType != "ether" || len(a.HardwareAddr) != 6 ||
		a.MasterIndex != 0 || a.Flags&net.FlagUp == 0 || a.RawFlags&unix.IFF_LOWER_UP == 0 ||
		(a.Xdp != nil && (a.Xdp.Attached || a.Xdp.ProgId != 0 || a.Xdp.AttachMode != 0)) {
		return errors.New("direct uplink must be an up standalone Ethernet-like device without XDP")
	}
	if d.index == 0 {
		d.index, d.parent, d.mac = a.Index, a.ParentIndex, a.HardwareAddr.String()
	}
	if a.Index != d.index || a.ParentIndex != d.parent || a.HardwareAddr.String() != d.mac {
		return errors.New("direct uplink identity changed")
	}
	source, gateway := net.ParseIP(d.profile.DedicatedSource), net.ParseIP(d.profile.Gateway)
	addrs, err := d.rtnl.AddrList(nil, unix.AF_INET)
	if err != nil {
		return err
	}
	if directSharedIP(d.profile.Version) {
		// Shared-IP: the direct source is the single ordinary primary. There
		// is no dedicated /32 and no ordinary-table source exclusion; the
		// ordinary source is expected everywhere ambient traffic uses it.
		// checkDiscovery below re-verifies the ordinary primary and gateway.
	} else if !directAddressOK(addrs, source, d.index) {
		return errors.New("dedicated source must be a unique, usable noprefixroute /32 provisioned after an ordinary primary on the uplink")
	}
	for _, addr := range addrs {
		if addr.IP.Equal(gateway) {
			return errors.New("direct gateway is a local IPv4 address")
		}
	}
	if err := d.checkDiscovery(addrs); err != nil {
		return err
	}
	if !directSharedIP(d.profile.Version) {
		for _, table := range []int{unix.RT_TABLE_LOCAL, unix.RT_TABLE_MAIN, unix.RT_TABLE_DEFAULT} {
			if err := d.checkAdmittedTable(table, addrs); err != nil {
				return err
			}
		}
	}
	if err := d.checkGateway(gateway, source); err != nil {
		return err
	}
	for _, dev := range []string{"all", d.profile.Interface} {
		raw, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + dev + "/rp_filter")
		// With a VPN's ordinary return route elsewhere, strict reverse
		// path filtering is incompatible. Loose still requires a route.
		if err != nil || (strings.TrimSpace(string(raw)) != "0" && strings.TrimSpace(string(raw)) != "2") {
			return fmt.Errorf("direct requires disabled or loose rp_filter on %s: %v", dev, err)
		}
	}
	qs, err := d.rtnl.QdiscList(link)
	if err != nil {
		return err
	}
	for _, q := range qs {
		switch q.Type() {
		case "noqueue", "mq", "fq", "fq_codel", "pfifo_fast", "pfifo", "bfifo":
		default:
			return fmt.Errorf("unsupported direct uplink qdisc %s", q.Type())
		}
	}
	// The legacy firewall inventory (materialized xtables tables) is skipped
	// for best-effort shared-IP (v4): unrelated legacy rules are permitted to
	// coexist and are never interpreted or certified. v1/v2/v3 remain strict.
	if d.profile.Version != 4 {
		for _, path := range []string{"/proc/net/ip_tables_names", "/proc/net/ip6_tables_names"} {
			list, err := os.ReadFile(path)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if strings.TrimSpace(string(list)) != "" {
				return errors.New("foreign legacy netfilter table in direct profile")
			}
		}
	}
	policies, err := d.rtnl.XfrmPolicyList(unix.AF_INET)
	if err != nil {
		return fmt.Errorf("read IPv4 XFRM policies: %w", err)
	}
	if err := checkDirectXfrmPolicies(d.profile.Version, policies); err != nil {
		return err
	}
	states, err := d.rtnl.XfrmStateList(unix.AF_INET)
	if err != nil {
		return fmt.Errorf("read IPv4 XFRM states: %w", err)
	}
	if len(states) != 0 {
		return errors.New("direct profile requires no IPv4 XFRM state")
	}
	return directDeviceHooks(d.index)
}

func checkDirectXfrmPolicies(version int, policies []netlink.XfrmPolicy) error {
	for _, policy := range policies {
		// v4 tolerates policies attached to another socket. Linux only
		// permits socket input/output, not socket forwarding policies.
		if version == 4 && (policy.Dir == netlink.XFRM_SOCKET_IN || policy.Dir == netlink.XFRM_SOCKET_OUT) {
			continue
		}
		if version == 4 {
			return errors.New("direct profile refuses global or unrecognized IPv4 XFRM policy")
		}
		return errors.New("direct profile requires no IPv4 XFRM policy")
	}
	return nil
}

func (d *personalDirect) checkGateway(gateway, source net.IP) error {
	var opts *netlink.RouteGetOptions
	if directSharedIP(d.profile.Version) {
		// An ambient policy can route even the gateway address elsewhere.
		// Verify the configured uplink without borrowing the ambient route.
		opts = &netlink.RouteGetOptions{Oif: d.profile.Interface}
	}
	resolved, err := d.rtnl.RouteGetWithOptions(gateway, opts)
	if err != nil {
		return fmt.Errorf("look up direct gateway on the selected uplink: %w", err)
	}
	if len(resolved) != 1 || resolved[0].LinkIndex != d.index || resolved[0].Type != unix.RTN_UNICAST ||
		len(resolved[0].Gw) != 0 || resolved[0].Src.To4() == nil ||
		resolved[0].Encap != nil || resolved[0].NewDst != nil || resolved[0].Via != nil {
		return errors.New("direct gateway lookup did not return one on-link IPv4 unicast path on the selected uplink")
	}
	if directSharedIP(d.profile.Version) {
		if !resolved[0].Src.Equal(source) {
			return fmt.Errorf("direct gateway must resolve on-link using the shared ordinary source on the selected uplink")
		}
	} else if resolved[0].Src.Equal(source) {
		return fmt.Errorf("direct gateway must resolve on-link using the ordinary source, not the dedicated source on the selected uplink")
	}
	return nil
}

// checkDiscovery re-verifies that a discovered profile still designates and
// resolves the same pinned source and gateway. It never re-pins: any change to
// the designated address or the on-link gateway fails closed. v1 profiles have
// nothing to re-verify and return nil. v2 re-discovers the labeled dedicated
// source; v3 re-discovers the single ordinary primary.
func (d *personalDirect) checkDiscovery(addrs []netlink.Addr) error {
	if !d.discovered {
		return nil
	}
	var source netip.Addr
	var err error
	if directSharedIP(d.profile.Version) {
		source, err = directDiscoverOrdinarySource(addrs, d.index)
	} else {
		source, err = directDiscoverSource(addrs, d.index, d.profile.Interface)
	}
	if err != nil {
		return err
	}
	routes, err := d.rtnl.RouteListFiltered(unix.AF_INET, &netlink.Route{}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return err
	}
	gateway, err := directDiscoverGateway(routes, d.index, source)
	if err != nil {
		return err
	}
	return directDiscoveryPinned(d.profile, source, gateway)
}

func (d *personalDirect) check(installed bool) error {
	if err := d.checkTopology(); err != nil {
		return fmt.Errorf("direct topology: %w", err)
	}
	if err := checkDirectNFT(d.nft, d.profile.Version == 4); err != nil {
		return fmt.Errorf("direct netfilter: %w", err)
	}
	tables, err := d.checkRoutes(installed)
	if err != nil {
		return fmt.Errorf("direct route/RPDB: %w", err)
	}
	addresses, err := d.rtnl.AddrList(nil, unix.AF_INET)
	if err != nil {
		return fmt.Errorf("direct source address readback: %w", err)
	}
	for _, table := range tables {
		// Shared-IP (v3/v4) deliberately omits ordinary-table source
		// exclusion: the direct source is the ordinary primary and is expected
		// to appear in ordinary tables alongside ambient traffic.
		if directSharedIP(d.profile.Version) {
			continue
		}
		if table == unix.RT_TABLE_MAIN {
			// A suppress-only main lookup re-reads main, which checkTopology
			// already verified for dedicated-source selection.
			continue
		}
		if err := d.checkAdmittedTable(table, addresses); err != nil {
			return fmt.Errorf("direct admitted table: %w", err)
		}
	}
	if installed {
		if err := directGroupHooks(d.group, d.hookID); err != nil {
			return fmt.Errorf("direct effective hooks: %w", err)
		}
	}
	return nil
}

func (d *personalDirect) prepareProfile(g *personalGroup, retain func()) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.check(false); err != nil {
		return err
	}
	if !directSharedIP(d.profile.Version) {
		if err := d.checkOldOwnership(); err != nil {
			return err
		}
	}
	var st unix.Stat_t
	if err := unix.Fstat(g.fd, &st); err != nil {
		return err
	}
	fd, err := unix.FcntlInt(uintptr(g.fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	d.group = os.NewFile(uintptr(fd), "personal direct group")
	if err := directGroupHooks(d.group, 0); err != nil {
		return err
	}
	for _, fam := range []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6} {
		// From the first persistent mutation onward, don't remove or
		// recycle the classifier group, even after an uncertain ACK.
		retain()
		p, err := m1CreateOwnedTable(directTableName, fam, directNFTFlags, directBudget)
		if err != nil {
			return fmt.Errorf("create persistent direct table (family %d): %w", fam, err)
		}
		defs, rules := directGuard(fam == nftables.TableFamilyIPv6, st.Ino, d.index, d.profile)
		p.expected = rules
		guard := directNFT{m1NFT: p, defs: defs}
		d.nft = append(d.nft, guard)
		if err := guard.install(); err != nil {
			return fmt.Errorf("install direct guard (family %d): %w", fam, err)
		}
	}
	if !directSharedIP(d.profile.Version) {
		if err := d.checkOldOwnership(); err != nil {
			return err
		}
	}
	// Install the terminal action before there can be a marked socket.
	for _, add := range []func() error{
		func() error { return d.rtnl.RuleAdd(directRouteRule(true)) },
		func() error { return d.rtnl.RouteAdd(d.route()) },
		func() error { return d.rtnl.RuleAdd(directRouteRule(false)) },
	} {
		if err := add(); err != nil {
			return fmt.Errorf("install direct routing: %w", err)
		}
	}
	d.hook, d.hookID, err = protectedHookLoad(d.group, []protectedInsn{
		{0xb7, 0x02, 0, int32(directMark)}, {0x63, 0x21, 16, 0}, {0xb7, 0x00, 0, 1}, {0x95, 0x00, 0, 0},
	})
	if err != nil {
		return fmt.Errorf("install direct socket-create hook: %w", err)
	}
	return d.check(true)
}

func (d *personalDirect) verify() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.check(d.hook != nil)
}

func (d *personalDirect) close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var err error
	if d.hook != nil {
		err = d.hook.Close() // New unmarked sockets in the retained group fail closed.
	}
	if d.group != nil {
		err = errors.Join(err, d.group.Close())
	}
	for _, p := range d.nft {
		err = errors.Join(err, p.conn.CloseLasting()) // Tables persist on close.
	}
	d.rtnl.Close()
	return err
}
