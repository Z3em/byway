//go:build byway_personal_direct_fixture && linux && amd64

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	nl "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	rtnlattrs "github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

const (
	fixtureEthernet          = "byway-eth"
	fixtureWiFi              = "byway-wifi"
	fixtureVPN               = "byway-vpn"
	fixtureSource            = "198.18.11.2"
	fixtureGateway           = "198.18.11.1"
	fixturePeer              = "198.18.30.9"
	fixtureUnderlay          = "198.18.10.2"
	fixtureRemote            = "198.18.10.1"
	fixtureTable             = 23001
	fixturePriority          = 110
	fixtureMark       uint32 = 0x21000000
	fixtureProvenance uint32 = 0x40000000
	fixtureMask       uint32 = 0xff000000
	fixtureProtocol          = 240
	fixtureNFTFlags          = 2 | 4 // OWNER | PERSIST
	fixtureIPTunLink         = rtnlattrs.IFLA_IPTUN_LINK
)

type directFixture struct {
	mu            sync.Mutex
	rtnl          *netlink.Handle
	nft           []*m1NFT
	group         *os.File
	hook          *os.File
	hookID        uint32
	index, iflink int
	mac           string
	started       bool
}

func init() { newPersonalDirectFixture = openDirectFixture }

func openDirectFixture() (personalDirectFixture, error) {
	self, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return nil, err
	}
	initNS, err := os.Stat("/proc/1/ns/net")
	if err != nil {
		return nil, err
	}
	if os.SameFile(self, initNS) {
		return nil, errors.New("direct fixture refuses the initial network namespace")
	}
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE, unix.NETLINK_NETFILTER, unix.NETLINK_XFRM)
	if err != nil {
		return nil, err
	}
	d := &directFixture{rtnl: h}
	fail := func(err error) (personalDirectFixture, error) { h.Close(); return nil, err }
	if err := h.SetSocketTimeout(250 * time.Millisecond); err != nil {
		return fail(err)
	}
	if err := d.checkTopology(); err != nil {
		return fail(fmt.Errorf("direct fixture startup topology: %w", err))
	}
	if err := d.checkNFT(); err != nil {
		return fail(fmt.Errorf("direct fixture startup nft readback: %w", err))
	}
	if err := d.checkRoutes(false); err != nil {
		return fail(fmt.Errorf("direct fixture startup route/RPDB readback: %w", err))
	}
	for _, family := range []netlink.InetFamily{unix.AF_INET, unix.AF_INET6} {
		flows, err := h.ConntrackTableList(netlink.ConntrackTable, family)
		if err != nil || len(flows) != 0 {
			return fail(fmt.Errorf("direct fixture requires empty %d conntrack at startup: %v", family, err))
		}
	}
	return d, nil
}

// netlink v1.3.0 writes IFLA_IPTUN_LINK but does not decode it on readback.
func fixtureTunnelUnderlay(tunnel, eth int) error {
	req := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(req[4:], uint32(tunnel))
	return protectedExchange(unix.NETLINK_ROUTE, unix.RTM_GETLINK, 0, req, func(b []byte, port uint32) (bool, error) {
		return true, fixtureReadTunnelLink(b, port, tunnel, eth)
	})
}

func fixtureReadTunnelLink(b []byte, port uint32, tunnel, eth int) error {
	bad := errors.New("unverified fixture IPIP underlay readback")
	if len(b) < 16+unix.SizeofIfInfomsg || binary.NativeEndian.Uint32(b) != uint32(len(b)) ||
		binary.NativeEndian.Uint16(b[4:]) != unix.RTM_NEWLINK || binary.NativeEndian.Uint16(b[6:]) != 0 ||
		binary.NativeEndian.Uint32(b[8:]) != 1 || binary.NativeEndian.Uint32(b[12:]) != port {
		return bad
	}
	row := b[16:]
	if row[0] != unix.AF_UNSPEC || binary.NativeEndian.Uint32(row[4:]) != uint32(tunnel) {
		return bad
	}
	nested := func(a protectedAttrs, key uint16) (protectedAttrs, error) {
		v := a[key]
		if v == nil {
			v = a[key|unix.NLA_F_NESTED]
		}
		if len(v) == 0 {
			return nil, bad
		}
		return protectedAttributes(v)
	}
	a, err := protectedAttributes(row[unix.SizeofIfInfomsg:])
	if err != nil {
		return errors.Join(bad, err)
	}
	if string(a[unix.IFLA_IFNAME]) != fixtureVPN+"\x00" {
		return bad
	}
	info, err := nested(a, unix.IFLA_LINKINFO)
	if err != nil {
		return errors.Join(bad, err)
	}
	if string(info[unix.IFLA_INFO_KIND]) != "ipip\x00" {
		return bad
	}
	data, err := nested(info, unix.IFLA_INFO_DATA)
	if err != nil {
		return errors.Join(bad, err)
	}
	link := data[fixtureIPTunLink]
	if len(link) != 4 || binary.NativeEndian.Uint32(link) != uint32(eth) {
		return bad
	}
	return nil
}

func (d *directFixture) checkTopology() error {
	links, err := d.rtnl.LinkList()
	if err != nil {
		return err
	}
	var eth, wifi netlink.Link
	var tunnel *netlink.Iptun
	for _, link := range links {
		switch link.Attrs().Name {
		case "lo", "tunl0":
		case fixtureEthernet:
			eth = link
		case fixtureWiFi:
			wifi = link
		case fixtureVPN:
			tunnel, _ = link.(*netlink.Iptun)
		default:
			return fmt.Errorf("unexpected link %q in direct fixture", link.Attrs().Name)
		}
	}
	if eth == nil || wifi == nil || tunnel == nil || eth.Type() != "veth" || wifi.Type() != "veth" ||
		tunnel.Local.String() != fixtureUnderlay || tunnel.Remote.String() != fixtureRemote ||
		tunnel.FlowBased || tunnel.EncapType != 0 ||
		eth.Attrs().MasterIndex != 0 || wifi.Attrs().MasterIndex != 0 ||
		eth.Attrs().Flags&net.FlagUp == 0 || eth.Attrs().RawFlags&unix.IFF_LOWER_UP == 0 ||
		wifi.Attrs().Flags&net.FlagUp == 0 || wifi.Attrs().RawFlags&unix.IFF_LOWER_UP == 0 {
		return errors.New("direct fixture Ethernet, Wi-Fi, or pinned IPIP underlay not present")
	}
	if err := fixtureTunnelUnderlay(tunnel.Attrs().Index, eth.Attrs().Index); err != nil {
		return err
	}
	a := wifi.Attrs()
	if d.index == 0 {
		d.index, d.iflink, d.mac = a.Index, a.ParentIndex, a.HardwareAddr.String()
	}
	if a.Index != d.index || a.ParentIndex != d.iflink || a.HardwareAddr.String() != d.mac {
		return errors.New("direct fixture Wi-Fi identity changed")
	}
	addresses, err := d.rtnl.AddrList(nil, unix.AF_INET)
	if err != nil {
		return err
	}
	// No privileged daemon packet can share the exclusive source merely
	// because Linux selected it on the ordinary path: the nft raw guard
	// forbids that independently.
	var source, underlay, wifiSource, tunnelSource int
	for _, v := range addresses {
		switch v.IP.String() {
		case fixtureSource:
			ones, bits := v.Mask.Size()
			if v.LinkIndex != a.Index || ones != 24 || bits != 32 || v.Scope != unix.RT_SCOPE_UNIVERSE {
				return errors.New("unverified direct source assignment")
			}
			source++
		case fixtureUnderlay:
			ones, bits := v.Mask.Size()
			if v.LinkIndex != eth.Attrs().Index || ones != 24 || bits != 32 || v.Scope != unix.RT_SCOPE_UNIVERSE {
				return errors.New("unverified fixture IPIP source assignment")
			}
			underlay++
		case "198.18.40.2":
			if v.LinkIndex == wifi.Attrs().Index {
				wifiSource++
			}
		case "198.18.20.2":
			if v.LinkIndex == tunnel.Attrs().Index {
				tunnelSource++
			}
		}
	}
	if source != 1 || underlay != 1 || wifiSource != 1 || tunnelSource != 1 {
		return errors.New("missing or ambiguous fixture IPv4 source assignment")
	}
	for _, path := range []struct {
		dest, source string
		index        int
	}{
		{fixtureGateway, fixtureSource, a.Index},
		{fixtureRemote, fixtureUnderlay, eth.Attrs().Index},
		{"2001:db8:11::1", "2001:db8:11::2", eth.Attrs().Index},
		{fixturePeer, "198.18.20.2", tunnel.Attrs().Index},
		{"198.18.40.1", "198.18.40.2", wifi.Attrs().Index},
	} {
		resolved, err := d.rtnl.RouteGet(net.ParseIP(path.dest))
		if err != nil || len(resolved) != 1 || resolved[0].LinkIndex != path.index ||
			resolved[0].Src.String() != path.source || len(resolved[0].Gw) != 0 {
			return fmt.Errorf("unverified fixture ambient/on-link route to %s: %v", path.dest, err)
		}
	}
	qdiscs, err := d.rtnl.QdiscList(wifi)
	if err != nil {
		return err
	}
	for _, q := range qdiscs {
		if q.Type() != "noqueue" {
			return fmt.Errorf("unexpected qdisc %s on fixture direct leg", q.Type())
		}
	}
	policies, err := d.rtnl.XfrmPolicyList(unix.AF_INET)
	if err != nil || len(policies) != 0 {
		return fmt.Errorf("fixture requires no IPv4 XFRM policy: %v", err)
	}
	states, err := d.rtnl.XfrmStateList(unix.AF_INET)
	if err != nil || len(states) != 0 {
		return fmt.Errorf("fixture requires no IPv4 XFRM state: %v", err)
	}
	for _, path := range []string{"/proc/net/ip_tables_names", "/proc/net/ip6_tables_names"} {
		list, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if strings.TrimSpace(string(list)) != "" {
			return errors.New("foreign legacy netfilter table in direct fixture")
		}
	}
	return nil
}

func (d *directFixture) route() *netlink.Route {
	return &netlink.Route{Family: unix.AF_INET, Table: fixtureTable, LinkIndex: d.index, Gw: net.ParseIP(fixtureGateway),
		Src: net.ParseIP(fixtureSource), Type: unix.RTN_UNICAST, Protocol: fixtureProtocol}
}

func fixtureRule(terminal bool) *netlink.Rule {
	r := netlink.NewRule()
	mask := fixtureMask &^ fixtureProvenance
	r.Family, r.Priority, r.Mark, r.Mask, r.Protocol, r.IifName = unix.AF_INET, fixturePriority, fixtureMark, &mask, fixtureProtocol, "lo"
	r.Type, r.Table = unix.FR_ACT_TO_TBL, fixtureTable
	if terminal {
		r.Priority++
		r.Type, r.Table = unix.FR_ACT_UNREACHABLE, 0
	}
	return r
}

func (d *directFixture) checkRoutes(installed bool) error {
	routes, err := d.rtnl.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: fixtureTable}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return err
	}
	if !installed && len(routes) != 0 || installed && (len(routes) != 1 || !m1RouteEqual(routes[0], *d.route())) {
		return errors.New("direct fixture marked route table not exact")
	}
	var have, stop, local int
	const msg = unix.RTM_NEWRULE
	err = protectedExchange(unix.NETLINK_ROUTE, unix.RTM_GETRULE, unix.NLM_F_DUMP,
		[]byte{unix.AF_INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, func(b []byte, port uint32) (bool, error) {
			rows, done, err := protectedFrame(b, msg, unix.AF_INET, 12, port)
			if err != nil {
				return false, err
			}
			for _, row := range rows {
				a, err := protectedAttributes(row[12:])
				if err != nil {
					return false, err
				}
				if p := a[unix.FRA_PRIORITY]; p != nil && len(p) != 4 {
					return false, errors.New("bad policy priority")
				}
				priority := uint32(0)
				if p := a[unix.FRA_PRIORITY]; p != nil {
					priority = binary.NativeEndian.Uint32(p)
				}
				if priority == 32766 || priority == 32767 {
					if !fixtureExactRule(row, a, priority, false) {
						return false, errors.New("foreign ambient policy rule")
					}
					continue
				}
				if !fixtureExactRule(row, a, priority, installed) {
					return false, errors.New("foreign or changed rule in direct fixture")
				}
				switch priority {
				case 0:
					local++
				case fixturePriority:
					have++
				case fixturePriority + 1:
					stop++
				}
			}
			return done, nil
		})
	if err != nil {
		return err
	}
	if local != 1 || !installed && (have != 0 || stop != 0) || installed && (have != 1 || stop != 1) {
		return errors.New("missing or duplicate marked rule/terminal failure")
	}
	return nil
}

func fixtureExactRule(row []byte, a protectedAttrs, priority uint32, installed bool) bool {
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
	case fixturePriority, fixturePriority + 1:
		if !installed {
			return false
		}
		r := fixtureRule(priority == fixturePriority+1)
		table, action = uint32(r.Table), r.Type
		want[unix.FRA_PROTOCOL] = []byte{fixtureProtocol}
		want[unix.FRA_IIFNAME] = []byte("lo\x00")
		want[unix.FRA_FWMARK], want[unix.FRA_FWMASK] = m1U32(fixtureMark), m1U32(*r.Mask)
	default:
		return false
	}
	want[unix.FRA_TABLE] = m1U32(table)
	// Kernels use RT_TABLE_COMPAT when the table does not fit the byte.
	if table >= 256 {
		table = unix.RT_TABLE_COMPAT
	}
	// The default suppress-prefix field (-1) is not an active selector.
	if reflect.DeepEqual(a[unix.FRA_SUPPRESS_PREFIXLEN], m1U32(^uint32(0))) {
		want[unix.FRA_SUPPRESS_PREFIXLEN] = m1U32(^uint32(0))
	}
	return row[4] == byte(table) && row[7] == action && reflect.DeepEqual(a, want)
}

func fixtureBase(name string, hook *nftables.ChainHook, priority int32) nftables.Chain {
	return nftables.Chain{Name: name, Type: nftables.ChainTypeFilter, Hooknum: hook, Priority: nftables.ChainPriorityRef(nftables.ChainPriority(priority))}
}

func fixtureChains(ipv6 bool) []nftables.Chain {
	c := []nftables.Chain{fixtureBase("out", nftables.ChainHookOutput, -450)}
	if !ipv6 {
		c = append(c, fixtureBase("in", nftables.ChainHookPrerouting, -450), fixtureBase("late", nftables.ChainHookPostrouting, 300),
			nftables.Chain{Name: "direct"})
	}
	return c
}

func fixtureIPv4(s string) []byte                     { return net.ParseIP(s).To4() }
func fixtureVerdict(v expr.VerdictKind) *expr.Verdict { return &expr.Verdict{Kind: v} }
func fixtureCmp(n uint32) *expr.Cmp                   { return m1Cmp(expr.CmpOpEq, m1U32(n)) }
func fixtureMeta(key expr.MetaKey) *expr.Meta         { return &expr.Meta{Key: key, Register: 1} }

func fixtureRules(ipv6 bool, id uint64, index int) map[string][][]expr.Any {
	socket := []expr.Any{&expr.Socket{Key: expr.SocketKeyCgroupv2, Level: 2, Register: 1},
		m1Cmp(expr.CmpOpEq, binary.NativeEndian.AppendUint64(nil, id))}
	drop, accept := fixtureVerdict(expr.VerdictDrop), fixtureVerdict(expr.VerdictAccept)
	if ipv6 {
		return map[string][][]expr.Any{"out": {append(socket, drop)}}
	}
	addr := func(off uint32, s string) []expr.Any {
		return []expr.Any{m1IPLoad(off), m1Cmp(expr.CmpOpEq, fixtureIPv4(s))}
	}
	metaMask := func() []expr.Any {
		return []expr.Any{fixtureMeta(expr.MetaKeyMARK), m1Bits(m1U32(fixtureMask), m1U32(0))}
	}
	marked := fixtureMark | fixtureProvenance
	matchDirect := append(socket, &expr.Verdict{Kind: expr.VerdictJump, Chain: "direct"})
	rules := map[string][][]expr.Any{
		"out": {matchDirect, append(addr(12, fixtureSource), drop), append(metaMask(), m1Cmp(expr.CmpOpNeq, m1U32(0)), drop)},
		"in": {append(addr(12, fixtureSource), drop),
			// A Wi-Fi packet addressed to the exclusive source is not proof
			// of socket ownership. Require the receive-tuple socket lookup
			// to resolve to the exact direct cgroup before allowing it in.
			append([]expr.Any{m1IPLoad(16), m1Cmp(expr.CmpOpEq, fixtureIPv4(fixtureSource)), fixtureMeta(expr.MetaKeyIIF), fixtureCmp(uint32(index)),
				m1IPLoad(12), m1Cmp(expr.CmpOpEq, fixtureIPv4(fixturePeer))}, append(socket, accept)...),
			append(addr(16, fixtureSource), drop)},
		"late": {
			append(metaMask(), fixtureCmp(marked), fixtureMeta(expr.MetaKeyOIF), fixtureCmp(uint32(index)),
				m1IPLoad(12), m1Cmp(expr.CmpOpEq, fixtureIPv4(fixtureSource)),
				m1IPLoad(16), m1Cmp(expr.CmpOpNeq, fixtureIPv4(fixtureGateway)),
				m1Cmp(expr.CmpOpEq, fixtureIPv4(fixturePeer)),
				&expr.Rt{Key: expr.RtNexthop4, Register: 1}, m1Cmp(expr.CmpOpEq, fixtureIPv4(fixtureGateway)), accept),
			append(metaMask(), m1Cmp(expr.CmpOpNeq, m1U32(0)), drop),
			append(addr(12, fixtureSource), drop),
		},
	}
	for _, proto := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		rules["direct"] = append(rules["direct"], append(metaMask(), fixtureCmp(fixtureMark),
			m1IPLoad(12), m1Cmp(expr.CmpOpEq, fixtureIPv4(fixtureSource)), m1IPLoad(16), m1Cmp(expr.CmpOpEq, fixtureIPv4(fixturePeer)),
			fixtureMeta(expr.MetaKeyL4PROTO), m1Cmp(expr.CmpOpEq, []byte{proto}),
			&expr.Immediate{Register: 1, Data: m1U32(marked)}, &expr.Meta{Key: expr.MetaKeyMARK, Register: 1, SourceRegister: true}, accept))
	}
	rules["direct"] = append(rules["direct"], []expr.Any{drop})
	return rules
}

func (d *directFixture) checkNFT() error {
	n, err := nftables.New(nftables.WithSockOptions(func(c *nl.Conn) error { return c.SetDeadline(time.Now().Add(250 * time.Millisecond)) }))
	if err != nil {
		return err
	}
	tables, err := n.ListTables()
	if err != nil {
		return err
	}
	if len(tables) != len(d.nft) {
		return errors.New("foreign nft/NAT table or missing persistent fixture guard")
	}
	for _, p := range d.nft {
		count := 0
		for _, t := range tables {
			if t.Name == p.table.Name && t.Family == p.table.Family && t.Flags == binary.NativeEndian.Uint32(binary.BigEndian.AppendUint32(nil, fixtureNFTFlags)) {
				count++
			}
		}
		if count != 1 {
			return errors.New("fixture guard ownership/persistence changed")
		}
	}
	chains, err := n.ListChains()
	if err != nil {
		return err
	}
	for _, p := range d.nft {
		want := fixtureChains(p.table.Family == nftables.TableFamilyIPv6)
		seen := map[string]bool{}
		for _, c := range chains {
			if c.Table.Name != p.table.Name || c.Table.Family != p.table.Family {
				continue
			}
			matches := false
			for _, w := range want {
				if c.Name == w.Name && c.Type == w.Type && c.Device == "" && reflect.DeepEqual(c.Hooknum, w.Hooknum) &&
					reflect.DeepEqual(c.Priority, w.Priority) && (c.Policy == nil || *c.Policy == nftables.ChainPolicyAccept) {
					matches = true
					break
				}
			}
			if !matches || seen[c.Name] {
				return errors.New("fixture chain identity changed")
			}
			seen[c.Name] = true
			if err := protectedNFTChain(p, c.Name); err != nil {
				return err
			}
		}
		if len(seen) != len(want) {
			return errors.New("fixture chain missing")
		}
	}
	return nil
}

func (d *directFixture) prepare(g *personalGroup) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.started {
		return errPersonalFixtureUsed
	}
	d.started = true
	if err := d.checkState(false); err != nil {
		return fmt.Errorf("direct fixture prepare preflight: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(g.fd, &st); err != nil {
		return fmt.Errorf("direct fixture BPF group stat: %w", err)
	}
	fd, err := unix.FcntlInt(uintptr(g.fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("direct fixture BPF group duplicate FD: %w", err)
	}
	d.group = os.NewFile(uintptr(fd), "direct fixture group")
	if err := d.checkOtherHooks(); err != nil {
		return fmt.Errorf("direct fixture BPF preflight hooks: %w", err)
	}
	for _, spec := range []struct {
		name string
		fam  nftables.TableFamily
	}{{"IPv4", nftables.TableFamilyIPv4}, {"IPv6", nftables.TableFamilyIPv6}} {
		p, err := m1CreateOwnedTable("byway_direct_fixture", spec.fam, fixtureNFTFlags, 250*time.Millisecond)
		if err != nil {
			return fmt.Errorf("direct fixture nft create owned %s table: %w", spec.name, err)
		}
		d.nft = append(d.nft, p)
		if err := fixtureInstallGuard(p, st.Ino, d.index); err != nil {
			return fmt.Errorf("direct fixture nft flush %s guard: %w", spec.name, err)
		}
	}
	// With the raw exclusivity hooks installed and before release, reject
	// older conntrack entries that could claim either direction of the
	// source. This does not inventory pre-existing local sockets.
	flows, err := d.rtnl.ConntrackTableList(netlink.ConntrackTable, unix.AF_INET)
	if err != nil {
		return fmt.Errorf("direct fixture post-guard IPv4 conntrack readback: %w", err)
	}
	for _, flow := range flows {
		for _, addr := range []net.IP{flow.Forward.SrcIP, flow.Forward.DstIP, flow.Reverse.SrcIP, flow.Reverse.DstIP} {
			if addr.String() == fixtureSource {
				return errors.New("ambient conntrack already claims the fixture direct source")
			}
		}
	}
	// Terminal first. Failure at any later stage retains safe residue.
	if err := d.rtnl.RuleAdd(fixtureRule(true)); err != nil {
		return fmt.Errorf("direct fixture add terminal RPDB rule: %w", err)
	}
	if err := d.rtnl.RouteAdd(d.route()); err != nil {
		return fmt.Errorf("direct fixture add marked route: %w", err)
	}
	if err := d.rtnl.RuleAdd(fixtureRule(false)); err != nil {
		return fmt.Errorf("direct fixture add lookup RPDB rule: %w", err)
	}
	d.hook, d.hookID, err = protectedHookLoad(d.group, []protectedInsn{
		{0xb7, 0x02, 0, int32(fixtureMark)}, {0x63, 0x21, 16, 0}, {0xb7, 0x00, 0, 1}, {0x95, 0x00, 0, 0},
	})
	if err != nil {
		return fmt.Errorf("direct fixture BPF socket-create load/attach: %w", err)
	}
	if err := d.check(); err != nil {
		return fmt.Errorf("direct fixture post-install exact readback: %w", err)
	}
	return nil
}

func fixtureInstallGuard(p *m1NFT, id uint64, index int) error {
	ipv6 := p.table.Family == nftables.TableFamilyIPv6
	p.expected = fixtureRules(ipv6, id, index)
	defs := fixtureChains(ipv6)
	chains := make([]*nftables.Chain, 0, len(defs))
	// Jump targets must exist in the transaction's next generation
	// before the kernel processes any referencing rule. Flush only once.
	for _, v := range defs {
		v.Table = p.table
		chains = append(chains, p.conn.AddChain(&v))
	}
	for _, c := range chains {
		for i, r := range p.expected[c.Name] {
			p.conn.AddRule(&nftables.Rule{Table: p.table, Chain: c, Exprs: r, UserData: p.tag(c.Name, i+1)})
		}
	}
	return p.conn.Flush()
}

func (d *directFixture) check() error {
	return d.checkState(d.started)
}

func (d *directFixture) checkState(installed bool) error {
	if err := d.checkTopology(); err != nil {
		return fmt.Errorf("topology: %w", err)
	}
	if err := d.checkNFT(); err != nil {
		return fmt.Errorf("nft readback: %w", err)
	}
	if err := d.checkRoutes(installed); err != nil {
		return fmt.Errorf("route/RPDB readback: %w", err)
	}
	if installed {
		if d.hook == nil {
			return errors.New("fixture socket-create hook unavailable")
		}
		if err := errors.Join(protectedHookCheck(d.group, d.hookID), d.checkOtherHooks()); err != nil {
			return fmt.Errorf("BPF hook readback: %w", err)
		}
	}
	return nil
}

func (d *directFixture) checkOtherHooks() error {
	return errors.Join(
		protectedCgroupHookCheck(d.group, unix.BPF_CGROUP_INET_EGRESS, 0),
		protectedCgroupHookCheck(d.group, unix.BPF_CGROUP_INET_INGRESS, 0),
	)
}

func (d *directFixture) verify() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.check()
}

func (d *directFixture) close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var err error
	if d.hook != nil {
		err = d.hook.Close()
	} // guard must reject newly unmarked sockets
	if d.group != nil {
		err = errors.Join(err, d.group.Close())
	}
	for _, p := range d.nft {
		err = errors.Join(err, p.conn.CloseLasting())
	} // PERSIST: never delete
	d.rtnl.Close()
	return err
}
