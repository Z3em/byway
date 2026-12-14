package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	nl "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	rtnlattrs "github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

var directTestProfile = PersonalDirectConfig{1, "uplink0", "192.0.2.1", "192.0.2.17"}

func TestPersonalDirectXfrmPolicies(t *testing.T) {
	local := []netlink.XfrmPolicy{{Dir: netlink.XFRM_SOCKET_IN}, {Dir: netlink.XFRM_SOCKET_OUT}}
	for version := 1; version <= 4; version++ {
		if err := checkDirectXfrmPolicies(version, nil); err != nil {
			t.Errorf("v%d rejected an empty policy dump: %v", version, err)
		}
		if err := checkDirectXfrmPolicies(version, local); (version == 4) != (err == nil) {
			t.Errorf("v%d socket-local admission: %v", version, err)
		}
		for _, dir := range []netlink.Dir{netlink.XFRM_DIR_IN, netlink.XFRM_DIR_OUT, netlink.XFRM_DIR_FWD, netlink.XFRM_SOCKET_FWD, 255} {
			mixed := append([]netlink.XfrmPolicy{{Dir: dir}}, local...)
			if checkDirectXfrmPolicies(version, mixed) == nil {
				t.Errorf("v%d admitted non-socket direction %d", version, dir)
			}
		}
	}
}

func TestPersonalDirectReservedTableUnowned(t *testing.T) {
	ownedTable := &nftables.Table{Name: directTableName, Family: nftables.TableFamilyIPv4, Flags: directTableOwnerFlags()}
	owned := []directNFT{{m1NFT: &m1NFT{table: ownedTable}}}
	for _, tc := range []struct {
		name  string
		fam   nftables.TableFamily
		flags uint32
		deny  bool
	}{
		{"unrelated", ownedTable.Family, 0, false},
		{directTableName, ownedTable.Family, 0, true},
		{directTableName, nftables.TableFamilyINet, ownedTable.Flags, true},
		{directTableName, ownedTable.Family, ownedTable.Flags, false},
	} {
		got := directReservedTableUnowned(&nftables.Table{Name: tc.name, Family: tc.fam, Flags: tc.flags}, owned)
		if got != tc.deny {
			t.Errorf("%+v: denied=%v", tc, got)
		}
	}
	if !directReservedTableUnowned(ownedTable, nil) {
		t.Fatal("reserved table at startup must not be adopted")
	}
}

func TestPersonalDirectConfigV1(t *testing.T) {
	direct := strings.Replace(personalTestConfig, `policy = "host"`, `policy = "direct"`, 1)
	if _, err := decodeConfig(strings.NewReader(direct)); !errors.Is(err, errPersonalDirectUnavailable) {
		t.Fatalf("direct enabled without profile: %v", err)
	}
	p := directTestProfile
	opt := fmt.Sprintf("\n[protected.direct]\nversion = %d\ninterface = %q\ngateway = %q\ndedicated_source = %q\n", p.Version, p.Interface, p.Gateway, p.DedicatedSource)
	cfg, err := decodeConfig(strings.NewReader(direct + opt))
	if err != nil || cfg.Protected.Direct == nil || *cfg.Protected.Direct != p {
		t.Fatalf("normal config rejected: %v", err)
	}
	for _, invalid := range []string{
		strings.Replace(opt, p.Interface, "lo", 1),
		strings.Replace(opt, p.Gateway, p.DedicatedSource, 1),
		strings.Replace(opt, p.Gateway, "::ffff:192.0.2.1", 1),
		strings.Replace(opt, p.DedicatedSource, "169.254.1.1", 1),
		strings.Replace(opt, p.DedicatedSource, "", 1),
		opt + "assert_dedicated = true\n",
	} {
		if _, err := decodeConfig(strings.NewReader(direct + invalid)); err == nil {
			t.Errorf("accepted unsupported direct config %q", invalid)
		}
	}
	if _, err := decodeConfig(strings.NewReader(personalTestConfig + opt)); err == nil {
		t.Fatal("enabled direct with no direct app")
	}
	if err := runPersonalCLI([]string{"--policy", "direct", "true"}); !errors.Is(err, errPersonalDirectUnavailable) {
		t.Fatal("normal binary enabled ad hoc direct")
	}
}

func TestPersonalDirectExactRouteRules(t *testing.T) {
	d := personalDirect{index: 17, profile: directTestProfile}
	rte := d.route()
	if rte.Src.String() != directTestProfile.DedicatedSource || rte.Gw.String() != directTestProfile.Gateway ||
		rte.LinkIndex != 17 || rte.Dst != nil || rte.Table != directTable || rte.Encap != nil {
		t.Fatalf("unexpected owned route: %v", rte)
	}
	for _, terminal := range []bool{false, true} {
		r := directRouteRule(terminal)
		if directWireMark&*r.Mask != directMark || r.IifName != "lo" || (r.Type == unix.FR_ACT_UNREACHABLE) != terminal {
			t.Fatal("early/late mark or terminal routing mismatch")
		}
		row := make([]byte, 12)
		row[0], row[7] = unix.AF_INET, r.Type
		if !terminal {
			row[4] = unix.RT_TABLE_COMPAT
		}
		a := protectedAttrs{unix.FRA_TABLE: m1U32(uint32(r.Table)), unix.FRA_PRIORITY: m1U32(uint32(r.Priority)),
			unix.FRA_PROTOCOL: {directProtocol}, unix.FRA_IIFNAME: []byte("lo\x00"),
			unix.FRA_FWMARK: m1U32(r.Mark), unix.FRA_FWMASK: m1U32(*r.Mask)}
		if !directExactRule(row, a, uint32(r.Priority), true) || directExactRule(row, a, uint32(r.Priority), false) {
			t.Fatal("exact rule readback/non-adoption failed")
		}
		a[unix.FRA_OIFNAME] = []byte("other\x00")
		if directExactRule(row, a, uint32(r.Priority), true) {
			t.Fatal("changed selector accepted")
		}
	}
}

func TestPersonalDirectSourceTopology(t *testing.T) {
	makeAddr := func(ip string, cidr, flags, dev int) netlink.Addr {
		return netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(cidr, 32)}, LinkIndex: dev, Flags: flags}
	}
	src := net.ParseIP(directTestProfile.DedicatedSource)
	ordinary := makeAddr("192.0.2.10", 24, 0, 7)
	dedicated := makeAddr(src.String(), 32, unix.IFA_F_NOPREFIXROUTE, 7)
	if !directAddressOK([]netlink.Addr{ordinary, dedicated}, src, 7) {
		t.Fatal("separately provisioned source not accepted")
	}
	for _, addresses := range [][]netlink.Addr{
		{dedicated}, {dedicated, ordinary}, {ordinary, dedicated, dedicated},
		{ordinary, makeAddr(src.String(), 24, unix.IFA_F_NOPREFIXROUTE, 7)},
		{ordinary, makeAddr(src.String(), 32, 0, 7)},
		{ordinary, makeAddr(src.String(), 32, unix.IFA_F_NOPREFIXROUTE, 8)},
	} {
		if directAddressOK(addresses, src, 7) {
			t.Errorf("accepted ambient or ambiguous source: %v", addresses)
		}
	}
}

func TestPersonalDirectExactGuardsAndBatch(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		fam := nftables.TableFamilyIPv4
		if v6 {
			fam = nftables.TableFamilyIPv6
		}
		defs, rules := directGuard(v6, 73, 7, directTestProfile)
		batches := 0
		conn, err := nftables.New(nftables.WithTestDial(func(req []nl.Message) ([]nl.Message, error) {
			if len(req) == 0 {
				return nil, nil
			}
			batches++
			for i, m := range req[1 : len(req)-1] {
				want := uint16(unix.NFT_MSG_NEWRULE)
				if i < len(defs) {
					want = unix.NFT_MSG_NEWCHAIN
				}
				if uint16(m.Header.Type) != uint16(unix.NFNL_SUBSYS_NFTABLES)<<8|want || m.Data[0] != byte(fam) {
					t.Fatalf("wrong message order/family in guard batch at %d", i)
				}
			}
			return req, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		p := directNFT{&m1NFT{conn: conn, table: &nftables.Table{Family: fam, Name: directTableName}, expected: rules}, defs}
		if err := p.install(); err != nil || batches != 1 {
			t.Fatalf("guard transaction: batches=%d err=%v", batches, err)
		}
		for chain, list := range rules {
			for _, rule := range list {
				var raw []byte
				for _, x := range rule {
					wire, err := expr.Marshal(byte(fam), x)
					if err != nil {
						t.Fatal(err)
					}
					raw = append(raw, protectedAttr(unix.NFTA_LIST_ELEM|unix.NLA_F_NESTED, wire)...)
				}
				if err := protectedNFTExpressionsFamily(byte(fam), raw, rule); err != nil {
					t.Fatalf("own expression readback in %s: %v", chain, err)
				}
			}
		}
		if v6 {
			if !directRuleExactGroupDrop(rules["out"][0], 73) {
				t.Fatal("native IPv6 output is not independently denied by cgroup")
			}
			continue
		}
		for _, chain := range []string{"direct", "late"} {
			var hop, exclude bool
			for _, x := range rules[chain][0] {
				switch e := x.(type) {
				case *expr.Rt:
					hop = e.Key == expr.RtNexthop4
				case *expr.Cmp:
					exclude = exclude || e.Op == expr.CmpOpNeq && bytes.Equal(e.Data, net.ParseIP(directTestProfile.Gateway).To4())
				}
			}
			if !hop || !exclude {
				t.Fatalf("missing exact next-hop and unambiguous destination in %s", chain)
			}
		}
		for _, inbound := range rules["in"][1:3] {
			next := len(inbound) - 3
			s := inbound[next].(*expr.Socket)
			if s.Key != expr.SocketKeyCgroupv2 || s.Level != 2 || !bytes.Equal(inbound[next+1].(*expr.Cmp).Data, protectedOrder.AppendUint64(nil, 73)) {
				t.Fatal("reply ownership is not exact")
			}
		}
		if rules["in"][3][2].(*expr.Verdict).Kind != expr.VerdictDrop {
			t.Fatal("unproved inbound destination not denied")
		}
	}
}

func TestPersonalDirectSharedGuard(t *testing.T) {
	shared := PersonalDirectConfig{3, "uplink0", "192.0.2.1", "192.0.2.10"}
	for _, v6 := range []bool{false, true} {
		fam := nftables.TableFamilyIPv4
		if v6 {
			fam = nftables.TableFamilyIPv6
		}
		defs, rules := directGuard(v6, 73, 7, shared)
		batches := 0
		conn, err := nftables.New(nftables.WithTestDial(func(req []nl.Message) ([]nl.Message, error) {
			if len(req) == 0 {
				return nil, nil
			}
			batches++
			for i, m := range req[1 : len(req)-1] {
				want := uint16(unix.NFT_MSG_NEWRULE)
				if i < len(defs) {
					want = unix.NFT_MSG_NEWCHAIN
				}
				if uint16(m.Header.Type) != uint16(unix.NFNL_SUBSYS_NFTABLES)<<8|want || m.Data[0] != byte(fam) {
					t.Fatalf("wrong message order/family in shared guard batch at %d", i)
				}
			}
			return req, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		p := directNFT{&m1NFT{conn: conn, table: &nftables.Table{Family: fam, Name: directTableName}, expected: rules}, defs}
		if err := p.install(); err != nil || batches != 1 {
			t.Fatalf("shared guard transaction: batches=%d err=%v", batches, err)
		}
		for chain, list := range rules {
			for _, rule := range list {
				var raw []byte
				for _, x := range rule {
					wire, err := expr.Marshal(byte(fam), x)
					if err != nil {
						t.Fatal(err)
					}
					raw = append(raw, protectedAttr(unix.NFTA_LIST_ELEM|unix.NLA_F_NESTED, wire)...)
				}
				if err := protectedNFTExpressionsFamily(byte(fam), raw, rule); err != nil {
					t.Fatalf("shared guard expression readback in %s: %v", chain, err)
				}
			}
		}
		if v6 {
			if len(defs) != 1 || len(rules["out"]) != 1 || !directRuleExactGroupDrop(rules["out"][0], 73) {
				t.Fatal("shared native IPv6 must drop only the exact group")
			}
			continue
		}
		names := map[string]bool{}
		for _, c := range defs {
			names[c.Name] = true
		}
		if len(defs) != 3 || !names["out"] || !names["late"] || !names["direct"] || names["in"] {
			t.Fatalf("shared IPv4 chains must be out/late/direct only: %v", names)
		}
		if len(rules["out"]) != 1 {
			t.Fatal("shared output chain must carry only the exact-group jump")
		}
		jump := rules["out"][0]
		if jump[0].(*expr.Socket).Level != 2 || jump[len(jump)-1].(*expr.Verdict).Kind != expr.VerdictJump {
			t.Fatal("shared output rule must be the exact group jumping to direct")
		}
		if len(rules["late"]) != 3 || len(rules["direct"]) != 3 {
			t.Fatalf("shared late/direct rule counts: late=%d direct=%d", len(rules["late"]), len(rules["direct"]))
		}
		// No broad mark drop (reserved()): a Bitwise with the reserved mask
		// followed by a direct-mark compare and a drop must never appear in
		// the shared guard, and no output/source ambient drop is installed.
		for chain, list := range rules {
			for _, rule := range list {
				for i := 0; i+2 < len(rule); i++ {
					bitwise, ok := rule[i].(*expr.Bitwise)
					cmpExpr, ok2 := rule[i+1].(*expr.Cmp)
					dropExpr, ok3 := rule[i+2].(*expr.Verdict)
					if ok && ok2 && ok3 && len(bitwise.Mask) == 4 &&
						binary.NativeEndian.Uint32(bitwise.Mask) == directRuleMask &&
						cmpExpr.Op == expr.CmpOpEq && bytes.Equal(cmpExpr.Data, m1U32(directMark)) &&
						dropExpr.Kind == expr.VerdictDrop {
						t.Fatalf("broad mark drop leaked into shared %s", chain)
					}
				}
			}
		}
		// late rule 0 accepts the exact wire tag inside the envelope.
		late0 := rules["late"][0]
		mark0 := late0[0].(*expr.Meta)
		cmp0 := late0[1].(*expr.Cmp)
		if mark0.Key != expr.MetaKeyMARK || cmp0.Op != expr.CmpOpEq ||
			!bytes.Equal(cmp0.Data, m1U32(directWireMark)) || late0[len(late0)-1].(*expr.Verdict).Kind != expr.VerdictAccept {
			t.Fatal("shared late rule 0 must accept the exact wire tag in the envelope")
		}
		// late rule 1 drops a failed tagged packet; rule 2 drops an exact
		// unstamped direct mark.
		for i, want := range []uint32{directWireMark, directMark} {
			rule := rules["late"][i+1]
			if len(rule) != 3 || rule[0].(*expr.Meta).Key != expr.MetaKeyMARK ||
				!bytes.Equal(rule[1].(*expr.Cmp).Data, m1U32(want)) || rule[2].(*expr.Verdict).Kind != expr.VerdictDrop {
				t.Fatalf("shared late rule %d does not drop mark %#x", i+1, want)
			}
		}
		// The direct chain stamps only TCP and UDP and fails closed otherwise.
		for i, proto := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
			rule := rules["direct"][i]
			if rule[0].(*expr.Meta).Key != expr.MetaKeyMARK || !bytes.Equal(rule[1].(*expr.Cmp).Data, m1U32(directMark)) ||
				rule[len(rule)-1].(*expr.Verdict).Kind != expr.VerdictAccept {
				t.Fatalf("shared direct stamp %d malformed", i)
			}
			found := false
			for _, x := range rule {
				if c, ok := x.(*expr.Cmp); ok && bytes.Equal(c.Data, []byte{proto}) {
					found = true
				}
			}
			if !found {
				t.Fatalf("shared direct stamp %d missing l4proto %d", i, proto)
			}
		}
		if rules["direct"][2][0].(*expr.Verdict).Kind != expr.VerdictDrop {
			t.Fatal("shared direct chain must fail closed")
		}
	}
}

func TestPersonalDirectSharedGuardV4(t *testing.T) {
	shared := PersonalDirectConfig{4, "uplink0", "192.0.2.1", "192.0.2.10"}
	for _, v6 := range []bool{false, true} {
		defs, rules := directGuard(v6, 73, 7, shared)
		if v6 {
			if len(defs) != 1 || len(rules["out"]) != 1 || !directRuleExactGroupDrop(rules["out"][0], 73) {
				t.Fatal("v4 native IPv6 must drop only the exact group")
			}
			continue
		}
		names := map[string]bool{}
		for _, c := range defs {
			names[c.Name] = true
		}
		if len(defs) != 3 || !names["out"] || !names["late"] || !names["direct"] || names["in"] {
			t.Fatalf("v4 IPv4 chains must be out/late/direct only: %v", names)
		}
		if len(rules["out"]) != 1 {
			t.Fatal("v4 output chain must carry only the exact-group jump")
		}
		// No broad mark drop (reserved()) may appear in the v4 guard.
		for chain, list := range rules {
			for _, rule := range list {
				for i := 0; i+2 < len(rule); i++ {
					bitwise, ok := rule[i].(*expr.Bitwise)
					cmpExpr, ok2 := rule[i+1].(*expr.Cmp)
					dropExpr, ok3 := rule[i+2].(*expr.Verdict)
					if ok && ok2 && ok3 && len(bitwise.Mask) == 4 &&
						binary.NativeEndian.Uint32(bitwise.Mask) == directRuleMask &&
						cmpExpr.Op == expr.CmpOpEq && bytes.Equal(cmpExpr.Data, m1U32(directMark)) &&
						dropExpr.Kind == expr.VerdictDrop {
						t.Fatalf("broad mark drop leaked into v4 %s", chain)
					}
				}
			}
		}
	}
}

func directRuleExactGroupDrop(r []expr.Any, id uint64) bool {
	s := r[0].(*expr.Socket)
	c := r[1].(*expr.Cmp)
	return s.Level == 2 && s.Key == expr.SocketKeyCgroupv2 && c.Op == expr.CmpOpEq &&
		bytes.Equal(c.Data, protectedOrder.AppendUint64(nil, id)) && r[2].(*expr.Verdict).Kind == expr.VerdictDrop
}

func TestPersonalDirectOwnershipAndRetention(t *testing.T) {
	src := net.ParseIP(directTestProfile.DedicatedSource)
	local := func(hex string) string { return "sl local_address rem_address\n 0: " + hex + ":ABCD 00000000:0000\n" }
	if err := directSocketOwners(strings.NewReader(local("00000000")), src); err != nil {
		t.Fatalf("wildcard should be handled by packet ownership, not a blanket refusal: %v", err)
	}
	asWord := fmt.Sprintf("%08X", protectedOrder.Uint32(src.To4()))
	mapped := fmt.Sprintf("0000000000000000%08X%s", protectedOrder.Uint32([]byte{0, 0, 0xff, 0xff}), asWord)
	for _, hex := range []string{asWord, mapped, "bad"} {
		if err := directSocketOwners(strings.NewReader(local(hex)), src); err == nil {
			t.Errorf("failed to reject ambiguous or owned source %s", hex)
		}
	}
	tuple := func(key uint16, address net.IP) []byte {
		ip := protectedAttr(rtnlattrs.CTA_IP_V4_SRC, address.To4())
		ip = append(ip, protectedAttr(rtnlattrs.CTA_IP_V4_DST, []byte{192, 0, 2, 1})...)
		return protectedAttr(key|unix.NLA_F_NESTED, protectedAttr(rtnlattrs.CTA_TUPLE_IP|unix.NLA_F_NESTED, ip))
	}
	orig := append([]byte{unix.AF_INET, unix.NFNETLINK_V0, 0, 0}, tuple(rtnlattrs.CTA_TUPLE_ORIG, net.IPv4(192, 0, 2, 10))...)
	if err := directConntrackRow(append(bytes.Clone(orig), tuple(rtnlattrs.CTA_TUPLE_REPLY, net.IPv4(192, 0, 2, 20))...), src); err != nil {
		t.Fatalf("unrelated conntrack denied: %v", err)
	}
	for _, row := range [][]byte{orig, append(bytes.Clone(orig), tuple(rtnlattrs.CTA_TUPLE_REPLY, src)...)} {
		if directConntrackRow(row, src) == nil {
			t.Fatal("missing or NAT-conflicting reply tuple accepted")
		}
	}
	group := personalGroup{name: "owned", retain: true}
	if veto, _ := group.cleanupVeto(false); !veto {
		t.Fatal("idle does not imply socket quiescence")
	}
	if veto, err := group.cleanupVeto(true); !veto || err == nil {
		t.Fatal("shutdown discarded or failed to report retained guard anchor")
	}
	if veto, err := (&personalGroup{}).cleanupVeto(true); veto || err != nil {
		t.Fatal("off/unused group cleanup regressed")
	}
}

func TestPersonalDirectConcreteTable(t *testing.T) {
	for table, ok := range map[uint32]bool{
		1: true, 99: true, 100: false, 200: true, 251: true, 252: false, 253: false, 254: false,
		255: false, 256: true, 500: true, 23001: false, unix.RT_TABLE_MAX: false, 0: false,
	} {
		if got := directConcreteTable(table); got != ok {
			t.Errorf("directConcreteTable(%d) = %t, want %t", table, got, ok)
		}
	}
}

func TestPersonalDirectReservedMark(t *testing.T) {
	// Byway reserves directRuleMask carrying directMark (0x21000000);
	// directWireMark reduces to the same value under that mask.
	for _, mark := range []uint32{
		directMark, directWireMark, 0x21000000 | 0x00ffffff, 0x61ffffff,
	} {
		if !directReservedMark(mark) {
			t.Errorf("directReservedMark(%#x) = false, want collision", mark)
		}
	}
	for _, mark := range []uint32{
		0, 0x10000000, 0x20000000, 0x31000000, 0x40000000, 0x41000000, 0x81000000, 0xbf000000,
		0xa1000000, 0xe1000000,
	} {
		if directReservedMark(mark) {
			t.Errorf("directReservedMark(%#x) = true, want disjoint", mark)
		}
	}
}

// laterWire builds a fib_rule_hdr row for a later IPv4 rule.
func laterWire(table uint32, action byte, flags uint32) []byte {
	row := make([]byte, 12)
	row[0] = unix.AF_INET
	if table < 256 {
		row[4] = byte(table)
	} else {
		row[4] = byte(unix.RT_TABLE_COMPAT)
	}
	row[7] = action
	binary.NativeEndian.PutUint32(row[8:], flags)
	return row
}

// laterAttrs builds the standard attribute set the kernel emits for a rule
// without an active mark/suppress selector (FRA_SUPPRESS_PREFIXLEN is always
// present, defaulting to the disabled sentinel).
func laterAttrs(table, priority uint32) protectedAttrs {
	return protectedAttrs{
		unix.FRA_TABLE:              m1U32(table),
		unix.FRA_PRIORITY:           m1U32(priority),
		unix.FRA_PROTOCOL:           {unix.RTPROT_BOOT},
		unix.FRA_SUPPRESS_PREFIXLEN: m1U32(^uint32(0)),
	}
}

func TestPersonalDirectLaterRule(t *testing.T) {
	base := func() ([]byte, protectedAttrs) {
		return laterWire(500, unix.FR_ACT_TO_TBL, 0), laterAttrs(500, 115)
	}
	good := map[string]struct {
		wire  func([]byte) []byte
		attr  func(protectedAttrs) protectedAttrs
		table uint32
	}{
		"selector-free": {},
		"small table": {
			wire:  func(r []byte) []byte { r[4] = byte(200); return r },
			attr:  func(a protectedAttrs) protectedAttrs { a[unix.FRA_TABLE] = m1U32(200); return a },
			table: 200,
		},
		"suppress default": {
			attr: func(a protectedAttrs) protectedAttrs { a[unix.FRA_SUPPRESS_PREFIXLEN] = m1U32(0); return a },
		},
		"suppress 32": {
			attr: func(a protectedAttrs) protectedAttrs { a[unix.FRA_SUPPRESS_PREFIXLEN] = m1U32(32); return a },
		},
		"suppress main": {
			wire: func(r []byte) []byte { r[4] = byte(unix.RT_TABLE_MAIN); return r },
			attr: func(a protectedAttrs) protectedAttrs {
				a[unix.FRA_TABLE] = m1U32(unix.RT_TABLE_MAIN)
				a[unix.FRA_SUPPRESS_PREFIXLEN] = m1U32(0)
				return a
			},
			table: unix.RT_TABLE_MAIN,
		},
		"inverted mark": {
			wire: func(r []byte) []byte { binary.NativeEndian.PutUint32(r[8:], unix.FIB_RULE_INVERT); return r },
			attr: func(a protectedAttrs) protectedAttrs {
				a[unix.FRA_FWMARK], a[unix.FRA_FWMASK] = m1U32(0x10000000), m1U32(0x10000000)
				return a
			},
		},
		"inverted full mask": {
			wire: func(r []byte) []byte { binary.NativeEndian.PutUint32(r[8:], unix.FIB_RULE_INVERT); return r },
			attr: func(a protectedAttrs) protectedAttrs {
				a[unix.FRA_FWMARK], a[unix.FRA_FWMASK] = m1U32(0x41000000), m1U32(^uint32(0))
				return a
			},
		},
		"inverted zero mark": {
			wire: func(r []byte) []byte { binary.NativeEndian.PutUint32(r[8:], unix.FIB_RULE_INVERT); return r },
			attr: func(a protectedAttrs) protectedAttrs {
				delete(a, unix.FRA_SUPPRESS_PREFIXLEN)
				a[unix.FRA_FWMASK] = m1U32(0x10000000)
				return a
			},
		},
	}
	for name, tc := range good {
		t.Run(name, func(t *testing.T) {
			row, attrs := base()
			if tc.wire != nil {
				row = tc.wire(row)
			}
			if tc.attr != nil {
				attrs = tc.attr(attrs)
			}
			want := tc.table
			if want == 0 {
				want = 500
			}
			got, err := directLaterRule(row, attrs, 115)
			if err != nil || got != want {
				t.Fatalf("admitted rule rejected: table=%d want=%d err=%v", got, want, err)
			}
		})
	}

	bad := map[string]struct {
		wire func([]byte) []byte
		attr func(protectedAttrs) protectedAttrs
		why  string
	}{
		"positive mark": {
			attr: func(a protectedAttrs) protectedAttrs {
				a[unix.FRA_FWMARK], a[unix.FRA_FWMASK] = m1U32(0x10000000), m1U32(0x10000000)
				return a
			},
			why: "mark selector",
		},
		"mark with extra flag": {
			wire: func(r []byte) []byte {
				binary.NativeEndian.PutUint32(r[8:], unix.FIB_RULE_INVERT|unix.FIB_RULE_PERMANENT)
				return r
			},
			attr: func(a protectedAttrs) protectedAttrs {
				a[unix.FRA_FWMARK], a[unix.FRA_FWMASK] = m1U32(0x10000000), m1U32(0x10000000)
				return a
			},
			why: "mark selector",
		},
		"mark plus suppression": {
			wire: func(r []byte) []byte { binary.NativeEndian.PutUint32(r[8:], unix.FIB_RULE_INVERT); return r },
			attr: func(a protectedAttrs) protectedAttrs {
				a[unix.FRA_FWMARK], a[unix.FRA_FWMASK] = m1U32(0x10000000), m1U32(0x10000000)
				a[unix.FRA_SUPPRESS_PREFIXLEN] = m1U32(0)
				return a
			},
			why: "mark selector",
		},
		"mark outside mask": {
			wire: func(r []byte) []byte { binary.NativeEndian.PutUint32(r[8:], unix.FIB_RULE_INVERT); return r },
			attr: func(a protectedAttrs) protectedAttrs {
				a[unix.FRA_FWMARK], a[unix.FRA_FWMASK] = m1U32(0x41000000), m1U32(0x01000000)
				return a
			},
			why: "malformed later",
		},
		"mark without mask": {
			wire: func(r []byte) []byte { binary.NativeEndian.PutUint32(r[8:], unix.FIB_RULE_INVERT); return r },
			attr: func(a protectedAttrs) protectedAttrs { a[unix.FRA_FWMARK] = m1U32(0x10000000); return a },
			why:  "malformed later",
		},
		"zero mask": {
			wire: func(r []byte) []byte { binary.NativeEndian.PutUint32(r[8:], unix.FIB_RULE_INVERT); return r },
			attr: func(a protectedAttrs) protectedAttrs {
				a[unix.FRA_FWMARK], a[unix.FRA_FWMASK] = m1U32(0x10000000), m1U32(0)
				return a
			},
			why: "malformed later",
		},
		"reserved lookup mark": {
			wire: func(r []byte) []byte { binary.NativeEndian.PutUint32(r[8:], unix.FIB_RULE_INVERT); return r },
			attr: func(a protectedAttrs) protectedAttrs {
				a[unix.FRA_FWMARK], a[unix.FRA_FWMASK] = m1U32(directMark), m1U32(directRuleMask)
				return a
			},
			why: "reserved mark collision",
		},
		"reserved wire mark": {
			wire: func(r []byte) []byte { binary.NativeEndian.PutUint32(r[8:], unix.FIB_RULE_INVERT); return r },
			attr: func(a protectedAttrs) protectedAttrs {
				a[unix.FRA_FWMARK], a[unix.FRA_FWMASK] = m1U32(directWireMark), m1U32(^uint32(0))
				return a
			},
			why: "reserved mark collision",
		},
		"suppress overlong": {
			attr: func(a protectedAttrs) protectedAttrs { a[unix.FRA_SUPPRESS_PREFIXLEN] = m1U32(33); return a },
			why:  "suppress-prefixlength",
		},
		"dst selector": {
			wire: func(r []byte) []byte { r[1] = 24; return r },
			attr: func(a protectedAttrs) protectedAttrs { a[unix.FRA_DST] = []byte{192, 0, 2, 0}; return a },
			why:  "unsupported later",
		},
		"iif selector": {
			attr: func(a protectedAttrs) protectedAttrs { a[unix.FRA_IIFNAME] = []byte("lo\x00"); return a },
			why:  "attribute",
		},
		"goto attribute": {
			attr: func(a protectedAttrs) protectedAttrs { a[unix.FRA_GOTO] = m1U32(120); return a },
			why:  "attribute",
		},
		"uid range": {
			attr: func(a protectedAttrs) protectedAttrs { a[unix.FRA_UID_RANGE] = make([]byte, 8); return a },
			why:  "attribute",
		},
		"blackhole action": {
			wire: func(r []byte) []byte { r[7] = unix.FR_ACT_BLACKHOLE; return r },
			why:  "unsupported later",
		},
		"prohibit action": {
			wire: func(r []byte) []byte { r[7] = unix.FR_ACT_PROHIBIT; return r },
			why:  "unsupported later",
		},
		"tos": {
			wire: func(r []byte) []byte { r[3] = 1; return r },
			why:  "unsupported later",
		},
		"missing table": {
			attr: func(a protectedAttrs) protectedAttrs { delete(a, unix.FRA_TABLE); return a },
			why:  "lacks a concrete table",
		},
		"reserved table local": {
			wire: func(r []byte) []byte { r[4] = 255; return r },
			attr: func(a protectedAttrs) protectedAttrs { a[unix.FRA_TABLE] = m1U32(255); return a },
			why:  "reserved table collision",
		},
		"reserved table main": {
			wire: func(r []byte) []byte { r[4] = 254; return r },
			attr: func(a protectedAttrs) protectedAttrs { a[unix.FRA_TABLE] = m1U32(254); return a },
			why:  "reserved table collision",
		},
		"main inverted mark": {
			wire: func(r []byte) []byte {
				r[4] = byte(unix.RT_TABLE_MAIN)
				binary.NativeEndian.PutUint32(r[8:], unix.FIB_RULE_INVERT)
				return r
			},
			attr: func(a protectedAttrs) protectedAttrs {
				a[unix.FRA_TABLE] = m1U32(unix.RT_TABLE_MAIN)
				a[unix.FRA_FWMARK], a[unix.FRA_FWMASK] = m1U32(0x10000000), m1U32(0x10000000)
				return a
			},
			why: "reserved table collision",
		},
		"suppress default": {
			wire: func(r []byte) []byte { r[4] = byte(unix.RT_TABLE_DEFAULT); return r },
			attr: func(a protectedAttrs) protectedAttrs {
				a[unix.FRA_TABLE] = m1U32(unix.RT_TABLE_DEFAULT)
				a[unix.FRA_SUPPRESS_PREFIXLEN] = m1U32(0)
				return a
			},
			why: "reserved table collision",
		},
		"suppress local": {
			wire: func(r []byte) []byte { r[4] = byte(unix.RT_TABLE_LOCAL); return r },
			attr: func(a protectedAttrs) protectedAttrs {
				a[unix.FRA_TABLE] = m1U32(unix.RT_TABLE_LOCAL)
				a[unix.FRA_SUPPRESS_PREFIXLEN] = m1U32(0)
				return a
			},
			why: "reserved table collision",
		},
		"reserved legacy table": {
			wire: func(r []byte) []byte { r[4] = 100; return r },
			attr: func(a protectedAttrs) protectedAttrs { a[unix.FRA_TABLE] = m1U32(routeTable); return a },
			why:  "reserved table collision",
		},
		"owned direct table": {
			wire: func(r []byte) []byte { r[4] = byte(unix.RT_TABLE_COMPAT); return r },
			attr: func(a protectedAttrs) protectedAttrs { a[unix.FRA_TABLE] = m1U32(directTable); return a },
			why:  "reserved table collision",
		},
		"contradictory table byte": {
			wire: func(r []byte) []byte { r[4] = 244; return r },
			why:  "contradictory later",
		},
		"wrong priority value": {
			attr: func(a protectedAttrs) protectedAttrs { a[unix.FRA_PRIORITY] = m1U32(116); return a },
			why:  "malformed later",
		},
	}
	for name, tc := range bad {
		t.Run(name, func(t *testing.T) {
			row, attrs := base()
			if tc.wire != nil {
				row = tc.wire(row)
			}
			if tc.attr != nil {
				attrs = tc.attr(attrs)
			}
			if _, err := directLaterRule(row, attrs, 115); err == nil || !strings.Contains(err.Error(), tc.why) {
				t.Fatalf("expected refusal containing %q, got %v", tc.why, err)
			}
		})
	}
}

func TestPersonalDirectRouteSource(t *testing.T) {
	src := net.ParseIP(directTestProfile.DedicatedSource)
	addr := func(ip string, cidr, dev, flags int) netlink.Addr {
		return netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(cidr, 32)},
			LinkIndex: dev, Scope: unix.RT_SCOPE_UNIVERSE, Flags: flags}
	}
	// Uplink 17: ordinary primary 192.0.2.10/24, a secondary, then the
	// dedicated 192.0.2.17/32 noprefixroute. Device 9: its own ordinary
	// primary 198.18.20.2/30.
	addresses := []netlink.Addr{
		addr("192.0.2.10", 24, 17, 0),
		addr("192.0.2.11", 24, 17, unix.IFA_F_SECONDARY),
		addr(src.String(), 32, 17, unix.IFA_F_NOPREFIXROUTE),
		addr("198.18.20.2", 30, 9, 0),
	}
	mk := func() netlink.Route {
		return netlink.Route{Family: unix.AF_INET, Type: unix.RTN_UNICAST, LinkIndex: 17}
	}
	pinned := func(r netlink.Route, ip string) netlink.Route { r.Src = net.ParseIP(ip); return r }
	for _, r := range []netlink.Route{
		mk(),
		pinned(mk(), "192.0.2.10"),
		{Family: unix.AF_INET, Type: unix.RTN_UNICAST, LinkIndex: 9},
		pinned(netlink.Route{Family: unix.AF_INET, Type: unix.RTN_UNICAST, LinkIndex: 9}, "198.18.20.2"),
	} {
		if err := directRouteSourceOK(r, src, addresses); err != nil {
			t.Errorf("accepted ordinary admitted route %+v: %v", r, err)
		}
	}
	for name, r := range map[string]netlink.Route{
		"explicit dedicated":        pinned(mk(), src.String()),
		"preferred on other device": {Family: unix.AF_INET, Type: unix.RTN_UNICAST, LinkIndex: 9, Src: net.ParseIP("192.0.2.10")},
		"unknown preferred":         {Family: unix.AF_INET, Type: unix.RTN_UNICAST, LinkIndex: 17, Src: net.ParseIP("192.0.2.99")},
		"secondary preferred":       pinned(mk(), "192.0.2.11"),
		"addressless egress":        {Family: unix.AF_INET, Type: unix.RTN_UNICAST, LinkIndex: 5},
		"dedicated next hop":        {Family: unix.AF_INET, Type: unix.RTN_UNICAST, LinkIndex: 17, Gw: src},
		"implicit host scope":       {Family: unix.AF_INET, Type: unix.RTN_UNICAST, LinkIndex: 17, Scope: unix.RT_SCOPE_HOST},
		"multipath":                 {Family: unix.AF_INET, Type: unix.RTN_UNICAST, LinkIndex: 17, MultiPath: []*netlink.NexthopInfo{{}}},
		"encap":                     {Family: unix.AF_INET, Type: unix.RTN_UNICAST, LinkIndex: 17, Encap: &netlink.MPLSEncap{}},
		"via":                       {Family: unix.AF_INET, Type: unix.RTN_UNICAST, LinkIndex: 17, Via: &netlink.Via{}},
		"unpinned":                  {Family: unix.AF_INET, Type: unix.RTN_UNICAST, LinkIndex: 0},
		"nonunicast":                {Family: unix.AF_INET, Type: unix.RTN_BLACKHOLE, LinkIndex: 17},
	} {
		if err := directRouteSourceOK(r, src, addresses); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
