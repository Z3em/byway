//go:build byway_personal_direct_fixture && linux && amd64

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	nl "github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestDirectFixtureGuardBatchOrder(t *testing.T) {
	for _, spec := range []struct {
		name   string
		family nftables.TableFamily
		chains []string
		rules  int
	}{
		{"IPv4", nftables.TableFamilyIPv4, []string{"out", "in", "late", "direct"}, 12},
		{"IPv6", nftables.TableFamilyIPv6, []string{"out"}, 1},
	} {
		t.Run(spec.name, func(t *testing.T) {
			batches := 0
			c, err := nftables.New(nftables.WithTestDial(func(req []nl.Message) ([]nl.Message, error) {
				if len(req) == 0 { // nltest receive after queued replies are drained
					return nil, nil
				}
				batches++
				if len(req) != 2+len(spec.chains)+spec.rules ||
					req[0].Header.Type != unix.NFNL_MSG_BATCH_BEGIN ||
					req[len(req)-1].Header.Type != unix.NFNL_MSG_BATCH_END {
					t.Fatalf("unexpected guard batch: %d messages", len(req))
				}
				for i, m := range req[1 : len(req)-1] {
					if len(m.Data) < 4 || m.Data[0] != byte(spec.family) {
						t.Fatalf("message %d: unexpected family header: %x", i, m.Data)
					}
					if i < len(spec.chains) {
						if m.Header.Type != unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWCHAIN {
							t.Fatalf("message %d: chain %q must be defined before rules", i, spec.chains[i])
						}
						attrs, err := protectedAttributes(m.Data[4:])
						if err != nil || string(attrs[unix.NFTA_CHAIN_NAME]) != spec.chains[i]+"\x00" {
							t.Fatalf("message %d: unexpected chain attributes: %v, %v", i, attrs, err)
						}
					} else if m.Header.Type != unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWRULE {
						t.Fatalf("message %d: expected rule after all definitions", i)
					}
				}
				return req, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			p := &m1NFT{conn: c, table: &nftables.Table{Name: "byway_direct_fixture", Family: spec.family}}
			if err := fixtureInstallGuard(p, 99, 17); err != nil {
				t.Fatal(err)
			}
			if batches != 1 {
				t.Fatalf("guard staged in %d batches, want 1", batches)
			}
			if spec.family == nftables.TableFamilyIPv4 {
				out := p.expected["out"][0]
				jump, ok := out[len(out)-1].(*expr.Verdict)
				if !ok || jump.Kind != expr.VerdictJump || jump.Chain != "direct" {
					t.Fatal("expected out rule to reference predeclared direct chain")
				}
			}
		})
	}
}

func TestDirectFixturePolicySeal(t *testing.T) {
	direct := strings.Replace(personalTestConfig, `policy = "host"`, `policy = "direct"`, 1)
	if _, err := decodeConfig(strings.NewReader(direct)); !errors.Is(err, errPersonalDirectUnavailable) {
		t.Fatalf("tag alone must not enable configured direct: %v", err)
	}
	opted := strings.Replace(direct, `account = "desktop"`, "account = \"desktop\"\ndirect_fixture = true", 1)
	if _, err := decodeConfig(strings.NewReader(opted)); err != nil {
		t.Fatalf("fixed fixture config rejected: %v", err)
	}
	if err := runPersonalCLI([]string{"--policy", "direct", "true"}); !errors.Is(err, errPersonalDirectUnavailable) {
		t.Fatal("tag enabled ordinary ad hoc direct")
	}
}

func TestDirectFixtureStopRetainsClassifierGroup(t *testing.T) {
	p := personalGroup{name: "owned", retain: true}
	if veto, err := p.cleanupVeto(false); !veto || err != nil {
		t.Fatal("idle group can be removed underneath persistent classifier")
	}
	if veto, err := p.cleanupVeto(true); !veto || err == nil {
		t.Fatal("stop does not preserve and report classifier residue")
	}
	p.retain = false
	if veto, err := p.cleanupVeto(true); veto || err != nil {
		t.Fatal("ordinary idle group cleanup changed")
	}
}

func TestDirectFixtureMarkedRuleReadback(t *testing.T) {
	row := make([]byte, 12)
	row[0], row[4], row[7] = unix.AF_INET, unix.RT_TABLE_COMPAT, unix.FR_ACT_TO_TBL
	r := fixtureRule(false)
	mask := *r.Mask
	attrs := protectedAttrs{
		unix.FRA_TABLE: m1U32(fixtureTable), unix.FRA_PRIORITY: m1U32(fixturePriority),
		unix.FRA_PROTOCOL: {fixtureProtocol}, unix.FRA_IIFNAME: []byte("lo\x00"),
		unix.FRA_FWMARK: m1U32(fixtureMark), unix.FRA_FWMASK: m1U32(mask),
		unix.FRA_SUPPRESS_PREFIXLEN: m1U32(^uint32(0)),
	}
	if fixtureMark&mask != (fixtureMark|fixtureProvenance)&mask || !fixtureExactRule(row, attrs, fixturePriority, true) ||
		fixtureExactRule(row, attrs, fixturePriority, false) {
		t.Fatal("lookup identity, provenance bit, or non-adoption invariant lost")
	}
	attrs[unix.FRA_OIFNAME] = []byte("other\x00")
	if fixtureExactRule(row, attrs, fixturePriority, true) {
		t.Fatal("foreign rule selector accepted")
	}
	delete(attrs, unix.FRA_OIFNAME)
	row[4], row[7] = 0, unix.FR_ACT_UNREACHABLE
	attrs[unix.FRA_TABLE], attrs[unix.FRA_PRIORITY] = m1U32(0), m1U32(fixturePriority+1)
	if !fixtureExactRule(row, attrs, fixturePriority+1, true) {
		t.Fatal("missing terminal fail-closed readback")
	}
	row[7] = unix.FR_ACT_TO_TBL
	if fixtureExactRule(row, attrs, fixturePriority+1, true) {
		t.Fatal("nonterminal replacement accepted")
	}
}

func TestDirectFixtureLateEnvelope(t *testing.T) {
	chains := fixtureRules(false, 99, 17)
	if fixtureNFTFlags != 6 || len(chains["out"]) != 3 || len(chains["in"]) != 3 || len(chains["late"]) != 3 {
		t.Fatal("missing persistent source/provenance guard")
	}
	reply := chains["in"][1]
	sk, ok := reply[len(reply)-3].(*expr.Socket)
	id, cmp := reply[len(reply)-2].(*expr.Cmp)
	if !ok || !cmp || sk.Key != expr.SocketKeyCgroupv2 || sk.Level != 2 ||
		id.Op != expr.CmpOpEq || !bytes.Equal(id.Data, binary.NativeEndian.AppendUint64(nil, 99)) ||
		reply[len(reply)-1].(*expr.Verdict).Kind != expr.VerdictAccept ||
		chains["in"][2][2].(*expr.Verdict).Kind != expr.VerdictDrop {
		t.Fatal("direct-source replies must resolve to the exact direct cgroup or be dropped")
	}
	for _, late := range chains["late"] {
		for _, x := range late {
			if _, ok := x.(*expr.Socket); ok {
				t.Fatal("postrouting socket lookup is not supported")
			}
		}
	}
	var nextHop, source, gatewayExcluded bool
	for _, x := range chains["late"][0] {
		switch v := x.(type) {
		case *expr.Rt:
			nextHop = v.Key == expr.RtNexthop4
			wire, err := expr.Marshal(unix.NFPROTO_IPV4, v)
			if err != nil {
				t.Fatal(err)
			}
			list := protectedAttr(unix.NFTA_LIST_ELEM|unix.NLA_F_NESTED, wire)
			if err := protectedNFTExpressionsFamily(unix.NFPROTO_IPV4, list, []expr.Any{v}); err != nil {
				t.Fatalf("route expression readback: %v", err)
			}
			if err := protectedNFTExpressionsFamily(unix.NFPROTO_IPV4, list, []expr.Any{&expr.Rt{Key: expr.RtNexthop6, Register: 1}}); err == nil {
				t.Fatal("changed route expression accepted")
			}
		case *expr.Cmp:
			source = source || bytes.Equal(v.Data, fixtureIPv4(fixtureSource)) && v.Op == expr.CmpOpEq
			gatewayExcluded = gatewayExcluded || bytes.Equal(v.Data, fixtureIPv4(fixtureGateway)) && v.Op == expr.CmpOpNeq
		}
	}
	if !nextHop || !source || !gatewayExcluded {
		t.Fatal("incomplete postrouting route/source envelope")
	}
	v6 := fixtureRules(true, 99, 17)["out"]
	if v6[0][len(v6[0])-1].(*expr.Verdict).Kind != expr.VerdictDrop {
		t.Fatal("native IPv6 is not independently denied")
	}
}

func TestDirectFixtureTunnelUnderlayReadback(t *testing.T) {
	record := func(infoFlags, dataFlags uint16, attrs []byte) []byte {
		info := protectedAttr(unix.IFLA_INFO_KIND, []byte("ipip\x00"))
		info = append(info, protectedAttr(unix.IFLA_INFO_DATA|dataFlags, attrs)...)
		b := make([]byte, 16+unix.SizeofIfInfomsg)
		b = append(b, protectedAttr(unix.IFLA_IFNAME, []byte(fixtureVPN+"\x00"))...)
		b = append(b, protectedAttr(unix.IFLA_LINKINFO|infoFlags, info)...)
		binary.NativeEndian.PutUint32(b, uint32(len(b)))
		binary.NativeEndian.PutUint16(b[4:], unix.RTM_NEWLINK)
		binary.NativeEndian.PutUint32(b[8:], 1)
		binary.NativeEndian.PutUint32(b[12:], 123)
		binary.NativeEndian.PutUint32(b[20:], 9)
		return b
	}
	link := protectedAttr(fixtureIPTunLink, m1U32(7))
	good := record(0, 0, link) // rtnetlink also uses legacy unflagged nests
	for _, wire := range [][]byte{good, record(unix.NLA_F_NESTED, unix.NLA_F_NESTED, link)} {
		if err := fixtureReadTunnelLink(wire, 123, 9, 7); err != nil {
			t.Fatal(err)
		}
	}
	for label, wire := range map[string][]byte{
		"truncated framing": good[:len(good)-1],
		"trailing framing":  append(bytes.Clone(good), 0),
		"duplicate link":    record(0, 0, append(bytes.Clone(link), protectedAttr(fixtureIPTunLink|unix.NLA_F_NET_BYTEORDER, m1U32(7))...)),
		"missing link":      record(0, 0, nil),
		"wrong underlay":    record(0, 0, protectedAttr(fixtureIPTunLink, m1U32(8))),
		"wrong link size":   record(0, 0, protectedAttr(fixtureIPTunLink, []byte{7})),
	} {
		if err := fixtureReadTunnelLink(wire, 123, 9, 7); err == nil {
			t.Errorf("%s accepted", label)
		}
	}
	if fixtureReadTunnelLink(good, 124, 9, 7) == nil || fixtureReadTunnelLink(good, 123, 10, 7) == nil {
		t.Fatal("accepted a different query port or tunnel device")
	}
}
