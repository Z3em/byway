package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func TestProtectedReservationRollback(t *testing.T) {
	tests := []struct {
		name                  string
		faultAt               string
		startOK, stopOK       bool
		ownedRoute, ownedRule bool
		want                  []string
	}{
		{"complete", "", true, true, false, false, []string{"add-route", "add-rule", "del-rule", "del-route"}},
		{"before-route", "fresh-route", false, true, false, false, nil},
		{"after-route", "fresh-rule", false, true, false, false, []string{"add-route", "del-route"}},
		{"ambiguous-route", "add-route", false, false, true, false, []string{"add-route"}},
		{"ambiguous-rule", "add-rule", false, false, true, true, []string{"add-route", "add-rule"}},
		{"route-postcondition-failed", "check-10", false, false, true, false, []string{"add-route"}},
		{"rule-postcondition-failed", "check-11", false, false, true, true, []string{"add-route", "add-rule"}},
		{"foreign-on-preflight", "check-00", false, true, false, false, nil},
		{"no-route-removal-after-rule-delete-uncertainty", "del-rule", true, false, true, false, []string{"add-route", "add-rule", "del-rule"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			route, rule := false, false
			var edits []string
			fault := errors.New("injected observation/operation failure")
			r := protectedReservation{
				check: func(r, q bool) error {
					if tt.faultAt == "check-00" && !r && !q || tt.faultAt == "check-10" && r && !q ||
						tt.faultAt == "check-11" && r && q || r != route || q != rule {
						return fault
					}
					return nil
				},
				edit: func(q, add bool) error {
					action, target := "del", "route"
					if add {
						action = "add"
					}
					if q {
						target, rule = "rule", add
					} else {
						route = add
					}
					op := action + "-" + target
					edits = append(edits, op)
					if op == tt.faultAt {
						return fault // kernel effect may have occurred despite the failure
					}
					return nil
				},
			}
			startErr := r.start(func() error {
				if tt.faultAt == "fresh-route" && !route || tt.faultAt == "fresh-rule" && route {
					return fault
				}
				return nil
			})
			if (startErr == nil) != tt.startOK {
				t.Fatalf("unexpected start: %v", startErr)
			}
			stopErr := r.stop()
			if (stopErr == nil) != tt.stopOK || route != tt.ownedRoute || rule != tt.ownedRule ||
				!reflect.DeepEqual(edits, tt.want) {
				t.Fatalf("unexpected stop=%v edits=%v route=%v rule=%v", stopErr, edits, route, rule)
			}
			if r.lost && r.stop() == nil {
				t.Fatal("uncertain reservation was retried")
			}
			if !reflect.DeepEqual(edits, tt.want) {
				t.Fatal("repeated stop edited uncertain state")
			}
		})
	}
}

func TestProtectedIPv6ExactReadback(t *testing.T) {
	s := protectedV6{index: 10}
	for _, rule := range []bool{false, true} {
		t.Run(fmt.Sprint(rule), func(t *testing.T) {
			b := s.wire(rule)
			at, err := protectedAttributes(b[12:])
			if err != nil {
				t.Fatal(err)
			}
			if !rule {
				b[4] = unix.RT_TABLE_COMPAT
				at[unix.RTA_PRIORITY] = m1U32(1024)
				at[unix.RTA_PREF] = []byte{0}
				at[unix.RTA_CACHEINFO] = make([]byte, 32)
			}
			if err := s.exact(rule, b, at); err != nil {
				t.Fatal(err)
			}
			for _, k := range []uint16{unix.RTA_GATEWAY, unix.FRA_IIFNAME} {
				if orig, ok := at[k]; ok {
					at[k] = bytes.Repeat([]byte{1}, len(orig))
					if err := s.exact(rule, b, at); err == nil {
						t.Fatalf("accepted modified attribute %d", k)
					}
					at[k] = orig
				}
			}
			at[999] = []byte{1}
			if err := s.exact(rule, b, at); err == nil {
				t.Fatal("accepted additional selector")
			}
		})
	}
	if _, err := protectedAttributes(append(protectedAttr(2, []byte{1}), protectedAttr(2|unix.NLA_F_NESTED, []byte{1})...)); err == nil {
		t.Fatal("accepted duplicate attribute")
	}
}

func TestProtectedDumpInterruption(t *testing.T) {
	const port = 1234
	msg := func(kind, flags uint16, body []byte) []byte {
		b := make([]byte, 16+len(body))
		protectedOrder.PutUint32(b, uint32(len(b)))
		protectedOrder.PutUint16(b[4:], kind)
		protectedOrder.PutUint16(b[6:], flags)
		protectedOrder.PutUint32(b[8:], 1)
		protectedOrder.PutUint32(b[12:], port)
		copy(b[16:], body)
		return b
	}
	entry := msg(unix.RTM_NEWROUTE, unix.NLM_F_MULTI, []byte{unix.AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	done := msg(unix.NLMSG_DONE, unix.NLM_F_MULTI, make([]byte, 4))
	if rows, complete, err := protectedFrame(append(bytes.Clone(entry), done...), unix.RTM_NEWROUTE, unix.AF_INET6, 12, port); err != nil || !complete || len(rows) != 1 {
		t.Fatalf("valid dump refused: %v", err)
	}
	protectedOrder.PutUint16(done[6:], unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR)
	if _, complete, err := protectedFrame(append(bytes.Clone(entry), done...), unix.RTM_NEWROUTE, unix.AF_INET6, 12, port); err == nil || complete {
		t.Fatal("accepted interruption flagged only on DONE")
	}
}

func TestProtectedNFTDumpFraming(t *testing.T) {
	const port = 1234
	const reply = unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWRULE
	const flags = unix.NLM_F_MULTI | unix.NLM_F_APPEND
	message := func(kind, flags uint16, body []byte) []byte {
		b := make([]byte, 16+len(body))
		protectedOrder.PutUint32(b, uint32(len(b)))
		protectedOrder.PutUint16(b[4:], kind)
		protectedOrder.PutUint16(b[6:], flags)
		protectedOrder.PutUint32(b[8:], 1)
		protectedOrder.PutUint32(b[12:], port)
		copy(b[16:], body)
		return b
	}
	body := []byte{unix.NFPROTO_IPV4, unix.NFNETLINK_V0, 0, 7}
	body = append(body, protectedAttr(unix.NFTA_RULE_TABLE, []byte("byway_m1_v1_test\x00"))...)
	body = append(body, protectedAttr(unix.NFTA_RULE_CHAIN, []byte("output\x00"))...)
	entry := message(reply, flags, body)
	done := message(unix.NLMSG_DONE, unix.NLM_F_MULTI, make([]byte, 4))
	if rows, complete, err := protectedNFTFrame(entry, port); err != nil || complete || len(rows) != 1 {
		t.Fatalf("separate nft record: rows=%d complete=%t err=%v", len(rows), complete, err)
	}
	if rows, complete, err := protectedNFTFrame(done, port); err != nil || !complete || len(rows) != 0 {
		t.Fatalf("separate nft DONE: rows=%d complete=%t err=%v", len(rows), complete, err)
	}
	both := func(a, b []byte) []byte { return append(bytes.Clone(a), b...) }
	if rows, complete, err := protectedNFTFrame(both(entry, done), port); err != nil || !complete || len(rows) != 1 || !bytes.Equal(rows[0], body) {
		t.Fatalf("nft record and DONE: rows=%d complete=%t err=%v", len(rows), complete, err)
	}
	if _, _, err := protectedFrame(entry, reply, unix.NFPROTO_IPV4, 4, port); err == nil {
		t.Fatal("rtnetlink decoder accepted nft record flags")
	}
	for _, tt := range []struct {
		name string
		edit func(record, done []byte) []byte
	}{
		{"missing-append", func(r, d []byte) []byte { protectedOrder.PutUint16(r[6:], unix.NLM_F_MULTI); return both(r, d) }},
		{"filtered-record", func(r, d []byte) []byte {
			protectedOrder.PutUint16(r[6:], flags|unix.NLM_F_DUMP_FILTERED)
			return both(r, d)
		}},
		{"filtered-done", func(r, d []byte) []byte {
			protectedOrder.PutUint16(d[6:], unix.NLM_F_MULTI|unix.NLM_F_DUMP_FILTERED)
			return both(r, d)
		}},
		{"interrupted-record", func(r, d []byte) []byte {
			protectedOrder.PutUint16(r[6:], flags|unix.NLM_F_DUMP_INTR)
			return both(r, d)
		}},
		{"interrupted-done", func(r, d []byte) []byte {
			protectedOrder.PutUint16(d[6:], unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR)
			return both(r, d)
		}},
		{"append-on-done", func(r, d []byte) []byte { protectedOrder.PutUint16(d[6:], flags); return both(r, d) }},
		{"bad-status", func(r, d []byte) []byte { protectedOrder.PutUint32(d[16:], ^uint32(0)); return both(r, d) }},
		{"bad-sequence", func(r, d []byte) []byte { protectedOrder.PutUint32(r[8:], 2); return both(r, d) }},
		{"bad-port", func(r, d []byte) []byte { protectedOrder.PutUint32(d[12:], 0); return both(r, d) }},
		{"wrong-family", func(r, d []byte) []byte { r[16] = unix.NFPROTO_IPV6; return both(r, d) }},
		{"overrun", func(r, d []byte) []byte { protectedOrder.PutUint16(r[4:], unix.NLMSG_OVERRUN); return both(r, d) }},
		{"truncated", func(r, d []byte) []byte { return both(r, d[:len(d)-1]) }},
		{"after-done", func(r, d []byte) []byte { return both(d, r) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rows, complete, err := protectedNFTFrame(tt.edit(bytes.Clone(entry), bytes.Clone(done)), port)
			if err == nil || complete || len(rows) != 0 {
				t.Fatalf("accepted malformed nft dump: rows=%d complete=%t err=%v", len(rows), complete, err)
			}
		})
	}
}

func TestProtectedNFTAllExpressions(t *testing.T) {
	cfg := protectedM1Config()
	p := &m1NFT{conn: &nftables.Conn{}, table: &nftables.Table{Name: "test", Family: nftables.TableFamilyIPv4},
		rules: make(map[string]int), expected: make(map[string][][]expr.Any)}
	enroll := m1Socket(1234)
	enroll[0].(*expr.Socket).Level = 2
	p.render(*cfg.M1, m1Topology{index: 3, source: protectedSrc4, excluded: m1Special,
		sources: []netip.Addr{protectedSrc4}, markExceptions: []m1MarkException{{mark: 1, mask: 1}}}, enroll)
	marshal := func(list []expr.Any, incorrect bool) []byte {
		t.Helper()
		var wire []byte
		for _, x := range list {
			switch e := x.(type) {
			case *expr.NAT:
				c := *e
				c.RegAddrMax = c.RegAddrMin
				x = &c
			case *expr.Counter:
				x = &expr.Counter{Packets: 5, Bytes: 100}
			case *expr.Socket:
				if incorrect {
					c := *e
					c.Level = 1
					x = &c
				}
			}
			b, err := expr.Marshal(unix.NFPROTO_IPV4, x)
			if err != nil {
				t.Fatal(err)
			}
			wire = append(wire, protectedAttr(unix.NFTA_LIST_ELEM|unix.NLA_F_NESTED, b)...)
		}
		return wire
	}
	for chain, list := range p.expected {
		for i, entry := range list {
			if err := protectedNFTExpressions(marshal(entry, false), entry); err != nil {
				t.Fatalf("chain %s rule %d: %v", chain, i, err)
			}
		}
		if chain == "output" {
			entry := list[len(list)-1]
			if err := protectedNFTExpressions(marshal(entry, true), entry); err == nil {
				t.Fatal("accepted a different socket ancestor level")
			}
		}
	}
}
