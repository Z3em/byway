package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"reflect"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	nl "github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	directTableName = "byway_personal_direct_v1"
	directNFTFlags  = 2 | 4 // OWNER | PERSIST
	directBudget    = 250 * time.Millisecond
	directMark      = uint32(0x21000000)
	directWireMark  = uint32(0x61000000)
	directRuleMask  = uint32(0xbf000000)
)

func directGuard(v6 bool, id uint64, index int, profile PersonalDirectConfig) ([]nftables.Chain, map[string][][]expr.Any) {
	base := func(name string, hook *nftables.ChainHook, priority int32) nftables.Chain {
		return nftables.Chain{Name: name, Type: nftables.ChainTypeFilter, Hooknum: hook, Priority: nftables.ChainPriorityRef(nftables.ChainPriority(priority))}
	}
	out := base("out", nftables.ChainHookOutput, -450)
	meta := func(key expr.MetaKey) *expr.Meta { return &expr.Meta{Key: key, Register: 1} }
	cmp := func(n uint32) *expr.Cmp { return m1Cmp(expr.CmpOpEq, m1U32(n)) }
	address := func(off uint32, op expr.CmpOp, s string) []expr.Any {
		return []expr.Any{m1IPLoad(off), m1Cmp(op, net.ParseIP(s).To4())}
	}
	socket := func() []expr.Any {
		return []expr.Any{&expr.Socket{Key: expr.SocketKeyCgroupv2, Level: 2, Register: 1},
			m1Cmp(expr.CmpOpEq, binary.NativeEndian.AppendUint64(nil, id))}
	}
	drop, accept := &expr.Verdict{Kind: expr.VerdictDrop}, &expr.Verdict{Kind: expr.VerdictAccept}
	reserved := func() []expr.Any {
		return []expr.Any{meta(expr.MetaKeyMARK), m1Bits(m1U32(directRuleMask), m1U32(0)), cmp(directMark), drop}
	}
	if v6 {
		// Shared-IP (v3/v4) denies only the exact group: no broad mark drop.
		if directSharedIP(profile.Version) {
			return []nftables.Chain{out}, map[string][][]expr.Any{"out": {append(socket(), drop)}}
		}
		return []nftables.Chain{out}, map[string][][]expr.Any{"out": {append(socket(), drop), reserved()}}
	}
	source, gateway := profile.DedicatedSource, profile.Gateway
	shared := directSharedIP(profile.Version)
	// Fragmented replies cannot prove tuple ownership before defragmentation.
	noFragments := func() []expr.Any {
		return []expr.Any{&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 6, Len: 2},
			m1Bits([]byte{0x3f, 0xff}, []byte{0, 0}), m1Cmp(expr.CmpOpEq, []byte{0, 0})}
	}
	envelope := func() []expr.Any {
		r := []expr.Any{meta(expr.MetaKeyOIF), cmp(uint32(index))}
		r = append(r, address(12, expr.CmpOpEq, source)...)
		// On a direct link rt nexthop returns daddr, not a distinguished
		// value. No claim is possible when daddr equals the gateway itself.
		r = append(r, address(16, expr.CmpOpNeq, gateway)...)
		return append(r, &expr.Rt{Key: expr.RtNexthop4, Register: 1}, m1Cmp(expr.CmpOpEq, net.ParseIP(gateway).To4()))
	}
	// The direct chain stamps a validated direct packet with the exact wire
	// tag. This is shared by the dedicated and shared-IP profiles.
	stamp := func(proto byte) []expr.Any {
		r := append([]expr.Any{meta(expr.MetaKeyMARK), cmp(directMark)}, envelope()...)
		r = append(r, noFragments()...)
		r = append(r, meta(expr.MetaKeyL4PROTO), m1Cmp(expr.CmpOpEq, []byte{proto}),
			&expr.Immediate{Register: 1, Data: m1U32(directWireMark)},
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1, SourceRegister: true}, accept)
		return r
	}
	if shared {
		// Shared-IP: no IPv4 PREROUTING, no ambient source drop, no broad
		// mark drop. The output chain only sends the exact group into the
		// direct chain, which fails closed (including for unmarked packets
		// after daemon death). The late chain allows only the exact wire tag
		// inside the envelope, drops failed tagged and exact unstamped direct
		// marks, and leaves every other packet alone.
		m := map[string][][]expr.Any{
			"out": {append(socket(), &expr.Verdict{Kind: expr.VerdictJump, Chain: "direct"})},
			"late": {
				append(append([]expr.Any{meta(expr.MetaKeyMARK), cmp(directWireMark)}, envelope()...), accept),
				append([]expr.Any{meta(expr.MetaKeyMARK), cmp(directWireMark)}, drop),
				append([]expr.Any{meta(expr.MetaKeyMARK), cmp(directMark)}, drop),
			},
		}
		for _, proto := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
			m["direct"] = append(m["direct"], stamp(proto))
		}
		m["direct"] = append(m["direct"], []expr.Any{drop})
		return []nftables.Chain{out, base("late", nftables.ChainHookPostrouting, 300), {Name: "direct"}}, m
	}
	m := map[string][][]expr.Any{
		"out": {append(socket(), &expr.Verdict{Kind: expr.VerdictJump, Chain: "direct"}),
			append(address(12, expr.CmpOpEq, source), drop), reserved()},
		"in": {append(address(12, expr.CmpOpEq, source), drop)},
		"late": {append(append([]expr.Any{meta(expr.MetaKeyMARK), cmp(directWireMark)}, envelope()...), accept),
			reserved(), append(address(12, expr.CmpOpEq, source), drop)},
	}
	for _, proto := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		reply := append(address(16, expr.CmpOpEq, source), meta(expr.MetaKeyIIF), cmp(uint32(index)))
		reply = append(reply, noFragments()...)
		reply = append(reply, meta(expr.MetaKeyL4PROTO), m1Cmp(expr.CmpOpEq, []byte{proto}))
		reply = append(reply, socket()...)
		m["in"] = append(m["in"], append(reply, accept))
		m["direct"] = append(m["direct"], stamp(proto))
	}
	m["in"] = append(m["in"], append(address(16, expr.CmpOpEq, source), drop))
	m["direct"] = append(m["direct"], []expr.Any{drop})
	return []nftables.Chain{out, base("in", nftables.ChainHookPrerouting, -450),
		base("late", nftables.ChainHookPostrouting, 300), {Name: "direct"}}, m
}

type directNFT struct {
	*m1NFT
	defs []nftables.Chain
}

func (p directNFT) install() error {
	chains := make([]*nftables.Chain, 0, len(p.defs))
	for _, v := range p.defs {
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

func checkDirectNFT(owned []directNFT, bestEffort bool) error {
	n, err := nftables.New(nftables.WithSockOptions(func(c *nl.Conn) error { return c.SetDeadline(time.Now().Add(directBudget)) }))
	if err != nil {
		return err
	}
	tables, err := n.ListTables()
	if err != nil {
		return err
	}
	if bestEffort {
		// In v4 only, allow unrelated tables without reading their rules.
		// The reserved name is never adopted, even in a different family.
		for _, t := range tables {
			if directReservedTableUnowned(t, owned) {
				return fmt.Errorf("unowned reserved direct table %q (family %d)", directTableName, t.Family)
			}
		}
	} else if len(tables) != len(owned) {
		// Strict profiles exclude foreign programmable paths.
		return errors.New("foreign nft/NAT table or absent persistent direct guard")
	}
	if len(owned) == 0 {
		return nil
	}
	chains, err := n.ListChains()
	if err != nil {
		return err
	}
	for _, p := range owned {
		count := 0
		for _, t := range tables {
			if t.Name == p.table.Name && t.Family == p.table.Family &&
				t.Flags == directTableOwnerFlags() {
				count++
			}
		}
		if count != 1 {
			return errors.New("direct guard ownership/persistence changed")
		}
		seen := map[string]bool{}
		for _, c := range chains {
			if c.Table.Name != p.table.Name || c.Table.Family != p.table.Family {
				continue
			}
			matches := false
			for _, w := range p.defs {
				if c.Name == w.Name && c.Type == w.Type && c.Device == "" && reflect.DeepEqual(c.Hooknum, w.Hooknum) &&
					reflect.DeepEqual(c.Priority, w.Priority) && (c.Policy == nil || *c.Policy == nftables.ChainPolicyAccept) {
					matches = true
					break
				}
			}
			if !matches || seen[c.Name] {
				return errors.New("direct guard chain identity changed")
			}
			seen[c.Name] = true
			if err := protectedNFTChain(p.m1NFT, c.Name); err != nil {
				return err
			}
		}
		if len(seen) != len(p.defs) {
			return errors.New("direct guard chain missing")
		}
	}
	return nil
}

// directTableOwnerFlags returns the owner+persist flag value the nftables
// dependency decodes from the kernel's network-order NFTA_TABLE_FLAGS.
func directTableOwnerFlags() uint32 {
	return binary.NativeEndian.Uint32(binary.BigEndian.AppendUint32(nil, directNFTFlags))
}

// directReservedTableUnowned reports whether a scanned nftables table reuses
// Byway's reserved direct table name without matching an exclusively-created
// owned table. The reserved name is rejected in any family (never adopted);
// a foreign table carrying any other name is unrelated and permitted.
func directReservedTableUnowned(t *nftables.Table, owned []directNFT) bool {
	if t.Name != directTableName {
		return false
	}
	for _, p := range owned {
		if p.table.Name == t.Name && p.table.Family == t.Family && t.Flags == directTableOwnerFlags() {
			return false
		}
	}
	return true
}
