package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	nl "github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const m1NFTPrefix = "byway_m1_v1_"

func m1Nonce() (string, error) {
	var b [16]byte
	_, err := rand.Read(b[:])
	return fmt.Sprintf("%x", b[:]), err
}

func m1U32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func m1Cmp(op expr.CmpOp, data []byte) *expr.Cmp {
	return &expr.Cmp{Op: op, Register: 1, Data: data}
}

func m1Bits(mask, xor []byte) *expr.Bitwise {
	return &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: uint32(len(mask)), Mask: mask, Xor: xor}
}

func m1IPLoad(offset uint32) *expr.Payload {
	return &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: 4}
}

func m1Excluded(p netip.Prefix, offset uint32) []expr.Any {
	mask := ^uint32(0) << (32 - p.Bits())
	return []expr.Any{
		m1IPLoad(offset), m1Bits(binary.BigEndian.AppendUint32(nil, mask), m1U32(0)),
		m1Cmp(expr.CmpOpEq, p.Addr().AsSlice()), &expr.Verdict{Kind: expr.VerdictReturn},
	}
}

func m1Original(proto byte) []expr.Any {
	return []expr.Any{
		&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1}, m1Cmp(expr.CmpOpEq, []byte{0}),
		// IPS_DST_NAT: don't divert host output redirects (including DNS).
		&expr.Ct{Key: expr.CtKeySTATUS, Register: 1}, m1Bits(m1U32(1<<5), m1U32(0)), m1Cmp(expr.CmpOpEq, m1U32(0)),
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, m1Cmp(expr.CmpOpEq, []byte{proto}),
	}
}

func m1Socket(cgroup uint64) []expr.Any {
	return []expr.Any{
		&expr.Socket{Key: expr.SocketKeyCgroupv2, Level: 1, Register: 1},
		m1Cmp(expr.CmpOpEq, binary.NativeEndian.AppendUint64(nil, cgroup)),
	}
}

type m1NFT struct {
	table *nftables.Table
	conn  *nftables.Conn
	raw   *nl.Conn
	rules map[string]int
	// Opt-in for the protected backend's full ordered readback.
	expected map[string][][]expr.Any
}

// The nftables dependency does not expose NFT_TABLE_F_OWNER in CreateTable.
// Seed an *empty* exclusively-created table using the same socket the library
// uses for the chain/rule transaction. The kernel protects it from other
// sockets and removes it when this socket closes, even after a crash.
func m1OwnedTable(name string) (*m1NFT, error) {
	return m1OwnedTableFor(name, 5*time.Second)
}

func m1OwnedTableFor(name string, budget time.Duration) (*m1NFT, error) {
	return m1CreateOwnedTable(name, nftables.TableFamilyIPv4, 2, budget)
}

func m1CreateOwnedTable(name string, family nftables.TableFamily, ownerFlag uint32, budget time.Duration) (*m1NFT, error) {
	var raw *nl.Conn
	n, err := nftables.New(nftables.AsLasting(), nftables.WithSockOptions(func(c *nl.Conn) error {
		raw = c
		return nil
	}))
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*m1NFT, error) {
		_ = n.CloseLasting()
		return nil, err
	}
	if err := raw.SetDeadline(time.Now().Add(budget)); err != nil {
		return fail(err)
	}
	attrs, err := nl.MarshalAttributes([]nl.Attribute{
		{Type: unix.NFTA_TABLE_NAME, Data: []byte(name + "\x00")},
		{Type: unix.NFTA_TABLE_FLAGS, Data: binary.BigEndian.AppendUint32(nil, ownerFlag)},
	})
	if err != nil {
		return fail(err)
	}
	t := &nftables.Table{Name: name, Family: family}
	batchData := []byte{0, unix.NFNETLINK_V0, 0, unix.NFNL_SUBSYS_NFTABLES}
	newTable := nl.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWTABLE)
	msgs, err := raw.SendMessages([]nl.Message{
		{Header: nl.Header{Type: unix.NFNL_MSG_BATCH_BEGIN, Flags: nl.Request}, Data: batchData},
		{Header: nl.Header{Type: newTable, Flags: nl.Request | nl.Acknowledge | nl.Create | nl.Excl},
			Data: append([]byte{byte(t.Family), unix.NFNETLINK_V0, 0, 0}, attrs...)},
		{Header: nl.Header{Type: unix.NFNL_MSG_BATCH_END, Flags: nl.Request}, Data: batchData},
	})
	if err != nil {
		return fail(err)
	}
	acks, err := raw.Receive()
	if err != nil {
		return fail(err)
	}
	if err := nl.Validate(msgs[1], acks); err != nil {
		return fail(err)
	}
	if len(acks) != 1 || acks[0].Header.Type != nl.Error || len(acks[0].Data) < 4 ||
		binary.NativeEndian.Uint32(acks[0].Data) != 0 {
		return fail(fmt.Errorf("unexpected acknowledgement creating M1 nft table"))
	}
	table, err := n.ListTableOfFamily(name, t.Family)
	if err != nil {
		return fail(err)
	}
	// v0.3.0's table decoder reads NFTA_TABLE_FLAGS in native byte
	// order, but the attribute is emitted by the kernel in network order.
	if table.Flags != binary.NativeEndian.Uint32(binary.BigEndian.AppendUint32(nil, ownerFlag)) {
		return fail(fmt.Errorf("kernel did not enable M1 nft table ownership (flags %#x)", table.Flags))
	}
	return &m1NFT{conn: n, raw: raw, table: t, rules: make(map[string]int)}, nil
}

// enroll is injectable only inside the renderer so a namespace fixture can
// exercise all of the data plane *except* socket cgroup matching.
func (p *m1NFT) render(c M1Config, t m1Topology, enroll []expr.Any) {
	n := p.conn
	output := n.AddChain(&nftables.Chain{
		Name: "output", Table: p.table, Type: nftables.ChainTypeRoute, Hooknum: nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityRef(-90), // after output DNAT, before ordinary filters
	})
	post := n.AddChain(&nftables.Chain{
		Name: "postrouting", Table: p.table, Type: nftables.ChainTypeNAT, Hooknum: nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityRef(90), // before ordinary source NAT
	})
	add := func(chain *nftables.Chain, exprs []expr.Any) {
		p.rules[chain.Name]++
		if p.expected != nil {
			p.expected[chain.Name] = append(p.expected[chain.Name], exprs)
		}
		n.AddRule(&nftables.Rule{
			Table: p.table, Chain: chain, Exprs: exprs,
			UserData: p.tag(chain.Name, p.rules[chain.Name]),
		})
	}
	for _, chain := range []*nftables.Chain{output, post} {
		for _, prefix := range t.excluded {
			add(chain, m1Excluded(prefix, 16))
		}
		for _, prefix := range m1Special {
			add(chain, m1Excluded(prefix, 12))
		}
		add(chain, []expr.Any{
			&expr.Fib{Register: 1, ResultADDRTYPE: true, FlagDADDR: true},
			m1Cmp(expr.CmpOpNeq, m1U32(unix.RTN_UNICAST)), &expr.Verdict{Kind: expr.VerdictReturn},
		})
	}
	for _, src := range t.sources {
		add(post, []expr.Any{m1IPLoad(12), m1Cmp(expr.CmpOpEq, src.AsSlice()), &expr.Verdict{Kind: expr.VerdictReturn}})
	}
	for _, exception := range t.markExceptions {
		// An original match with nonzero reserved bits already fails the
		// marking guard; only the other exceptions need an explicit return.
		if exception.mark&exception.mask&c.Mask != 0 {
			continue
		}
		add(output, []expr.Any{
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
			m1Bits(m1U32(exception.mask), m1U32(0)), m1Cmp(expr.CmpOpEq, m1U32(exception.mark)),
			&expr.Verdict{Kind: expr.VerdictReturn},
		})
	}
	for _, proto := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		out := append(m1Original(proto), enroll...)
		out = append(out,
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
			m1Bits(m1U32(c.Mask), m1U32(0)), m1Cmp(expr.CmpOpEq, m1U32(0)),
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
			m1Bits(m1U32(^c.Mask), m1U32(c.Mark)),
			&expr.Counter{},
			&expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: 1},
		)
		add(output, out)
		add(post, append(m1Original(proto),
			// skuid evaluation fails without an attached full, local
			// userspace socket. Do not rely on iif at postrouting: the
			// IPv4 hook's input-device pointer can be nil for forwarding.
			&expr.Meta{Key: expr.MetaKeySKUID, Register: 1}, m1Cmp(expr.CmpOpGte, m1U32(0)),
			&expr.Meta{Key: expr.MetaKeyOIF, Register: 1}, m1Cmp(expr.CmpOpEq, m1U32(uint32(t.index))),
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
			m1Bits(m1U32(c.Mask), m1U32(0)), m1Cmp(expr.CmpOpEq, m1U32(c.Mark)),
			&expr.Fib{Register: 1, ResultADDRTYPE: true, FlagSADDR: true},
			m1Cmp(expr.CmpOpEq, m1U32(unix.RTN_LOCAL)), // don't translate spoofed/non-local sources
			&expr.Counter{},
			&expr.Immediate{Register: 1, Data: t.source.AsSlice()},
			&expr.NAT{Type: expr.NATTypeSourceNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1},
		))
	}
}

func m1NFTAvailable() error {
	return m1NFTAvailableFor(5 * time.Second)
}

func m1NFTAvailableFor(budget time.Duration) error {
	n, err := nftables.New(nftables.WithSockOptions(func(c *nl.Conn) error {
		return c.SetDeadline(time.Now().Add(budget))
	}))
	if err != nil {
		return err
	}
	return m1NFTConflict(n, "")
}

func m1NFTConflict(n *nftables.Conn, current string) error {
	tables, err := n.ListTables()
	if err != nil {
		return err
	}
	for _, t := range tables {
		if t.Family == nftables.TableFamilyINet && t.Name == nftTableName ||
			t.Family == nftables.TableFamilyIPv4 && t.Name != current && strings.HasPrefix(t.Name, m1NFTPrefix) {
			return fmt.Errorf("existing legacy or M1 nft table %s; refusing to adopt or stack policies", t.Name)
		}
	}
	return nil
}

func (p *m1NFT) tag(chain string, index int) []byte {
	return []byte(fmt.Sprintf("%s/%s/%d", p.table.Name, chain, index))
}

func (p *m1NFT) intact() (bool, error) {
	if err := p.raw.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return false, err
	}
	if err := m1NFTConflict(p.conn, p.table.Name); err != nil {
		return false, err
	}
	for _, name := range []string{"output", "postrouting"} {
		rules, err := p.conn.GetRules(p.table, &nftables.Chain{Name: name, Table: p.table})
		if err != nil {
			return false, err
		}
		if len(rules) != p.rules[name] {
			return false, nil
		}
		for i, r := range rules {
			if !bytes.Equal(r.UserData, p.tag(name, i+1)) {
				return false, nil
			}
		}
	}
	return true, nil
}
