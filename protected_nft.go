package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"reflect"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	nl "github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func protectedNFTAvailable() error {
	n, err := nftables.New(nftables.WithSockOptions(func(c *nl.Conn) error {
		return c.SetDeadline(time.Now().Add(250 * time.Millisecond))
	}))
	if err != nil {
		return err
	}
	if err := m1NFTConflict(n, ""); err != nil {
		return err
	}
	chains, err := n.ListChains()
	if err != nil {
		return err
	}
	for _, c := range chains {
		if c.Hooknum != nil {
			return fmt.Errorf("foreign base chain %q in fixed netns", c.Name)
		}
	}
	return nil
}

// Unlike generic GetRules, a raw dump preserves the socket expression.
// Compare all rendered rules, including exclusions, not just tags or counts.
func protectedNFTCheck(p *m1NFT) error {
	if err := p.raw.SetDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		return err
	}
	if err := m1NFTConflict(p.conn, p.table.Name); err != nil {
		return err
	}
	tab, err := p.conn.ListTableOfFamily(p.table.Name, nftables.TableFamilyIPv4)
	if err != nil {
		return err
	}
	if tab.Flags != binary.NativeEndian.Uint32(binary.BigEndian.AppendUint32(nil, 2)) {
		return fmt.Errorf("protected IPv4 nft table not socket-owned")
	}
	chains, err := p.conn.ListChains()
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, c := range chains {
		if c.Table.Name != tab.Name || c.Table.Family != tab.Family {
			if c.Hooknum != nil {
				return fmt.Errorf("foreign base chain %q in fixed netns", c.Name)
			}
			continue
		}
		if seen[c.Name] || c.Hooknum == nil || c.Priority == nil || c.Device != "" ||
			c.Policy != nil && *c.Policy != nftables.ChainPolicyAccept {
			return fmt.Errorf("unexpected protected nft chain %q", c.Name)
		}
		seen[c.Name] = true
		switch c.Name {
		case "output":
			if c.Type != nftables.ChainTypeRoute || *c.Hooknum != *nftables.ChainHookOutput || *c.Priority != -90 {
				return fmt.Errorf("unexpected protected output hook")
			}
		case "postrouting":
			if c.Type != nftables.ChainTypeNAT || *c.Hooknum != *nftables.ChainHookPostrouting || *c.Priority != 90 {
				return fmt.Errorf("unexpected protected SNAT hook")
			}
		default:
			return fmt.Errorf("extra protected nft chain")
		}
		if err := protectedNFTChain(p, c.Name); err != nil {
			return fmt.Errorf("protected nft %s: %w", c.Name, err)
		}
	}
	if len(seen) != 2 {
		return fmt.Errorf("missing protected nft chains")
	}
	return nil
}

func protectedNFTFrame(buf []byte, port uint32) ([][]byte, bool, error) {
	// Linux __nf_tables_dump_rules emits NEWRULE with MULTI|APPEND,
	// including for a GETRULE limited by family, table and chain.
	// Neither this emitter nor the filter setup sets DUMP_FILTERED.
	// netlink_dump_done emits a plain MULTI terminator on success.
	const reply = unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWRULE
	return protectedMultipart(buf, reply, unix.NLM_F_MULTI|unix.NLM_F_APPEND, unix.NFPROTO_IPV4, 4, port, "nft GETRULE")
}

func protectedNFTChain(p *m1NFT, chain string) error {
	key, err := nl.MarshalAttributes([]nl.Attribute{
		{Type: unix.NFTA_RULE_TABLE, Data: append([]byte(p.table.Name), 0)},
		{Type: unix.NFTA_RULE_CHAIN, Data: append([]byte(chain), 0)},
	})
	if err != nil {
		return err
	}
	const get = unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETRULE
	var got [][]byte
	family := byte(p.table.Family)
	err = protectedExchange(unix.NETLINK_NETFILTER, get, unix.NLM_F_DUMP,
		append([]byte{family, 0, 0, 0}, key...), func(buf []byte, port uint32) (bool, error) {
			const reply = unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWRULE
			rows, done, err := protectedMultipart(buf, reply, unix.NLM_F_MULTI|unix.NLM_F_APPEND, family, 4, port, "nft GETRULE")
			got = append(got, rows...)
			return done, err
		})
	if err != nil {
		return err
	}
	want := p.expected[chain]
	if len(want) == 0 || len(got) != len(want) {
		return fmt.Errorf("unexpected rule count %d (want %d)", len(got), len(want))
	}
	for i, msg := range got {
		// nf_tables uses res_id for the kernel generation sequence.
		if msg[1] != unix.NFNETLINK_V0 {
			return fmt.Errorf("unexpected nft dump framing")
		}
		a, err := protectedAttributes(msg[4:])
		if err != nil {
			return err
		}
		if string(a[unix.NFTA_RULE_TABLE]) != p.table.Name+"\x00" || string(a[unix.NFTA_RULE_CHAIN]) != chain+"\x00" ||
			!bytes.Equal(a[unix.NFTA_RULE_USERDATA], p.tag(chain, i+1)) {
			return fmt.Errorf("unexpected rule identity at index %d", i)
		}
		// Nested flag on expression lists is a valid kernel encoding.
		list := a[unix.NFTA_RULE_EXPRESSIONS|unix.NLA_F_NESTED]
		if list == nil {
			list = a[unix.NFTA_RULE_EXPRESSIONS]
		}
		if err := protectedNFTExpressionsFamily(family, list, want[i]); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	return nil
}

func protectedNFTExpressions(raw []byte, want []expr.Any) error {
	return protectedNFTExpressionsFamily(unix.NFPROTO_IPV4, raw, want)
}

func protectedNFTExpressionsFamily(family byte, raw []byte, want []expr.Any) error {
	list, err := nl.NewAttributeDecoder(raw)
	if err != nil {
		return err
	}
	i := 0
	for list.Next() {
		if i >= len(want) || list.Type() != unix.NFTA_LIST_ELEM {
			return fmt.Errorf("extra or unexpected nft expression")
		}
		at, err := protectedAttributes(list.Bytes())
		if err != nil {
			return err
		}
		wire, err := expr.Marshal(family, want[i])
		if err != nil {
			return err
		}
		expected, err := protectedAttributes(wire)
		if err != nil {
			return err
		}
		if len(at) != 2 || !bytes.Equal(at[unix.NFTA_EXPR_NAME], expected[unix.NFTA_EXPR_NAME]) {
			return fmt.Errorf("unexpected nft expression name at index %d", i)
		}
		data := at[unix.NFTA_EXPR_DATA|unix.NLA_F_NESTED]
		if data == nil {
			data = at[unix.NFTA_EXPR_DATA]
		}
		if _, ok := want[i].(*expr.Rt); ok {
			// nftables v0.3.0 has no Rt unmarshaller.
			actual, err := protectedAttributes(data)
			expectedData, expectedErr := protectedAttributes(expected[unix.NFTA_EXPR_DATA|unix.NLA_F_NESTED])
			if err != nil || expectedErr != nil || len(expectedData) != 2 || !reflect.DeepEqual(actual, expectedData) {
				return fmt.Errorf("unexpected route expression at index %d", i)
			}
			i++
			continue
		}
		got := reflect.New(reflect.TypeOf(want[i]).Elem()).Interface().(expr.Any)
		if err := expr.Unmarshal(family, data, got); err != nil {
			return err
		}
		w := want[i]
		switch g := got.(type) {
		case *expr.Counter:
			*g = expr.Counter{} // Runtime counters are not policy.
		case *expr.NAT:
			n := *w.(*expr.NAT)
			if n.RegAddrMax == 0 {
				n.RegAddrMax = n.RegAddrMin
			}
			w = &n
		}
		if !reflect.DeepEqual(got, w) {
			return fmt.Errorf("unexpected nft expression value at index %d (%T)", i, w)
		}
		i++
	}
	if i != len(want) {
		return fmt.Errorf("missing nft expressions")
	}
	return list.Err()
}
