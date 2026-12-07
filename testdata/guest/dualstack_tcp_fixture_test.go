//go:build linux && amd64 && byway_dualstack_fixture && byway_ipv6_evidence_fixture

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const dsTCPChain = "dualstack_tcp_syn"

// Hit ports from the fixed matrix in tcp.py. A port identifies the case
// without relying on the kernel-selected ephemeral port or pre-SNAT tuple.
var dsTCPIPv4Hits = []struct {
	port uint16
	mark uint32
}{
	{39200, dsM}, {39203, dsM}, // tcp4 partial
	{39236, dsM}, {39239, dsB | dsM}, // tcp0 restore4
	{39245, dsM}, {39248, dsM}, // tcp0 withdraw6
	{39254, 0}, {39257, 0}, {39263, 0}, {39266, 0}, // controls
}

// Inspect packet marks after M1 OUTPUT and the reroute, but before SNAT.
// The peer independently checks translated source and ingress on the SYN.
func dsTCPWitness(p *m1Policy) error {
	w := p.nft.conn.AddChain(&nftables.Chain{
		Name: dsTCPChain, Table: p.nft.table, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityRef(-89),
	})
	hit := func() []expr.Any {
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, m1Cmp(expr.CmpOpEq, []byte{unix.IPPROTO_TCP}),
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
			m1Bits([]byte{0x17}, []byte{0}), m1Cmp(expr.CmpOpEq, []byte{0x02}),
			m1IPLoad(16), m1Cmp(expr.CmpOpEq, dsTarget4.AsSlice()),
		}
	}
	for _, test := range dsTCPIPv4Hits {
		p.nft.conn.AddRule(&nftables.Rule{Table: p.nft.table, Chain: w, Exprs: append(hit(),
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			m1Cmp(expr.CmpOpEq, binary.BigEndian.AppendUint16(nil, test.port)),
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1}, m1Cmp(expr.CmpOpEq, m1U32(test.mark)),
			&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictReturn},
		)})
	}
	// Any otherwise unclassified IPv4 hit SYN is a failure.
	p.nft.conn.AddRule(&nftables.Rule{Table: p.nft.table, Chain: w, Exprs: append(hit(), &expr.Counter{})})
	return p.nft.conn.Flush()
}

func dsTCPCounts(t *testing.T, p *m1Policy, cases []int, snat uint64) error {
	t.Helper()
	if err := p.nft.raw.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	rules, err := p.nft.conn.GetRules(p.nft.table, &nftables.Chain{Name: dsTCPChain, Table: p.nft.table})
	if err != nil {
		return err
	}
	var syn []uint64
	for _, rule := range rules {
		for _, e := range rule.Exprs {
			if c, ok := e.(*expr.Counter); ok {
				syn = append(syn, c.Packets)
			}
		}
	}
	// A retransmit may increase SYN counts but cannot create another NAT
	// first packet or accepted case. Zero categories are strict exclusions.
	if len(syn) != len(dsTCPIPv4Hits)+1 || syn[len(syn)-1] != 0 {
		return fmt.Errorf("unexpected TCP witness counters %v", syn)
	}
	for i, test := range dsTCPIPv4Hits {
		want := slices.Contains(cases, i)
		if got := syn[i]; (got > 0) != want {
			return fmt.Errorf("IPv4 TCP SYN port %d mark %#x: count=%d want positive=%t", test.port, test.mark, got, want)
		} else if want {
			t.Logf("DUALSTACK TCP IPv4 SYN port=%d packet_mark=%#x count=%d", test.port, test.mark, got)
		}
	}
	post, err := dsCounts(p, "postrouting")
	if err != nil {
		return err
	}
	if !slices.Equal(post, []uint64{snat, 0}) {
		return fmt.Errorf("M1 SNAT counters [TCP UDP]=%v want [%d 0]", post, snat)
	}
	t.Logf("DUALSTACK TCP IPv4 SNAT [TCP UDP]=%v", post)
	return nil
}

func dsTCPPlacement(cg, group, profile string, code int, diagnostic string) error {
	cmd := exec.Command("/bin/bash", "/mnt/launch.sh", cg, group, profile)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != code ||
		!strings.Contains(string(out), diagnostic) || strings.Contains(string(out), "READY") {
		return fmt.Errorf("TCP expected pre-socket placement refusal %s/%s: %v: %s", group, profile, err, out)
	}
	return nil
}
