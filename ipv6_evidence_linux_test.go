//go:build linux && amd64 && byway_ipv6_evidence_fixture

package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func evU32(n uint32) []byte {
	b := make([]byte, 4)
	evOrder.PutUint32(b, n)
	return b
}

func evAttr(k uint16, body []byte) []byte {
	b := make([]byte, evAlign(4+len(body)))
	evOrder.PutUint16(b, uint16(4+len(body)))
	evOrder.PutUint16(b[2:], k)
	copy(b[4:], body)
	return b
}

func evCache(ticks uint32) []byte {
	b := make([]byte, 32)
	evOrder.PutUint32(b[8:], ticks)
	return evAttr(unix.RTA_CACHEINFO, b)
}

func evMsg(kind, flags uint16, body []byte) []byte {
	b := make([]byte, evAlign(16+len(body)))
	evOrder.PutUint32(b, uint32(16+len(body)))
	evOrder.PutUint16(b[4:], kind)
	evOrder.PutUint16(b[6:], flags)
	evOrder.PutUint32(b[8:], 1)
	evOrder.PutUint32(b[12:], 27)
	copy(b[16:], body)
	return b
}

func evTestDump(i int, at time.Time, records ...[]byte) evDump {
	q := evQueries[i]
	d := evDump{query: q, start: at, port: 27}
	for _, record := range records {
		d.packets = append(d.packets, evPacket{data: evMsg(q.reply, unix.NLM_F_MULTI, record)})
	}
	d.packets = append(d.packets, evPacket{data: evMsg(unix.NLMSG_DONE, unix.NLM_F_MULTI, evU32(0))})
	return d
}

func evReplay(at time.Time) evTrace {
	tr := evTrace{end: at.Add(time.Millisecond)}
	for i := range evQueries {
		tr.dumps = append(tr.dumps, evTestDump(i, at))
	}
	link := make([]byte, 16)
	evOrder.PutUint16(link[2:], unix.ARPHRD_ETHER)
	evOrder.PutUint32(link[4:], 7)
	evOrder.PutUint32(link[8:], unix.IFF_UP)
	link = append(link, evAttr(unix.IFLA_IFNAME, []byte("uplink\x00"))...)
	link = append(link, evAttr(unix.IFLA_CARRIER, []byte{1})...)
	tr.dumps[0] = evTestDump(0, at, link)
	addr := []byte{unix.AF_INET6, 64, unix.IFA_F_NODAD, 0, 7, 0, 0, 0}
	ip := netip.MustParseAddr("2400::2").As16()
	addr = append(addr, evAttr(unix.IFA_ADDRESS, ip[:])...)
	addr = append(addr, evAttr(unix.IFA_CACHEINFO, append(append(evU32(20), evU32(30)...), make([]byte, 8)...))...)
	tr.dumps[1] = evTestDump(1, at, addr)
	rt := []byte{unix.AF_INET6, 0, 0, 0, ipv6MainTable, unix.RTPROT_BOOT, 0, unix.RTN_UNICAST, 0, 0, 0, 0}
	rt = append(rt, evCache(5000)...)
	rt = append(rt, evAttr(unix.RTA_OIF, evU32(7))...)
	gw := netip.MustParseAddr("fe80::1").As16()
	gateway := append(slices.Clone(rt), evAttr(unix.RTA_GATEWAY, gw[:])...)
	linknet := netip.MustParseAddr("fe80::").As16()
	rt[1] = 64
	tr.dumps[2] = evTestDump(2, at, gateway, append(rt, evAttr(unix.RTA_DST, linknet[:])...))
	ipv4 := []byte{unix.AF_INET, 0, 0, 0, 0, unix.RTPROT_BOOT, 0, unix.RTN_BLACKHOLE, 0, 0, 0, 0}
	tr.dumps[3] = evTestDump(3, at, append(ipv4, evAttr(unix.RTA_TABLE, evU32(600))...))
	for i := 4; i <= 5; i++ {
		local := []byte{evQueries[i].family, 0, 0, 0, ipv6LocalTable, 0, 0, unix.FR_ACT_TO_TBL, 0, 0, 0, 0}
		tr.dumps[i] = evTestDump(i, at, local)
	}
	return tr
}

// These are not conclusions from rtnetlink. Only the test controls every
// operation and the full topology of its disposable, quiescent namespace.
func evFixtureAssertions(s ipv6Snapshot, req ipv6Request) ipv6Snapshot {
	s.Namespace, s.Link = "fixture-owned-namespace", "fixture-owned-uplink"
	s.Standalone, s.ProtectedProfile, s.LegacyReactiveM1 = ipv6Yes, req.Profile, ipv6No
	s.CleanOwnership, s.ReservationsKnown, s.MarkPathKnown = ipv6Yes, ipv6Yes, ipv6Yes
	s.ExternalMask = 0xca6c
	return s
}

func evRequirePlan(t *testing.T, req ipv6Request, s ipv6Snapshot, now time.Time, want ipv6Reason) {
	t.Helper()
	p, why := planIPv6(req, s, now, 3*time.Second, 100*time.Millisecond)
	if why != want {
		t.Fatalf("planner reason %s, want %s: %+v", why, want, s)
	}
	if want != ipv6Admitted {
		if p != (ipv6Plan{}) {
			t.Fatalf("refusal returned nonzero intent: %+v", p)
		}
		return
	}
	host := netip.PrefixFrom(req.Destination, 128)
	if p.Route != (ipv6RouteIntent{Table: req.Table, Prefix: host, IfIndex: s.IfIndex, Gateway: netip.MustParseAddr("fe80::1"), Source: netip.MustParseAddr("2400::2"), OnLink: true}) ||
		p.Rule != (ipv6RuleIntent{Table: req.Table, Priority: req.Priority, Destination: host, Mark: req.Bit, Mask: ipv6FullMask, LocalOutputOnly: true}) ||
		!p.UseBefore.After(now) || p.UseBefore.After(s.ObservedAt.Add(2900*time.Millisecond)) {
		t.Fatalf("wrong intent: %+v", p)
	}
}

func TestIPv6EvidenceReplay(t *testing.T) {
	req, _, at := ipv6PlanFixture()
	s, err := evDecode(req, "uplink", evReplay(at))
	if err != nil {
		t.Fatal(err)
	}
	if s.ObservedAt != at || s.Complete != ipv6Yes || s.IfIndex != 7 || s.Up != ipv6Yes || s.Carrier != ipv6Yes ||
		len(s.Addresses) != 1 || s.Addresses[0].Preference.Until != at.Add(19*time.Second) ||
		!slices.Equal(s.OccupiedTables4, []uint32{600}) || len(s.Rules4) != 1 || len(s.Rules6) != 1 ||
		s.Rules4[0].Table != ipv6LocalTable || s.Rules6[0].Table != ipv6LocalTable {
		t.Fatalf("incomplete raw replay: %+v", s)
	}
	if s.Namespace != "" || s.Link != "" || s.Standalone != ipv6Unknown || s.LegacyReactiveM1 != ipv6Unknown ||
		s.ProtectedProfile != "" || s.CleanOwnership != ipv6Unknown || s.ReservationsKnown != ipv6Unknown || s.MarkPathKnown != ipv6Unknown {
		t.Fatalf("collector injected trust: %+v", s)
	}
	evRequirePlan(t, req, s, at, ipv6Placement)
	s = evFixtureAssertions(s, req)
	evRequirePlan(t, req, s, at, ipv6Admitted)
	t.Run("changed proposal", func(t *testing.T) {
		next := req
		next.Bit <<= 1
		evRequirePlan(t, next, s, at, ipv6Incomplete)
	})
	t.Run("stale capture", func(t *testing.T) { evRequirePlan(t, req, s, at.Add(3*time.Second), ipv6Stale) })
	t.Run("reservation collision", func(t *testing.T) {
		s.ExternalMask |= req.Bit
		evRequirePlan(t, req, s, at, ipv6Reservation)
	})
}

func TestIPv6EvidenceReplayRefusals(t *testing.T) {
	req, _, at := ipv6PlanFixture()
	for _, tc := range []struct {
		name, why string
		change    func(*evTrace)
	}{
		{"interrupted", "dump flags", func(tr *evTrace) {
			evOrder.PutUint16(tr.dumps[2].packets[0].data[6:], unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR)
		}},
		{"filtered", "dump flags", func(tr *evTrace) {
			evOrder.PutUint16(tr.dumps[2].packets[0].data[6:], unix.NLM_F_MULTI|unix.NLM_F_DUMP_FILTERED)
		}},
		{"truncated datagram", "truncated", func(tr *evTrace) { tr.dumps[2].packets[0].flags = unix.MSG_TRUNC }},
		{"truncated wire record", "message length", func(tr *evTrace) { p := &tr.dumps[2].packets[0]; p.data = p.data[:len(p.data)-1] }},
		{"bad DONE status", "unsuccessful", func(tr *evTrace) { tr.dumps[5].packets[1].data[16] = 1 }},
		{"no DONE", "missing DONE", func(tr *evTrace) { tr.dumps[5].packets = tr.dumps[5].packets[:1] }},
		{"changed dump order", "trace sequence", func(tr *evTrace) { tr.dumps[4], tr.dumps[5] = tr.dumps[5], tr.dumps[4] }},
		{"unknown rule attr", "attribute 100", func(tr *evTrace) { evTestAppend(tr, 5, unix.RTM_NEWRULE, evAttr(100, evU32(0))) }},
		{"duplicate rule attr", "duplicate attribute", func(tr *evTrace) {
			a := evAttr(unix.FRA_PRIORITY, evU32(0))
			evTestAppend(tr, 5, unix.RTM_NEWRULE, append(a, a...))
		}},
		{"bad attribute width", "attribute 6", func(tr *evTrace) { evTestAppend(tr, 5, unix.RTM_NEWRULE, evAttr(unix.FRA_PRIORITY, []byte{0})) }},
		{"flagged attribute", "attribute type/flags", func(tr *evTrace) { evTestAppend(tr, 4, unix.RTM_NEWRULE, evAttr(0x8000|unix.FRA_PRIORITY, evU32(0))) }},
		{"goto", "control flow", func(tr *evTrace) { tr.dumps[4].packets[0].data[16+7] = unix.FR_ACT_GOTO }},
		{"source-specific", "IPv6 route header", func(tr *evTrace) { tr.dumps[2].packets[0].data[16+2] = 32 }},
		{"multipath", "attribute 9", func(tr *evTrace) {
			evTestAppend(tr, 2, unix.RTM_NEWROUTE, evAttr(unix.RTA_MULTIPATH, make([]byte, 16)))
		}},
		{"IPv4 unsupported field", "attribute 100", func(tr *evTrace) { evTestAppend(tr, 3, unix.RTM_NEWROUTE, evAttr(100, evU32(0))) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := evReplay(at)
			tc.change(&tr)
			s, err := evDecode(req, "uplink", tr)
			if err == nil || !strings.Contains(err.Error(), tc.why) || !reflect.DeepEqual(s, ipv6Snapshot{}) {
				t.Fatalf("expected parser refusal (%s) and zero snapshot: %+v, %v", tc.why, s, err)
			}
		})
	}
}

func evTestAppend(tr *evTrace, i int, reply uint16, a []byte) {
	p := &tr.dumps[i].packets[0]
	p.data = evMsg(reply, unix.NLM_F_MULTI, append(p.data[16:], a...))
}

func TestIPv6EvidenceReplayExpiry(t *testing.T) {
	req, _, at := ipv6PlanFixture()
	for _, tc := range []struct {
		name  string
		ticks uint32
	}{{"past due default", ^uint32(0)}, {"ambiguous zero is due", 0}, {"rounding consumes last tick", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			tr := evReplay(at)
			// Cacheinfo is the first route attribute: overwrite its signed
			// expiry without altering observation timestamps.
			evOrder.PutUint32(tr.dumps[2].packets[0].data[16+12+4+8:], tc.ticks)
			s, err := evDecode(req, "uplink", tr)
			if err != nil {
				t.Fatal(err)
			}
			evRequirePlan(t, req, evFixtureAssertions(s, req), at, ipv6LifetimeShort)
		})
	}
	t.Run("tentative address", func(t *testing.T) {
		tr := evReplay(at)
		tr.dumps[1].packets[0].data[16+2] |= unix.IFA_F_TENTATIVE
		s, err := evDecode(req, "uplink", tr)
		if err != nil {
			t.Fatal(err)
		}
		evRequirePlan(t, req, evFixtureAssertions(s, req), at, ipv6Source)
	})
}

func evGuard(t *testing.T, optIn string) {
	t.Helper()
	if os.Getenv(optIn) != "disposable" {
		t.Skip("requires explicit disposable network namespace runner")
	}
	outer, err := os.Readlink("/proc/self/fd/3")
	if err != nil {
		t.Fatalf("missing outer network namespace descriptor: %v", err)
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil || !strings.HasPrefix(outer, "net:[") || ns == outer {
		t.Fatalf("not in a distinct fixture network namespace")
	}
	d, err := evReadDump(evQueries[0])
	if err != nil {
		t.Fatal(err)
	}
	var links evFrame
	for _, p := range d.packets {
		if err := links.add(d.query, d.port, p); err != nil {
			t.Fatal(err)
		}
	}
	if !links.done || len(links.records) != 1 {
		t.Fatal("fixture namespace must start with only the loopback link")
	}
	lo := links.records[0]
	a, err := evAttributes(lo[16:])
	if err != nil || evString(a[unix.IFLA_IFNAME]) != "lo" || evOrder.Uint32(lo[8:])&(unix.IFF_LOOPBACK|unix.IFF_UP) != unix.IFF_LOOPBACK {
		t.Fatal("fixture namespace must start with a down loopback")
	}
}

func evFixture(t *testing.T) (ipv6Request, func(*testing.T, ...string) string) {
	t.Helper()
	ip := func(t *testing.T, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	req, _, _ := ipv6PlanFixture()
	ip(t, "link", "add", "uplink", "type", "dummy")
	ip(t, "link", "set", "uplink", "addrgenmode", "none")
	ip(t, "link", "set", "uplink", "up")
	ip(t, "-6", "addr", "add", "2400::2/64", "dev", "uplink", "nodad", "preferred_lft", "60", "valid_lft", "90")
	ip(t, "-6", "route", "add", "fe80::/64", "dev", "uplink", "expires", "55")
	ip(t, "-6", "route", "add", "default", "via", "fe80::1", "dev", "uplink", "expires", "50")
	for _, af := range []string{"-4", "-6"} {
		ip(t, af, "rule", "add", "pref", "32764", "table", "main", "suppress_prefixlength", "0")
		ip(t, af, "rule", "add", "pref", "32765", "not", "fwmark", "0xca6c/0xffffffff", "table", "51820")
	}
	return req, ip
}

func TestIPv6EvidenceKernel(t *testing.T) {
	evGuard(t, "BYWAY_EVIDENCE_NAMESPACE")
	req, ip := evFixture(t)
	collect := func(t *testing.T) ipv6Snapshot {
		t.Helper()
		s, err := evCollect(req, "uplink")
		if err != nil {
			t.Fatalf("collector refusal: %v", err)
		}
		return s
	}
	parseRefusal := func(t *testing.T, why string) {
		t.Helper()
		s, err := evCollect(req, "uplink")
		if err == nil || !strings.Contains(err.Error(), why) || !reflect.DeepEqual(s, ipv6Snapshot{}) {
			t.Fatalf("wanted parser refusal %q and zero snapshot, got %v, %+v", why, err, s)
		}
	}
	t.Run("positive kernel facts and offline intents", func(t *testing.T) {
		s := collect(t)
		for _, rules := range [][]ipv6RuleFact{s.Rules4, s.Rules6} {
			if len(rules) < 4 || rules[0] != (ipv6RuleFact{Kind: ipv6Lookup, Table: ipv6LocalTable}) ||
				rules[1] != (ipv6RuleFact{Kind: ipv6Lookup, Table: ipv6MainTable, Priority: 32764, SuppressDefault: true}) ||
				rules[2] != (ipv6RuleFact{Kind: ipv6InvertedExactLookup, Table: 51820, Priority: 32765, Mark: 0xca6c, Mask: ipv6FullMask}) {
				t.Fatalf("unexpected RPDB: %+v", rules)
			}
		}
		if len(s.Addresses) != 1 || s.Addresses[0].Preference.Kind != ipv6Finite || s.Addresses[0].Valid.Kind != ipv6Finite ||
			s.Addresses[0].Preference.Until.Sub(s.ObservedAt) > 60*time.Second || s.Addresses[0].Valid.Until.Sub(s.ObservedAt) > 90*time.Second ||
			!s.Addresses[0].Valid.Until.After(s.Addresses[0].Preference.Until) {
			t.Fatalf("unexpected IPv6 address lifetimes: %+v", s.Addresses)
		}
		var foundDefault, foundProof bool
		for _, route := range s.Routes6 {
			if route.Prefix.Bits() == 0 && route.Table == ipv6MainTable && route.IfIndex == s.IfIndex &&
				route.Gateway == netip.MustParseAddr("fe80::1") && route.Lifetime.Kind == ipv6Finite &&
				route.Lifetime.Until.After(s.ObservedAt) && route.Lifetime.Until.Sub(s.ObservedAt) <= 50*time.Second {
				foundDefault = true
			}
			if route.Kind == ipv6DeviceRoute && route.Prefix == netip.MustParsePrefix("fe80::/64") &&
				route.Table == ipv6MainTable && route.IfIndex == s.IfIndex && route.Lifetime.Kind == ipv6Finite &&
				route.Lifetime.Until.After(s.ObservedAt) && route.Lifetime.Until.Sub(s.ObservedAt) <= 55*time.Second {
				foundProof = true
			}
		}
		if !foundDefault || !foundProof {
			t.Fatalf("did not observe scoped finite default and gateway proof: %+v", s.Routes6)
		}
		evRequirePlan(t, req, s, time.Now(), ipv6Placement)
		evRequirePlan(t, req, evFixtureAssertions(s, req), time.Now(), ipv6Admitted)
		// A second independent capture verifies no planned entries appeared;
		// it does not assert atomicity/coherence of either sequence.
		after := collect(t)
		for _, route := range after.Routes6 {
			if route.Table == req.Table {
				t.Fatal("candidate route installed")
			}
		}
		for _, rule := range after.Rules6 {
			if rule.Priority == req.Priority || rule.Table == req.Table {
				t.Fatal("candidate rule installed")
			}
		}
		t.Logf("offline /128 %s via fe80::1 ifindex=%d src=2400::2; local-output mark=%#x/%#x table=%d priority=%d; no candidate entries installed",
			req.Destination, s.IfIndex, req.Bit, ipv6FullMask, req.Table, req.Priority)
	})
	t.Run("IPv4 table occupancy changed after positive capture", func(t *testing.T) {
		ip(t, "-4", "route", "add", "blackhole", "198.51.100.0/24", "table", "1718")
		t.Cleanup(func() { ip(t, "-4", "route", "del", "blackhole", "198.51.100.0/24", "table", "1718") })
		s := collect(t)
		if !slices.Contains(s.OccupiedTables4, req.Table) {
			t.Fatal("missing extended IPv4 table")
		}
		evRequirePlan(t, req, evFixtureAssertions(s, req), time.Now(), ipv6TableBusy)
	})
	t.Run("compound RPDB selector", func(t *testing.T) {
		ip(t, "-6", "rule", "add", "pref", "32760", "iif", "lo", "uidrange", "0-0", "table", "main")
		t.Cleanup(func() { ip(t, "-6", "rule", "del", "pref", "32760", "iif", "lo", "uidrange", "0-0", "table", "main") })
		parseRefusal(t, "unsupported attribute 3")
	})
	t.Run("throw route", func(t *testing.T) {
		ip(t, "-6", "route", "add", "throw", "2001:db8:20::/64", "table", "9000")
		t.Cleanup(func() { ip(t, "-6", "route", "del", "throw", "2001:db8:20::/64", "table", "9000") })
		parseRefusal(t, "unsupported route type 9")
	})
	address := func(t *testing.T, preferred string) {
		ip(t, "-6", "addr", "change", "2400::2/64", "dev", "uplink", "nodad", "preferred_lft", preferred, "valid_lft", "90")
	}
	delDefault := func(t *testing.T) {
		ip(t, "-6", "route", "del", "default", "via", "fe80::1", "dev", "uplink")
	}
	addDefault := func(t *testing.T) {
		ip(t, "-6", "route", "add", "default", "via", "fe80::1", "dev", "uplink", "expires", "50")
	}
	rule := func(t *testing.T, op string) {
		ip(t, "-6", "rule", op, "pref", "32765", "not", "fwmark", "0xca6c/0xffffffff", "table", "51820")
	}
	checkLookup := func(t *testing.T) {
		t.Helper()
		fields := strings.Fields(ip(t, "-6", "route", "get", req.Destination.String(), "mark", "0xca6c"))
		for _, pair := range [][2]string{{"via", "fe80::1"}, {"dev", "uplink"}, {"src", "2400::2"}} {
			i := slices.Index(fields, pair[0])
			if i < 0 || i+1 >= len(fields) || fields[i+1] != pair[1] {
				t.Fatalf("unexpected host-policy lookup (no packet sent): %v", fields)
			}
		}
	}
	for _, tc := range []struct {
		name            string
		checkpoint      evQuery
		mutate, restore func(*testing.T)
		event           evWatchChange
	}{
		{"watch address change", evQueries[1], func(t *testing.T) { address(t, "0") }, func(t *testing.T) { address(t, "60") }, unix.RTM_NEWADDR},
		{"watch default route deletion", evQueries[2], delDefault, addDefault, unix.RTM_DELROUTE},
		{"watch RPDB rule deletion", evQueries[4], func(t *testing.T) { rule(t, "del") }, func(t *testing.T) { rule(t, "add") }, unix.RTM_DELRULE},
		{"watch default route change and revert", evQueries[2], func(t *testing.T) { delDefault(t); addDefault(t) }, nil, unix.RTM_DELROUTE},
		{"watch injected ENOBUFS", evQuery{}, nil, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkLookup(t)
			before := collect(t)
			evRequirePlan(t, req, evFixtureAssertions(before, req), time.Now(), ipv6Admitted)
			mutated := false
			recv := evRecvWatch
			if tc.mutate == nil {
				recv = func(int, []byte) (int, int, unix.Sockaddr, error) {
					return 0, 0, nil, unix.ENOBUFS // injected at the watch read boundary, not a kernel error
				}
			}
			bad, err := evCollectWatched(req, "uplink", func(i, watchFD int) {
				if evQueries[i] == tc.checkpoint {
					tc.mutate(t) // synchronous kernel operation before next GET
					mutated = true
					// Prove notification readiness in this synchronized test
					// without consuming it or assuming cross-socket ordering.
					fds := []unix.PollFd{{Fd: int32(watchFD), Events: unix.POLLIN}}
					if n, err := unix.Poll(fds, 500); err != nil || n != 1 || fds[0].Revents != unix.POLLIN {
						t.Fatalf("watch not ready after fixture mutation: events=%#x err=%v", fds[0].Revents, err)
					}
				}
			}, recv)
			rejectedAt := time.Now()
			if tc.mutate == nil {
				if !errors.Is(err, unix.ENOBUFS) {
					t.Fatalf("expected injected watch loss: %v", err)
				}
			} else if !mutated || !errors.Is(err, tc.event) {
				t.Fatalf("expected real inter-dump %v: %v", tc.event, err)
			}
			if !reflect.DeepEqual(bad, ipv6Snapshot{}) {
				t.Fatalf("watch refusal returned evidence: %+v", bad)
			}
			// Even if handed to the offline planner with fixture assertions,
			// the failed capture cannot supply intents or reuse prior facts.
			evRequirePlan(t, req, evFixtureAssertions(bad, req), time.Now(), ipv6Incomplete)
			if tc.restore != nil {
				tc.restore(t)
			}
			checkLookup(t)
			fresh := collect(t)
			if !fresh.ObservedAt.After(rejectedAt) {
				t.Fatal("recovery requires a new capture epoch")
			}
			evRequireRestored(t, before, fresh)
			evRequirePlan(t, req, evFixtureAssertions(fresh, req), time.Now(), ipv6Admitted)
			t.Logf("%v; zero snapshot/intents; restored lookup and fresh watch admitted offline", err)
		})
	}
	t.Run("deprecated address", func(t *testing.T) {
		address(t, "0")
		s := collect(t)
		if len(s.Addresses) != 1 || s.Addresses[0].Preferred != ipv6No {
			t.Fatalf("deprecated address not decoded: %+v", s.Addresses)
		}
		evRequirePlan(t, req, evFixtureAssertions(s, req), time.Now(), ipv6Source)
	})
}

func evRequireRestored(t *testing.T, before, after ipv6Snapshot) {
	t.Helper()
	// Compare decoded fixture facts, allowing natural lifetime countdown
	// and reordered routes after reinsert. The planner still checks deadlines.
	routes := func(rs []ipv6RouteFact) map[ipv6RouteFact]int {
		m := make(map[ipv6RouteFact]int)
		for _, r := range rs {
			r.Lifetime.Until = time.Time{}
			m[r]++
		}
		return m
	}
	addresses := func(as []ipv6Address) []ipv6Address {
		as = slices.Clone(as)
		for i := range as {
			as[i].Preference.Until = time.Time{}
			as[i].Valid.Until = time.Time{}
		}
		return as
	}
	if before.IfIndex != after.IfIndex || before.Up != after.Up || before.Carrier != after.Carrier ||
		!slices.Equal(addresses(before.Addresses), addresses(after.Addresses)) ||
		!reflect.DeepEqual(routes(before.Routes6), routes(after.Routes6)) ||
		!slices.Equal(before.OccupiedTables4, after.OccupiedTables4) ||
		!slices.Equal(before.Rules4, after.Rules4) || !slices.Equal(before.Rules6, after.Rules6) {
		t.Fatal("fixture routing facts not restored")
	}
}
