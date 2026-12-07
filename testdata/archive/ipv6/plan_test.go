package main

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func ipv6PlanFixture() (ipv6Request, ipv6Snapshot, time.Time) {
	now := time.Unix(1_800_000_000, 0).UTC()
	permanent := ipv6Lifetime{Kind: ipv6Permanent}
	r := ipv6Request{
		OptIn: true, Profile: "explicit", Destination: netip.MustParseAddr("2606:4700::1111"),
		Bit: 0x10000, Table: 1718, Priority: 100,
	}
	s := ipv6Snapshot{
		ObservedAt: now.Add(-time.Second), Complete: ipv6Yes, For: r,
		Namespace: "ns-incarnation", Link: "link-incarnation", IfIndex: 7,
		Up: ipv6Yes, Carrier: ipv6Yes, Standalone: ipv6Yes,
		ProtectedProfile: r.Profile, LegacyReactiveM1: ipv6No, CleanOwnership: ipv6Yes,
		ReservationsKnown: ipv6Yes, M1Mask: 0x300, ExternalMask: 0xca6c, MarkPathKnown: ipv6Yes,
		Addresses: []ipv6Address{{
			IP: netip.MustParseAddr("2400::2"), Preferred: ipv6Yes,
			Preference: ipv6Lifetime{Kind: ipv6Finite, Until: now.Add(12 * time.Second)}, Valid: permanent,
		}},
		Routes6: []ipv6RouteFact{
			{Kind: ipv6GatewayRoute, Table: ipv6MainTable, Prefix: netip.MustParsePrefix("::/0"),
				IfIndex: 7, Gateway: netip.MustParseAddr("fe80::1"), Lifetime: permanent},
			{Kind: ipv6DeviceRoute, Table: ipv6MainTable, Prefix: netip.MustParsePrefix("fe80::/64"),
				IfIndex: 7, Lifetime: permanent},
			{Kind: ipv6DeviceRoute, Table: 51820, Prefix: netip.MustParsePrefix("::/0"),
				IfIndex: 8, Lifetime: permanent},
		},
		OccupiedTables4: []uint32{ipv6MainTable, ipv6LocalTable, 51820},
	}
	rules := []ipv6RuleFact{
		{Kind: ipv6Lookup, Table: ipv6LocalTable},
		{Kind: ipv6Lookup, Table: ipv6MainTable, Priority: 32764, SuppressDefault: true},
		{Kind: ipv6InvertedExactLookup, Table: 51820, Priority: 32765, Mark: 0xca6c, Mask: ipv6FullMask},
		{Kind: ipv6Lookup, Table: ipv6MainTable, Priority: 32766},
	}
	s.Rules4, s.Rules6 = slices.Clone(rules), slices.Clone(rules)
	return r, s, now
}

func TestIPv6PlanExact(t *testing.T) {
	r, s, now := ipv6PlanFixture()
	// Scoped examples describe a known whole-mark transition, not discovery
	// of or evidence about any installed VPN.
	s.MarkEffects = []ipv6MarkFact{
		{Kind: ipv6MarkPreserve, TouchesProfile: ipv6Yes},
		{Kind: ipv6MarkReplace, TouchesProfile: ipv6No, Value: 0xca6c},
		{Kind: ipv6MarkFullCopy, TouchesProfile: ipv6No, Value: 0xca6c},
	}
	want := ipv6Plan{
		Profile: "explicit", Namespace: "ns-incarnation", Link: "link-incarnation",
		Route: ipv6RouteIntent{
			Table: 1718, Prefix: netip.MustParsePrefix("2606:4700::1111/128"), IfIndex: 7,
			Gateway: netip.MustParseAddr("fe80::1"), Source: netip.MustParseAddr("2400::2"), OnLink: true,
		},
		Rule: ipv6RuleIntent{
			Table: 1718, Priority: 100, Destination: netip.MustParsePrefix("2606:4700::1111/128"),
			Mark: 0x10000, Mask: 0xffffffff, LocalOutputOnly: true,
		},
		UseBefore: now.Add(10 * time.Second),
	}
	for range 2 {
		got, why := planIPv6(r, s, now, 30*time.Second, 2*time.Second)
		if why != ipv6Admitted || got != want {
			t.Fatalf("got %+v (%s), want %+v", got, why, want)
		}
		slices.Reverse(s.Routes6)
		slices.Reverse(s.Rules4)
		slices.Reverse(s.Rules6)
		slices.Reverse(s.MarkEffects)
	}
}

func TestIPv6PlanRoutePreferredSource(t *testing.T) {
	r, s, now := ipv6PlanFixture()
	other := s.Addresses[0]
	other.IP = netip.MustParseAddr("2400::3")
	s.Addresses = append(s.Addresses, other)
	s.Routes6[0].PreferredSource = other.IP
	if got, why := planIPv6(r, s, now, 30*time.Second, 2*time.Second); why != ipv6Admitted || got.Route.Source != other.IP {
		t.Fatalf("got %+v (%s), want route preferred source %s", got, why, other.IP)
	}
	r.Source = s.Addresses[0].IP
	s.For = r
	if got, why := planIPv6(r, s, now, 30*time.Second, 2*time.Second); why != ipv6Source || got != (ipv6Plan{}) {
		t.Fatalf("conflicting request: got %+v (%s)", got, why)
	}
	r.Source = netip.Addr{}
	s.For = r
	s.Addresses[1].Preferred = ipv6No
	if got, why := planIPv6(r, s, now, 30*time.Second, 2*time.Second); why != ipv6Source || got != (ipv6Plan{}) {
		t.Fatalf("unusable route preference: got %+v (%s)", got, why)
	}
}

func TestIPv6PlanAdmission(t *testing.T) {
	type change func(*ipv6Request, *ipv6Snapshot, time.Time)
	addTarget := func(table uint32, kind ipv6RouteKind, bits int) change {
		return func(r *ipv6Request, s *ipv6Snapshot, _ time.Time) {
			s.Routes6 = append(s.Routes6, ipv6RouteFact{
				Kind: kind, Table: table, Prefix: netip.PrefixFrom(r.Destination, bits).Masked(),
				IfIndex: s.IfIndex, Lifetime: ipv6Lifetime{Kind: ipv6Permanent},
			})
		}
	}
	secondSource := func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) {
		a := s.Addresses[0]
		a.IP = netip.MustParseAddr("2400::3")
		s.Addresses = append(s.Addresses, a)
	}
	tests := []struct {
		name string
		edit change
		want ipv6Reason
	}{
		{"no opt-in", func(r *ipv6Request, _ *ipv6Snapshot, _ time.Time) { r.OptIn = false }, ipv6NotOptedIn},
		{"partial", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Complete = ipv6Unknown }, ipv6Incomplete},
		{"stale at boundary", func(_ *ipv6Request, s *ipv6Snapshot, n time.Time) { s.ObservedAt = n.Add(-28 * time.Second) }, ipv6Stale},
		{"future snapshot", func(_ *ipv6Request, s *ipv6Snapshot, n time.Time) { s.ObservedAt = n.Add(time.Second) }, ipv6Stale},
		{"reactive M1", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.LegacyReactiveM1 = ipv6Yes }, ipv6Placement},
		{"M1 placement unknown", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.LegacyReactiveM1 = ipv6Unknown }, ipv6Placement},
		{"wrong placement", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.ProtectedProfile = "other" }, ipv6Placement},
		{"residue", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.CleanOwnership = ipv6No }, ipv6Ownership},
		{"unknown ownership", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.CleanOwnership = ipv6Unknown }, ipv6Ownership},
		{"down", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Up = ipv6No }, ipv6Topology},
		{"carrier unknown", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Carrier = ipv6Unknown }, ipv6Topology},
		{"enslaved", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Standalone = ipv6No }, ipv6Topology},
		{"foreign default", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Routes6[0].IfIndex++ }, ipv6Topology},
		{"multiple main defaults", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Routes6 = append(s.Routes6, s.Routes6[0]) }, ipv6Topology},
		{"wrong gateway interface", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Routes6[1].IfIndex++ }, ipv6Topology},
		{"no gateway proof", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Routes6 = s.Routes6[:1] }, ipv6Topology},
		{"unsupported route", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Routes6[0].Kind = ipv6RouteUnknown }, ipv6RouteEvidence},
		{"unknown default lifetime", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Routes6[0].Lifetime = ipv6Lifetime{} }, ipv6RouteEvidence},
		{"default expires at margin", func(_ *ipv6Request, s *ipv6Snapshot, n time.Time) {
			s.Routes6[0].Lifetime = ipv6Lifetime{Kind: ipv6Finite, Until: n.Add(2 * time.Second)}
		}, ipv6LifetimeShort},
		{"gateway proof expires", func(_ *ipv6Request, s *ipv6Snapshot, n time.Time) {
			s.Routes6[1].Lifetime = ipv6Lifetime{Kind: ipv6Finite, Until: n.Add(time.Second)}
		}, ipv6LifetimeShort},
		{"connected target", addTarget(ipv6MainTable, ipv6DeviceRoute, 64), ipv6Target},
		{"local target", addTarget(ipv6LocalTable, ipv6LocalRoute, 128), ipv6Target},
		{"local lookup intercepts all targets", addTarget(ipv6LocalTable, ipv6DeviceRoute, 0), ipv6Target},
		{"target nondefault in another table", addTarget(51820, ipv6DeviceRoute, 48), ipv6Target},
		{"target equals local address", func(r *ipv6Request, s *ipv6Snapshot, _ time.Time) { r.Destination = s.Addresses[0].IP }, ipv6Target},
		{"special GUA mapping", func(r *ipv6Request, _ *ipv6Snapshot, _ time.Time) { r.Destination = netip.MustParseAddr("2002::1") }, ipv6BadRequest},
		{"documentation range", func(r *ipv6Request, _ *ipv6Snapshot, _ time.Time) { r.Destination = netip.MustParseAddr("3fff::1") }, ipv6BadRequest},
		{"mapped v4 is not native target", func(r *ipv6Request, _ *ipv6Snapshot, _ time.Time) {
			r.Destination = netip.MustParseAddr("::ffff:192.0.2.1")
		}, ipv6BadRequest},
		{"link-local only source", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Addresses[0].IP = netip.MustParseAddr("fe80::2") }, ipv6Source},
		{"known unusable source flags", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Addresses[0].Preferred = ipv6No }, ipv6Source},
		{"unknown source flags", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Addresses[0].Preferred = ipv6Unknown }, ipv6Incomplete},
		{"unknown preferred lifetime", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Addresses[0].Preference = ipv6Lifetime{} }, ipv6Incomplete},
		{"expired valid lifetime", func(_ *ipv6Request, s *ipv6Snapshot, n time.Time) {
			s.Addresses[0].Valid = ipv6Lifetime{Kind: ipv6Finite, Until: n.Add(-time.Second)}
		}, ipv6LifetimeShort},
		{"preferred lifetime lacks margin", func(_ *ipv6Request, s *ipv6Snapshot, n time.Time) {
			s.Addresses[0].Preference.Until = n.Add(time.Second)
		}, ipv6LifetimeShort},
		{"ambiguous preferred source", secondSource, ipv6Source},
		{"explicit source", func(r *ipv6Request, s *ipv6Snapshot, n time.Time) {
			secondSource(r, s, n)
			r.Source = s.Addresses[1].IP
		}, ipv6Admitted},
		{"explicit source not present", func(r *ipv6Request, _ *ipv6Snapshot, _ time.Time) { r.Source = netip.MustParseAddr("2400::10") }, ipv6Source},
		{"table contains v6 route", func(r *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Routes6[2].Table = r.Table }, ipv6TableBusy},
		{"table contains v4 route", func(r *ipv6Request, s *ipv6Snapshot, _ time.Time) {
			s.OccupiedTables4 = append(s.OccupiedTables4, r.Table)
		}, ipv6TableBusy},
		{"table referenced by v4 rule", func(r *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.Rules4[2].Table = r.Table }, ipv6TableBusy},
		{"zero mark", func(r *ipv6Request, _ *ipv6Snapshot, _ time.Time) { r.Bit = 0 }, ipv6BadRequest},
		{"multiple bits", func(r *ipv6Request, _ *ipv6Snapshot, _ time.Time) { r.Bit |= 1 }, ipv6BadRequest},
		{"M1 mask overlap even though bit is not M1 mark", func(r *ipv6Request, _ *ipv6Snapshot, _ time.Time) { r.Bit = 0x200 }, ipv6Reservation},
		{"external overlap", func(r *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.ExternalMask |= r.Bit }, ipv6Reservation},
		{"unknown reservations", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.ReservationsKnown = ipv6Unknown }, ipv6Reservation},
		{"unknown mark path", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) { s.MarkPathKnown = ipv6Unknown }, ipv6MarkPath},
		{"unsupported BPF effect", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) {
			s.MarkEffects = []ipv6MarkFact{{Kind: ipv6MarkUnknown, TouchesProfile: ipv6Yes}}
		}, ipv6MarkPath},
		{"unverified full copy scope", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) {
			s.MarkEffects = []ipv6MarkFact{{Kind: ipv6MarkFullCopy, Value: 0xca6c}}
		}, ipv6MarkPath},
		{"replacement touching profile", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) {
			s.MarkEffects = []ipv6MarkFact{{Kind: ipv6MarkReplace, TouchesProfile: ipv6Yes, Value: 0xca6c}}
		}, ipv6MarkPath},
		{"full copy touching profile", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) {
			s.MarkEffects = []ipv6MarkFact{{Kind: ipv6MarkFullCopy, TouchesProfile: ipv6Yes, Value: 0xca6c}}
		}, ipv6MarkPath},
		{"synthetic OR collision", func(_ *ipv6Request, s *ipv6Snapshot, _ time.Time) {
			s.MarkEffects = []ipv6MarkFact{{Kind: ipv6MarkOR, TouchesProfile: ipv6Yes, Value: 0xca6c}}
		}, ipv6MarkPath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, s, now := ipv6PlanFixture()
			tt.edit(&r, &s, now)
			s.For = r
			got, why := planIPv6(r, s, now, 30*time.Second, 2*time.Second)
			if why != tt.want || (got == (ipv6Plan{})) != (why != ipv6Admitted) {
				t.Fatalf("got %+v (%s), want %s", got, why, tt.want)
			}
			if tt.name == "explicit source" && got.Route.Source != r.Source {
				t.Fatalf("selected %s, requested %s", got.Route.Source, r.Source)
			}
		})
	}
}

func TestIPv6PlanRPDBBothFamilies(t *testing.T) {
	for _, family := range []string{"native-v6", "v4-including-mapped"} {
		t.Run(family, func(t *testing.T) {
			for _, tt := range []struct {
				name string
				rule func(*ipv6RuleFact, ipv6Request)
				want ipv6Reason
			}{
				{"inverted exact nonzero unchanged", func(_ *ipv6RuleFact, _ ipv6Request) {}, ipv6Admitted},
				{"inverted exact zero changes", func(q *ipv6RuleFact, _ ipv6Request) { q.Mark = 0 }, ipv6RPDB},
				{"inverted exact candidate changes", func(q *ipv6RuleFact, r ipv6Request) { q.Mark = r.Bit }, ipv6RPDB},
				{"inverted partial not supported", func(q *ipv6RuleFact, _ ipv6Request) { q.Mask = q.Mark }, ipv6RPDB},
				{"plain zero disjoint remains true", func(q *ipv6RuleFact, _ ipv6Request) { q.Kind, q.Mark, q.Mask = ipv6MarkLookup, 0, 0xff }, ipv6Admitted},
				{"plain zero now misses", func(q *ipv6RuleFact, r ipv6Request) { q.Kind, q.Mark, q.Mask = ipv6MarkLookup, 0, r.Bit }, ipv6RPDB},
				{"plain overlapping mask even if outcome same", func(q *ipv6RuleFact, _ ipv6Request) { q.Kind = ipv6MarkLookup }, ipv6RPDB},
				{"unknown attributes or control flow", func(q *ipv6RuleFact, _ ipv6Request) { q.Kind = ipv6RuleUnknown }, ipv6RPDB},
				{"duplicate priority", func(q *ipv6RuleFact, _ ipv6Request) { q.Priority = 32766 }, ipv6RPDB},
			} {
				t.Run(tt.name, func(t *testing.T) {
					r, s, now := ipv6PlanFixture()
					rules := s.Rules6
					if family == "v4-including-mapped" {
						rules = s.Rules4
					}
					tt.rule(&rules[2], r)
					got, why := planIPv6(r, s, now, 30*time.Second, 2*time.Second)
					if why != tt.want || (got == (ipv6Plan{})) != (why != ipv6Admitted) {
						t.Fatalf("got %+v (%s), want %s", got, why, tt.want)
					}
				})
			}
		})
	}
}

func TestIPv6PlanRuleOrdering(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*ipv6Request, *ipv6Snapshot)
		want ipv6Reason
	}{
		{"first local preserved", func(_ *ipv6Request, _ *ipv6Snapshot) {}, ipv6Admitted},
		{"cannot replace first local", func(r *ipv6Request, _ *ipv6Snapshot) { r.Priority = 0 }, ipv6BadRequest},
		{"missing first local", func(_ *ipv6Request, s *ipv6Snapshot) { s.Rules6 = s.Rules6[1:] }, ipv6RPDB},
		{"dirty first local", func(_ *ipv6Request, s *ipv6Snapshot) { s.Rules6[0].Kind = ipv6RuleUnknown }, ipv6RPDB},
		{"priority occupied in v6", func(r *ipv6Request, s *ipv6Snapshot) { s.Rules6[1].Priority = r.Priority }, ipv6RPDB},
		{"other v6 rule earlier", func(r *ipv6Request, s *ipv6Snapshot) { s.Rules6[1].Priority = r.Priority - 1 }, ipv6RPDB},
		{"independent v4 priority", func(r *ipv6Request, s *ipv6Snapshot) { s.Rules4[1].Priority = r.Priority }, ipv6Admitted},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, s, now := ipv6PlanFixture()
			tt.edit(&r, &s)
			s.For = r
			_, why := planIPv6(r, s, now, 30*time.Second, 2*time.Second)
			if why != tt.want {
				t.Fatalf("got %s, want %s", why, tt.want)
			}
		})
	}
}

func TestIPv6PlanEvidenceBindingAndDeadline(t *testing.T) {
	r, s, now := ipv6PlanFixture()
	other := r
	other.Bit <<= 1
	if got, why := planIPv6(other, s, now, 30*time.Second, 2*time.Second); why != ipv6Incomplete || got != (ipv6Plan{}) {
		t.Fatalf("reused evidence for another bit: %+v (%s)", got, why)
	}
	for _, tt := range []struct {
		name string
		age  time.Duration
		edit func(*ipv6Snapshot)
		want time.Time
	}{
		{"freshness", 7 * time.Second, func(_ *ipv6Snapshot) {}, now.Add(4 * time.Second)},
		{"default expiry", 30 * time.Second, func(s *ipv6Snapshot) {
			s.Routes6[0].Lifetime = ipv6Lifetime{Kind: ipv6Finite, Until: now.Add(5 * time.Second)}
		}, now.Add(3 * time.Second)},
		{"gateway proof expiry", 30 * time.Second, func(s *ipv6Snapshot) {
			s.Routes6[1].Lifetime = ipv6Lifetime{Kind: ipv6Finite, Until: now.Add(4 * time.Second)}
		}, now.Add(2 * time.Second)},
		{"valid address expiry", 30 * time.Second, func(s *ipv6Snapshot) {
			s.Addresses[0].Preference.Until = now.Add(4 * time.Second)
			s.Addresses[0].Valid = s.Addresses[0].Preference
		}, now.Add(2 * time.Second)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, s, now := ipv6PlanFixture()
			tt.edit(&s)
			got, why := planIPv6(r, s, now, tt.age, 2*time.Second)
			if why != ipv6Admitted || !got.UseBefore.Equal(tt.want) {
				t.Fatalf("got deadline %v (%s), want %v", got.UseBefore, why, tt.want)
			}
		})
	}
}
