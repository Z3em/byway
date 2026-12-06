package main

import (
	"net/netip"
	"time"
)

// Draft v1 only. None of these types authorizes or performs a kernel operation.
type ipv6Request struct {
	OptIn                bool
	Profile              string
	Destination, Source  netip.Addr // zero Source follows the main default preference or a unique eligible address
	Bit, Table, Priority uint32
}

type ipv6State uint8

const (
	ipv6Unknown ipv6State = iota
	ipv6No
	ipv6Yes
)

type ipv6LifetimeKind uint8

const (
	ipv6LifetimeUnknown ipv6LifetimeKind = iota
	ipv6Permanent
	ipv6Finite
)

type ipv6Lifetime struct {
	Kind  ipv6LifetimeKind
	Until time.Time // absolute deadline in the same clock domain as observation
}

type ipv6Address struct {
	IP                netip.Addr
	Preferred         ipv6State // No includes tentative, deprecated, or DAD-failed
	Preference, Valid ipv6Lifetime
}

type ipv6RouteKind uint8

const (
	ipv6RouteUnknown ipv6RouteKind = iota
	ipv6DeviceRoute                // plain on-link unicast; no gateway
	ipv6GatewayRoute               // plain single-hop unicast; no extensions
	ipv6LocalRoute
	ipv6TerminalRoute // a known drop/unreachable route, not a throw
)

type ipv6RouteFact struct {
	Kind     ipv6RouteKind
	Table    uint32
	Prefix   netip.Prefix
	IfIndex  uint32
	Gateway  netip.Addr
	Lifetime ipv6Lifetime
	// Supported only on the main-table gateway default; zero means absent.
	PreferredSource netip.Addr
}

type ipv6RuleKind uint8

const (
	ipv6RuleUnknown         ipv6RuleKind = iota
	ipv6Lookup                           // no selectors
	ipv6MarkLookup                       // only a plain mark selector
	ipv6InvertedExactLookup              // inversion of a full-width mark selector alone
)

const (
	ipv6FullMask   = ^uint32(0)
	ipv6MainTable  = 254
	ipv6LocalTable = 255
)

type ipv6RuleFact struct {
	Kind            ipv6RuleKind
	Priority, Table uint32
	Mark, Mask      uint32
	SuppressDefault bool // sole supported suppression: prefixlen 0 on main
}

type ipv6MarkKind uint8

const (
	ipv6MarkUnknown ipv6MarkKind = iota
	ipv6MarkPreserve
	ipv6MarkReplace
	ipv6MarkFullCopy
	ipv6MarkOR
)

type ipv6MarkFact struct {
	Kind ipv6MarkKind
	// Applies to the admitted socket, its packets, or any of their mark-derived
	// state in either direction (including feedback via conntrack). No asserts
	// isolation, not merely a different chain/hook. Unknown always blocks.
	TouchesProfile ipv6State
	// For non-profile replacements/copies, the complete value written, verified
	// for this scope (not an operand or a one-packet sample). Must be reserved.
	Value uint32
}

type ipv6Snapshot struct {
	// One coherent epoch. IP/rule/route facts are decoded losslessly for the
	// supported subset; unknown attributes or forms must not be discarded.
	ObservedAt time.Time
	Complete   ipv6State
	// Binds request-specific observations (notably ownership and mark-path
	// assertions) to the exact proposal, not just to the uplink/profile.
	For ipv6Request
	// Stable incarnation identifiers, not just names or recycled ifindices.
	Namespace, Link         string
	IfIndex                 uint32
	Up, Carrier, Standalone ipv6State
	// Explicit, pre-exec placement with host-policy IPv4, isolated from other
	// enrollment. An assertion for this exact profile, not launcher authority.
	ProtectedProfile string
	LegacyReactiveM1 ipv6State
	// No prior owned hook/rule/route residue or live marked sockets from a
	// previous activation; exclusive reservation of the proposed resources.
	CleanOwnership  ipv6State
	Addresses       []ipv6Address   // on the selected interface
	Routes6         []ipv6RouteFact // all tables, including local and connected
	OccupiedTables4 []uint32
	Rules4, Rules6  []ipv6RuleFact
	// Known means the full M1 mask and external reservations across both
	// families are accounted for. Zero is an explicitly known empty mask.
	ReservationsKnown    ipv6State
	M1Mask, ExternalMask uint32
	// Complete scoped evidence: no unmanaged source of the candidate bit,
	// unsupported BPF, unaccounted mark consumers, or paths bypassing the
	// guarded socket-create contract. This is not automatic discovery.
	MarkPathKnown ipv6State
	MarkEffects   []ipv6MarkFact
}

type ipv6Reason string

const (
	ipv6Admitted      ipv6Reason = "admitted"
	ipv6NotOptedIn    ipv6Reason = "not-opted-in"
	ipv6BadRequest    ipv6Reason = "invalid-request"
	ipv6Incomplete    ipv6Reason = "incomplete-snapshot"
	ipv6Stale         ipv6Reason = "stale-snapshot"
	ipv6Placement     ipv6Reason = "placement-unproven"
	ipv6Ownership     ipv6Reason = "ownership-unproven"
	ipv6Topology      ipv6Reason = "unsupported-uplink"
	ipv6RouteEvidence ipv6Reason = "unsupported-route-evidence"
	ipv6Target        ipv6Reason = "target-not-off-link"
	ipv6Source        ipv6Reason = "no-unambiguous-preferred-source"
	ipv6LifetimeShort ipv6Reason = "insufficient-lifetime"
	ipv6TableBusy     ipv6Reason = "table-in-use"
	ipv6Reservation   ipv6Reason = "mark-reservation-conflict-or-unknown"
	ipv6MarkPath      ipv6Reason = "mark-path-incompatible-or-unknown"
	ipv6RPDB          ipv6Reason = "rpdb-unsupported-or-conflicting"
)

type ipv6RouteIntent struct {
	Table   uint32
	Prefix  netip.Prefix
	IfIndex uint32
	Gateway netip.Addr
	Source  netip.Addr
	// The separate gateway proof allows a directly scoped nexthop in an
	// otherwise empty table, without adding a gateway-prefix route to it.
	OnLink bool
}

type ipv6RuleIntent struct {
	Table, Priority uint32
	Destination     netip.Prefix
	Mark, Mask      uint32
	LocalOutputOnly bool // Linux iif lo, not oif and not all forwarded traffic
}

type ipv6Plan struct {
	Profile, Namespace, Link string
	Route                    ipv6RouteIntent
	Rule                     ipv6RuleIntent
	UseBefore                time.Time // exclusive deadline; not a kernel lease
}

// Intentionally conservative native global unicast subset; not a dynamic
// special-use registry or evidence of reachability.
func ipv6PublicAddress(a netip.Addr) bool {
	if !a.Is6() || a.Zone() != "" || !netip.MustParsePrefix("2000::/3").Contains(a) {
		return false
	}
	for _, block := range [...]string{"2001::/23", "2001:db8::/32", "2002::/16", "2620:4f:8000::/48", "3fff::/20"} {
		if netip.MustParsePrefix(block).Contains(a) {
			return false
		}
	}
	return true
}

func ipv6KnownLifetime(l ipv6Lifetime) bool {
	return l.Kind == ipv6Permanent && l.Until.IsZero() || l.Kind == ipv6Finite && !l.Until.IsZero()
}

func ipv6LifetimeDeadline(l ipv6Lifetime, margin time.Duration, deadline time.Time) time.Time {
	if l.Kind == ipv6Finite {
		if bound := l.Until.Add(-margin); bound.Before(deadline) {
			return bound
		}
	}
	return deadline
}

func ipv6ValidGateway(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone() == "" && (a.IsLinkLocalUnicast() || a.IsGlobalUnicast())
}

func ipv6UnderstoodRoute(r ipv6RouteFact) bool {
	a := r.Prefix.Addr()
	if r.Table == 0 || !a.Is6() || a.Is4In6() || a.Zone() != "" || r.Prefix != r.Prefix.Masked() || !ipv6KnownLifetime(r.Lifetime) {
		return false
	}
	if r.PreferredSource != (netip.Addr{}) &&
		(r.Kind != ipv6GatewayRoute || r.Table != ipv6MainTable || r.Prefix.Bits() != 0 ||
			!ipv6PublicAddress(r.PreferredSource)) {
		return false
	}
	switch r.Kind {
	case ipv6DeviceRoute, ipv6LocalRoute:
		return r.IfIndex != 0 && r.Gateway == (netip.Addr{})
	case ipv6GatewayRoute:
		return r.IfIndex != 0 && ipv6ValidGateway(r.Gateway)
	case ipv6TerminalRoute:
		return r.IfIndex == 0 && r.Gateway == (netip.Addr{})
	default:
		return false
	}
}

func ipv6RulesNeutral(rules []ipv6RuleFact, req ipv6Request, v6 bool) ipv6Reason {
	local := false
	seen := make(map[uint32]bool, len(rules))
	for _, r := range rules {
		if r.Table == req.Table {
			return ipv6TableBusy
		}
		if seen[r.Priority] || r.Table == 0 || r.SuppressDefault && r.Table != ipv6MainTable {
			return ipv6RPDB
		}
		seen[r.Priority] = true
		if r.Priority == 0 {
			local = r.Kind == ipv6Lookup && r.Table == ipv6LocalTable && !r.SuppressDefault && r.Mark == 0 && r.Mask == 0
			if !local {
				return ipv6RPDB
			}
			continue
		}
		if r.Table == ipv6LocalTable || v6 && r.Priority <= req.Priority {
			return ipv6RPDB
		}
		switch r.Kind {
		case ipv6Lookup:
			if r.Mark != 0 || r.Mask != 0 {
				return ipv6RPDB
			}
		case ipv6MarkLookup, ipv6InvertedExactLookup:
			if r.Mask == 0 || r.Mark & ^r.Mask != 0 ||
				r.Kind == ipv6InvertedExactLookup && r.Mask != ipv6FullMask ||
				(r.Mark == 0) != (req.Bit&r.Mask == r.Mark) {
				return ipv6RPDB
			}
			// A full-width inverted selector for a different nonzero mark
			// necessarily shares the mask, but both inputs still take it.
			if r.Kind == ipv6MarkLookup && r.Mask&req.Bit != 0 {
				return ipv6RPDB
			}
		default:
			return ipv6RPDB
		}
	}
	if !local {
		return ipv6RPDB
	}
	return ipv6Admitted
}

// planIPv6 is pure: the caller supplies the clock and a coherent immutable-by-
// use snapshot. No output aliases a snapshot slice. Any refusal is a zero plan.
func planIPv6(req ipv6Request, s ipv6Snapshot, now time.Time, maxAge, margin time.Duration) (ipv6Plan, ipv6Reason) {
	if !req.OptIn {
		return ipv6Plan{}, ipv6NotOptedIn
	}
	if req.Profile == "" || req.Bit == 0 || req.Bit&(req.Bit-1) != 0 ||
		req.Table == 0 || req.Table >= 252 && req.Table <= 255 || req.Priority == 0 ||
		!ipv6PublicAddress(req.Destination) ||
		req.Source != (netip.Addr{}) && !ipv6PublicAddress(req.Source) ||
		now.IsZero() || margin <= 0 || maxAge <= margin {
		return ipv6Plan{}, ipv6BadRequest
	}
	if s.Complete != ipv6Yes || s.For != req {
		return ipv6Plan{}, ipv6Incomplete
	}
	deadline := s.ObservedAt.Add(maxAge - margin)
	if s.ObservedAt.IsZero() || now.Before(s.ObservedAt) || !now.Before(deadline) {
		return ipv6Plan{}, ipv6Stale
	}
	if s.ProtectedProfile != req.Profile || s.LegacyReactiveM1 != ipv6No {
		return ipv6Plan{}, ipv6Placement
	}
	if s.CleanOwnership != ipv6Yes || s.Namespace == "" || s.Link == "" {
		return ipv6Plan{}, ipv6Ownership
	}
	if s.IfIndex == 0 || s.Up != ipv6Yes || s.Carrier != ipv6Yes || s.Standalone != ipv6Yes {
		return ipv6Plan{}, ipv6Topology
	}
	if s.ReservationsKnown != ipv6Yes || req.Bit&(s.M1Mask|s.ExternalMask) != 0 {
		return ipv6Plan{}, ipv6Reservation
	}
	if s.MarkPathKnown != ipv6Yes {
		return ipv6Plan{}, ipv6MarkPath
	}
	for _, e := range s.MarkEffects {
		if e.TouchesProfile != ipv6Yes && e.TouchesProfile != ipv6No {
			return ipv6Plan{}, ipv6MarkPath
		}
		switch e.Kind {
		case ipv6MarkPreserve:
			if e.Value != 0 {
				return ipv6Plan{}, ipv6MarkPath
			}
		case ipv6MarkReplace, ipv6MarkFullCopy:
			if e.TouchesProfile != ipv6No || e.Value == 0 || e.Value & ^s.ExternalMask != 0 {
				return ipv6Plan{}, ipv6MarkPath
			}
		default: // No OR, even if a particular sample of its output looked safe.
			return ipv6Plan{}, ipv6MarkPath
		}
	}
	for _, table := range s.OccupiedTables4 {
		if table == 0 {
			return ipv6Plan{}, ipv6Incomplete
		}
		if table == req.Table {
			return ipv6Plan{}, ipv6TableBusy
		}
	}
	if why := ipv6RulesNeutral(s.Rules4, req, false); why != ipv6Admitted {
		return ipv6Plan{}, why
	}
	if why := ipv6RulesNeutral(s.Rules6, req, true); why != ipv6Admitted {
		return ipv6Plan{}, why
	}

	var uplink, gatewayProof ipv6RouteFact
	for _, r := range s.Routes6 {
		if !ipv6UnderstoodRoute(r) {
			return ipv6Plan{}, ipv6RouteEvidence
		}
		if r.Table == req.Table {
			return ipv6Plan{}, ipv6TableBusy
		}
		if (r.Prefix.Bits() != 0 || r.Table == ipv6LocalTable || r.Kind == ipv6LocalRoute) &&
			r.Prefix.Contains(req.Destination) {
			return ipv6Plan{}, ipv6Target
		}
		if r.Table == ipv6MainTable && r.Prefix.Bits() == 0 {
			if uplink.Kind != ipv6RouteUnknown || r.Kind != ipv6GatewayRoute || r.IfIndex != s.IfIndex {
				return ipv6Plan{}, ipv6Topology
			}
			uplink = r
		}
	}
	if uplink.Kind == ipv6RouteUnknown || uplink.Gateway == req.Destination {
		return ipv6Plan{}, ipv6Topology
	}
	for _, r := range s.Routes6 {
		if r.Prefix.Bits() == 0 || !r.Prefix.Contains(uplink.Gateway) {
			continue
		}
		if r.Kind == ipv6LocalRoute || r.Table == ipv6LocalTable {
			return ipv6Plan{}, ipv6Topology
		}
		if r.Table == ipv6MainTable {
			if gatewayProof.Kind != ipv6RouteUnknown || r.Kind != ipv6DeviceRoute || r.IfIndex != s.IfIndex {
				return ipv6Plan{}, ipv6Topology
			}
			gatewayProof = r
		}
	}
	if gatewayProof.Kind == ipv6RouteUnknown {
		return ipv6Plan{}, ipv6Topology
	}
	deadline = ipv6LifetimeDeadline(uplink.Lifetime, margin, deadline)
	deadline = ipv6LifetimeDeadline(gatewayProof.Lifetime, margin, deadline)
	if !now.Before(deadline) {
		return ipv6Plan{}, ipv6LifetimeShort
	}

	sourceWanted := req.Source
	if uplink.PreferredSource.IsValid() {
		if sourceWanted.IsValid() && sourceWanted != uplink.PreferredSource {
			return ipv6Plan{}, ipv6Source
		}
		sourceWanted = uplink.PreferredSource
	}
	var source netip.Addr
	var sourceShort bool
	seenAddresses := make(map[netip.Addr]bool, len(s.Addresses))
	for _, a := range s.Addresses {
		if !a.IP.Is6() || a.IP.Is4In6() || a.IP.Zone() != "" || seenAddresses[a.IP] ||
			a.Preferred != ipv6Yes && a.Preferred != ipv6No ||
			!ipv6KnownLifetime(a.Preference) || !ipv6KnownLifetime(a.Valid) {
			return ipv6Plan{}, ipv6Incomplete
		}
		seenAddresses[a.IP] = true
		if a.IP == req.Destination {
			return ipv6Plan{}, ipv6Target
		}
		if a.IP == uplink.Gateway {
			return ipv6Plan{}, ipv6Topology
		}
		if a.Preferred != ipv6Yes || !ipv6PublicAddress(a.IP) || sourceWanted.IsValid() && a.IP != sourceWanted {
			continue
		}
		if a.Preference.Kind == ipv6Finite && !now.Before(a.Preference.Until) ||
			a.Valid.Kind == ipv6Finite && !now.Before(a.Valid.Until) {
			sourceShort = true
			continue
		}
		if source.IsValid() {
			return ipv6Plan{}, ipv6Source
		}
		source = a.IP
		deadline = ipv6LifetimeDeadline(a.Preference, margin, deadline)
		deadline = ipv6LifetimeDeadline(a.Valid, margin, deadline)
	}
	if !source.IsValid() && !sourceShort {
		return ipv6Plan{}, ipv6Source
	}
	if !source.IsValid() || !now.Before(deadline) {
		return ipv6Plan{}, ipv6LifetimeShort
	}

	host := netip.PrefixFrom(req.Destination, 128)
	return ipv6Plan{
		Profile: req.Profile, Namespace: s.Namespace, Link: s.Link,
		Route:     ipv6RouteIntent{Table: req.Table, Prefix: host, IfIndex: s.IfIndex, Gateway: uplink.Gateway, Source: source, OnLink: true},
		Rule:      ipv6RuleIntent{Table: req.Table, Priority: req.Priority, Destination: host, Mark: req.Bit, Mask: ipv6FullMask, LocalOutputOnly: true},
		UseBefore: deadline,
	}, ipv6Admitted
}
