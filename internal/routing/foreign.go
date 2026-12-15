package routing

import (
	"fmt"
	"strings"

	"github.com/dkartachov/byway/internal/config"
)

// ForeignScope carries the routing resources and issued marks relevant to a
// strict foreign-shape proof. Plan and CheckForeign use the same proof; the
// owner supplies every selected, staged and retained issued mark and both
// selection slots' priorities.
type ForeignScope struct {
	Marks      []uint32
	Priorities []uint32
	Tables     []uint32
}

func normalizeScope(p config.DirectPolicy, scope ForeignScope) ForeignScope {
	out := ForeignScope{Marks: append([]uint32(nil), scope.Marks...),
		Priorities: append([]uint32(nil), scope.Priorities...),
		Tables:     append([]uint32(nil), scope.Tables...)}
	out.Marks = append(out.Marks, p.Mark)
	out.Priorities = append(out.Priorities, p.Priorities[:]...)
	out.Tables = append(out.Tables, p.Table)
	for _, split := range p.Split {
		out.Tables = append(out.Tables, split.Table)
	}
	return out
}

type parsedPredicate struct {
	mark, mask   uint32
	protoPresent bool
	proto        string
}

type lookupRule struct {
	priority, table uint32
}
type maskedRule struct {
	idx             int
	priority, table uint32
	pred            parsedPredicate
}

type parsedFamily struct {
	local, main           bool
	suppress, tunnel, aux *lookupRule
	pos, neg              *maskedRule
}

type foreignProof struct {
	unreachable      [2]map[int]bool
	tunnelTable      [2]uint32
	blockingEmptyAux bool
}

// shapeError keeps family attribution alongside the actionable strict-shape
// reason so planners can surface it without parsing error text.
type shapeError struct {
	family, reason string
}

func (e *shapeError) Error() string { return e.reason }

func shapeFailure(family, format string, args ...any) error {
	return &shapeError{family: family, reason: fmt.Sprintf(format, args...)}
}

func familyLabel(i int) string { return []string{"IPv4", "IPv6"}[i] }
func familyID(i int) string    { return []string{"ipv4", "ipv6"}[i] }

func parseProtocol(r row) (bool, string, error) {
	v, ok := r["protocol"]
	if !ok || v == nil {
		return false, "", nil
	}
	if n, ok := number(v); ok {
		return true, fmt.Sprintf("%d", n), nil
	}
	if s, ok := v.(string); ok && s != "" {
		return true, s, nil
	}
	return false, "", fmt.Errorf("unsupported foreign desktop protocol")
}

func parseDesktopPredicate(r row) (parsedPredicate, error) {
	var p parsedPredicate
	if text(r, "iif") != "lo" {
		return p, fmt.Errorf("unsupported foreign desktop predicate requires the loopback input selector")
	}
	if hasKey(r, "not") {
		return p, fmt.Errorf("unsupported foreign desktop predicate must be non-inverted")
	}
	mark, mask, ok := markMatch(r)
	if !ok || r["fwmask"] == nil && (hasKey(r, "fwmask") || !strings.Contains(text(r, "fwmark"), "/")) {
		return p, fmt.Errorf("unsupported foreign desktop predicate requires an explicit mark and mask")
	}
	if mask == 0 {
		return p, fmt.Errorf("unsupported foreign desktop predicate mask is zero")
	}
	if mark == 0 || mark&mask == 0 {
		return p, fmt.Errorf("unsupported foreign desktop predicate is zero or matches zero")
	}
	if mark&^mask != 0 {
		return p, fmt.Errorf("unsupported foreign desktop predicate has bits outside its mask")
	}
	protoPresent, proto, err := parseProtocol(r)
	if err != nil {
		return p, err
	}
	return parsedPredicate{mark: mark, mask: mask, protoPresent: protoPresent, proto: proto}, nil
}

func parseForeignFamily(p config.DirectPolicy, rules []row) (*parsedFamily, error) {
	f := &parsedFamily{}
	priorities := make(map[uint32]bool)
	for idx, r := range rules {
		pr, ok := number(r["priority"])
		if !ok {
			return nil, fmt.Errorf("unsupported foreign rule: invalid priority")
		}
		if priorities[pr] {
			return nil, fmt.Errorf("unsupported foreign duplicate routing priority %d", pr)
		}
		priorities[pr] = true
		if text(r, "src") != "all" {
			return nil, fmt.Errorf("unsupported foreign rule: non-all source")
		}
		t, tok := tableID(r["table"])
		if _, present := r["table"]; present && r["table"] != nil && !tok {
			return nil, fmt.Errorf("unsupported foreign rule: invalid routing table")
		}
		if tok && hasOnly(r, "priority src table protocol") {
			switch {
			case pr == 0 && t == 255:
				f.local = true
				continue
			case pr == 32766 && t == 254:
				f.main = true
				continue
			case pr == 32767 && t == 253:
				continue
			}
		}
		if pr <= p.Priorities[2] || pr >= 32766 {
			return nil, fmt.Errorf("unsupported foreign priority")
		}
		if hasKey(r, "suppress_prefixlength") || hasKey(r, "suppress_prefixlen") {
			n, ok := number(r["suppress_prefixlength"])
			if !ok || n != 0 || !tok || t != 254 || !hasOnly(r, "priority src table protocol suppress_prefixlength") {
				return nil, fmt.Errorf("unsupported foreign forwarding rule: invalid suppression")
			}
			if f.suppress != nil {
				return nil, fmt.Errorf("unsupported foreign forwarding pair: duplicate suppression")
			}
			f.suppress = &lookupRule{priority: pr, table: t}
			continue
		}
		if hasKey(r, "action") || hasKey(r, "type") {
			if text(r, "action") != "unreachable" ||
				!hasOnly(r, "priority src fwmark fwmask iif action protocol not") {
				return nil, fmt.Errorf("unsupported foreign forwarding rule denial")
			}
			pred, err := parseDesktopPredicate(r)
			if err != nil {
				return nil, fmt.Errorf("unsupported foreign desktop denial: %w", err)
			}
			if f.neg != nil {
				return nil, fmt.Errorf("unsupported foreign duplicate desktop denial")
			}
			f.neg = &maskedRule{idx: idx, priority: pr, pred: pred}
			continue
		}
		if hasKey(r, "iif") || hasKey(r, "iif_inv") {
			if !hasOnly(r, "priority src fwmark fwmask iif table protocol not") || !tok || r["table"] == nil {
				return nil, fmt.Errorf("unsupported foreign desktop positive lookup shape")
			}
			pred, err := parseDesktopPredicate(r)
			if err != nil {
				return nil, fmt.Errorf("unsupported foreign desktop positive lookup: %w", err)
			}
			if f.pos != nil {
				return nil, fmt.Errorf("unsupported foreign duplicate desktop positive lookup")
			}
			f.pos = &maskedRule{idx: idx, priority: pr, table: t, pred: pred}
			continue
		}
		if hasKey(r, "fwmark") || hasKey(r, "fwmask") || hasKey(r, "not") {
			m, mask, mok := markMatch(r)
			if m != 0 && m != p.Mark && mok && mask == ^uint32(0) && tok && m == t && config.UsableTable(t) &&
				truth(r["not"]) && hasOnly(r, "priority src table protocol fwmark fwmask not") {
				if f.tunnel != nil {
					return nil, fmt.Errorf("unsupported foreign forwarding pair: duplicate tunnel lookup")
				}
				f.tunnel = &lookupRule{priority: pr, table: t}
				continue
			}
			return nil, fmt.Errorf("unsupported foreign forwarding rule: unreviewed masked mark predicate")
		}
		if tok && hasOnly(r, "priority src table") {
			if !config.UsableTable(t) {
				return nil, fmt.Errorf("unsupported foreign desktop auxiliary lookup uses a reserved table")
			}
			if f.aux != nil {
				return nil, fmt.Errorf("unsupported foreign duplicate desktop auxiliary lookup")
			}
			f.aux = &lookupRule{priority: pr, table: t}
			continue
		}
		return nil, fmt.Errorf("unsupported foreign forwarding rule")
	}
	return f, nil
}

func checkBlockingAuxFamily(i int, f *parsedFamily, scope ForeignScope) error {
	label, id := familyLabel(i), familyID(i)
	if f.suppress == nil || f.tunnel == nil {
		return shapeFailure(id, "unsupported foreign blocking auxiliary shape requires quick suppression and inverted tunnel lookup in %s", label)
	}
	if f.aux == nil {
		return shapeFailure(id, "unsupported foreign blocking auxiliary shape requires one plain wildcard lookup in %s", label)
	}
	if i == 0 {
		if f.tunnel.priority >= f.aux.priority {
			return shapeFailure(id, "unsupported foreign blocking priority ordering: IPv4 inverted tunnel lookup %d must precede auxiliary lookup %d", f.tunnel.priority, f.aux.priority)
		}
	} else if f.aux.priority >= f.suppress.priority {
		return shapeFailure(id, "unsupported foreign blocking priority ordering: IPv6 auxiliary lookup %d must precede quick suppression %d", f.aux.priority, f.suppress.priority)
	}
	first, role := f.suppress.priority, "quick suppression"
	if i == 1 {
		first, role = f.aux.priority, "auxiliary"
	}
	for _, pri := range scope.Priorities {
		if pri == 0 || pri >= first {
			return shapeFailure(id, "unsupported foreign blocking priority ordering: Byway slot priority %d must precede %s %s lookup %d", pri, label, role, first)
		}
	}
	return nil
}

func proveBlockingAuxTables(e Inventory, scope ForeignScope, proof foreignProof, parsed [2]*parsedFamily) error {
	table := parsed[0].aux.table
	if parsed[1].aux.table != table {
		return shapeFailure("", "unsupported foreign blocking auxiliary lookups must share one table (IPv4 %d, IPv6 %d)", table, parsed[1].aux.table)
	}
	if !config.UsableTable(table) {
		return shapeFailure("", "unsupported foreign blocking auxiliary lookup table %d is reserved", table)
	}
	for _, owned := range scope.Tables {
		if table == owned {
			return shapeFailure("", "unsupported foreign blocking auxiliary lookup table %d overlaps a declared routing table", table)
		}
	}
	for i, tunnel := range proof.tunnelTable {
		if tunnel != 0 && table == tunnel {
			return shapeFailure(familyID(i), "unsupported foreign blocking auxiliary lookup table %d overlaps the %s tunnel lookup table", table, familyLabel(i))
		}
	}
	for i := range e.Families {
		if e.Families[i].Routes == nil {
			return shapeFailure(familyID(i), "unsupported foreign blocking auxiliary lookup table %d emptiness is unverified in %s", table, familyLabel(i))
		}
		for _, rt := range e.Families[i].Routes {
			t, ok := routeTable(rt)
			if !ok {
				return shapeFailure(familyID(i), "invalid routing table evidence in %s", familyLabel(i))
			}
			if t == table {
				return shapeFailure(familyID(i), "unsupported foreign blocking auxiliary lookup table %d is populated in %s", table, familyLabel(i))
			}
		}
	}
	return nil
}

func proveForeignRules(p config.DirectPolicy, e Inventory, scope ForeignScope) (foreignProof, error) {
	scope = normalizeScope(p, scope)
	var proof foreignProof
	var parsed [2]*parsedFamily
	for i := range e.Families {
		f, err := parseForeignFamily(p, e.Families[i].Rules)
		if err != nil {
			return proof, err
		}
		parsed[i] = f
	}
	masked := parsed[0].pos != nil || parsed[0].neg != nil || parsed[1].pos != nil || parsed[1].neg != nil
	blockingAux := !masked && p.BlockUnavailable && (parsed[0].aux != nil || parsed[1].aux != nil)
	desktop := false
	if !blockingAux {
		for i := range parsed {
			if parsed[i].pos != nil || parsed[i].neg != nil || parsed[i].aux != nil {
				desktop = true
			}
		}
	}
	for i, f := range parsed {
		if !f.local || !f.main {
			if blockingAux {
				return proof, shapeFailure(familyID(i), "unsupported foreign blocking shape requires stock local/main lookup in %s", familyLabel(i))
			}
			return proof, fmt.Errorf("unsupported foreign forwarding pair: stock local/main lookup missing or ambiguous")
		}
		if (f.suppress == nil) != (f.tunnel == nil) {
			if blockingAux {
				return proof, shapeFailure(familyID(i), "unsupported foreign blocking auxiliary shape requires a complete quick suppression/inverted tunnel lookup pair in %s", familyLabel(i))
			}
			return proof, fmt.Errorf("unsupported foreign forwarding pair: incomplete quick suppression/tunnel")
		}
		if f.suppress != nil && f.tunnel != nil && f.suppress.priority >= f.tunnel.priority {
			if blockingAux {
				return proof, shapeFailure(familyID(i), "unsupported foreign blocking priority ordering: %s quick suppression %d must precede inverted tunnel lookup %d", familyLabel(i), f.suppress.priority, f.tunnel.priority)
			}
			return proof, fmt.Errorf("unsupported foreign forwarding pair: quick suppression must precede tunnel lookup")
		}
		if f.tunnel != nil {
			proof.tunnelTable[i] = f.tunnel.table
		}
		if blockingAux {
			if err := checkBlockingAuxFamily(i, f, scope); err != nil {
				return proof, err
			}
			continue
		}
		if desktop {
			if f.suppress == nil || f.tunnel == nil {
				return proof, fmt.Errorf("unsupported foreign desktop shape requires quick suppression and tunnel lookup")
			}
			for _, pri := range scope.Priorities {
				if pri == 0 || pri >= f.suppress.priority {
					return proof, fmt.Errorf("unsupported foreign desktop priority ordering: selected slot priority %d is not earlier than quick suppression %d", pri, f.suppress.priority)
				}
			}
			if i == 0 {
				if f.pos == nil || f.neg == nil {
					return proof, fmt.Errorf("unsupported foreign desktop shape requires an IPv4 positive/unreachable pair")
				}
				if f.neg.priority != f.pos.priority+1 {
					return proof, fmt.Errorf("unsupported foreign desktop denial must be adjacent to its positive lookup")
				}
				if f.pos.priority <= f.tunnel.priority {
					return proof, fmt.Errorf("unsupported foreign desktop priority ordering: positive lookup must follow inverted tunnel lookup")
				}
				if f.aux == nil {
					return proof, fmt.Errorf("unsupported foreign desktop shape requires an IPv4 wildcard auxiliary lookup")
				}
				if f.aux.priority <= f.neg.priority {
					return proof, fmt.Errorf("unsupported foreign desktop priority ordering: IPv4 auxiliary lookup must follow the denial pair")
				}
			} else {
				if f.pos != nil || f.neg != nil {
					return proof, fmt.Errorf("unsupported foreign desktop denial pair is IPv4-only")
				}
				if f.aux == nil {
					return proof, fmt.Errorf("unsupported foreign desktop shape requires an IPv6 wildcard auxiliary lookup")
				}
				if f.aux.priority <= f.tunnel.priority {
					return proof, fmt.Errorf("unsupported foreign desktop priority ordering: IPv6 auxiliary lookup must follow inverted tunnel lookup")
				}
			}
		}
	}
	if blockingAux {
		if err := proveBlockingAuxTables(e, scope, proof, parsed); err != nil {
			return proof, err
		}
		proof.blockingEmptyAux = true
		return proof, nil
	}
	if !desktop {
		return proof, nil
	}
	pos, neg := parsed[0].pos, parsed[0].neg
	if pos.pred != neg.pred {
		return proof, fmt.Errorf("unsupported foreign desktop positive lookup and denial predicates differ")
	}
	for _, m := range scope.Marks {
		if m&pos.pred.mask == pos.pred.mark {
			return proof, fmt.Errorf("unsupported foreign desktop predicate overlaps routed mark %#x", m)
		}
	}
	routes := e.Families
	lookup := [2]map[uint32]string{{}, {}}
	addTable := func(family int, table uint32, role string) error {
		if !config.UsableTable(table) {
			return fmt.Errorf("unsupported foreign desktop %s table %d is reserved", role, table)
		}
		for _, owned := range scope.Tables {
			if table == owned {
				return fmt.Errorf("unsupported foreign desktop %s table %d overlaps a declared routing table", role, table)
			}
		}
		if table == proof.tunnelTable[family] {
			return fmt.Errorf("unsupported foreign desktop %s table %d overlaps the tunnel lookup table", role, table)
		}
		if prev, exists := lookup[family][table]; exists {
			return fmt.Errorf("unsupported foreign desktop %s table %d overlaps the %s table", role, table, prev)
		}
		lookup[family][table] = role
		return nil
	}
	if err := addTable(0, pos.table, "positive lookup"); err != nil {
		return proof, err
	}
	if err := addTable(0, parsed[0].aux.table, "auxiliary lookup"); err != nil {
		return proof, err
	}
	if err := addTable(1, parsed[1].aux.table, "auxiliary lookup"); err != nil {
		return proof, err
	}
	if parsed[1].aux.table == pos.table {
		return proof, fmt.Errorf("unsupported foreign desktop auxiliary table %d overlaps the positive lookup table", parsed[1].aux.table)
	}
	for i := range routes {
		if routes[i].Routes == nil {
			return proof, fmt.Errorf("unsupported foreign desktop lookup table emptiness is unverified")
		}
		for _, rt := range routes[i].Routes {
			t, ok := routeTable(rt)
			if !ok {
				return proof, fmt.Errorf("invalid routing table evidence")
			}
			if role, exists := lookup[i][t]; exists {
				return proof, fmt.Errorf("unsupported foreign desktop %s table %d is populated", role, t)
			}
		}
	}
	proof.unreachable[0] = map[int]bool{neg.idx: true}
	return proof, nil
}
