package launcher

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"

	"github.com/dkartachov/byway/internal/config"
	"github.com/dkartachov/byway/internal/routing"
	"golang.org/x/sys/unix"
)

func (o *owner) selection(name string) (config.Selection, bool) {
	for _, sel := range o.g.Selections {
		if sel.Name == name {
			return sel, true
		}
	}
	return config.Selection{}, false
}

func guestSnapshot(g config.GuestProfile) string {
	accept := make([]map[string]string, len(g.Selections))
	for i, s := range g.Selections {
		accept[i] = s.Policy.Accept
	}
	authority := []any{g, accept}
	if g.V3 {
		authority = append(authority, 3, g.PreserveGroups, g.Desktop)
	}
	h := sha256.Sum256([]byte(marshalReport(authority)))
	return hex.EncodeToString(h[:])
}

func launchAuthority(g config.GuestProfile) string {
	// The separate launch digest also includes inline v1 acceptance, which
	// wasn't part of the legacy named-selection snapshot serialization.
	h := sha256.Sum256([]byte(marshalReport([]any{guestSnapshot(g), g.Policy.Accept})))
	return hex.EncodeToString(h[:])
}

func checkLaunchAuthority(want string) error {
	g, err := config.LoadGuest()
	if err != nil {
		return err
	}
	if launchAuthority(g) != want {
		return fmt.Errorf("guest launch profile changed; refusing admission")
	}
	return nil
}

func validateSnapshot(r issuanceRecord, g config.GuestProfile) error {
	if r.Version != 3 || g.Initial == "" || r.InitialMark != g.Policy.Mark ||
		r.Snapshot != guestSnapshot(g) || r.UID != g.UID || r.GID != g.GID ||
		r.Boot == "" || r.NetworkNamespace == "" || !r.validHistory() {
		return fmt.Errorf("guest snapshot or issuance history mismatch")
	}
	for _, mark := range r.Issued {
		if !slices.ContainsFunc(g.Selections, func(s config.Selection) bool { return s.Policy.Mark == mark }) {
			return fmt.Errorf("unknown issued selection mark")
		}
	}
	for _, gen := range []*routeGeneration{&r.routeGeneration, r.Other} {
		if gen == nil {
			continue
		}
		if !slices.ContainsFunc(g.Selections, func(s config.Selection) bool {
			p := gen.Policy
			p.Accept = gen.Acceptance
			return gen.Selection == s.Name && gen.Slot == s.Slot && reflect.DeepEqual(p, s.Policy)
		}) {
			return fmt.Errorf("checkpoint selection mismatch")
		}
	}
	return nil
}

func verifySwitchCheckpoint(previous, next issuanceRecord) error {
	fail := func() error {
		return fmt.Errorf("unwitnessed switch checkpoint transition %q -> %q", previous.Phase, next.Phase)
	}
	if previous.Revision == 0 {
		if next.Phase != "preparing" || next.Other != nil || len(next.Issued) != 1 || next.Policy.Mark != next.InitialMark {
			return fail()
		}
		return nil
	}
	if next.Boot != previous.Boot || next.NetworkNamespace != previous.NetworkNamespace ||
		len(next.Issued) < len(previous.Issued) ||
		!slices.Equal(previous.Issued, next.Issued[:len(previous.Issued)]) {
		return fail()
	}
	primary := next.Policy.Mark == previous.Policy.Mark
	other := next.Other != nil && previous.Other != nil && next.Other.Policy.Mark == previous.Other.Policy.Mark
	reserving := next.Phase == "switch-staging" && previous.Phase == "active"
	if reserving {
		if !primary || next.Other == nil || len(next.Issued) != len(previous.Issued)+1 ||
			next.Issued[len(next.Issued)-1] != next.Other.Policy.Mark ||
			len(next.Other.Installed) != 0 || len(next.Other.Leases) != 0 {
			return fail()
		}
	} else if len(next.Issued) != len(previous.Issued) {
		return fail()
	}
	if previous.Other != nil || next.Other != nil {
		if next.MapID != previous.MapID || next.ProgID != previous.ProgID ||
			next.LinkID != previous.LinkID || next.CgroupDev != previous.CgroupDev ||
			next.CgroupInode != previous.CgroupInode || next.PinsDev != previous.PinsDev ||
			next.PinsInode != previous.PinsInode {
			return fail()
		}
	}
	switch next.Phase {
	case "guarded-updating":
		if next.Other != nil || previous.Other != nil || !primary ||
			len(next.Issued) != len(previous.Issued) || !next.Policy.BlockUnavailable ||
			!validGuardedUpdate(next.routeGeneration) {
			return fail()
		}
		if previous.Phase != "active" && previous.Phase != "guarded-updating" {
			return fail()
		}
		// Initial staging may be partial, but a refresh cannot forget an
		// acknowledged guard, even temporarily. Only forwarding may shrink.
		for _, old := range previous.Installed {
			if old.Kind != "route" && !slices.ContainsFunc(next.Installed, func(r routing.RouteObject) bool {
				return sameRouteObject(old, r)
			}) {
				return fail()
			}
		}
	case "switch-staging":
		if !reserving && (previous.Phase != next.Phase || !primary || !other) {
			return fail()
		}
	case "switch-prepared":
		if previous.Phase != "switch-staging" || !primary || !other ||
			!preparedGeneration(next.routeGeneration) || !preparedGeneration(*next.Other) {
			return fail()
		}
	case "switch-retiring":
		swap := previous.Phase == "switch-prepared" && next.Other != nil && previous.Other != nil &&
			next.Policy.Mark == previous.Other.Policy.Mark && next.Other.Policy.Mark == previous.Policy.Mark
		switch previous.Phase {
		case "switch-staging", "switch-prepared", "switch-retiring":
			if !(primary && other || swap) {
				return fail()
			}
		default:
			return fail()
		}
	case "active", "preparing", "retiring", "retired":
		if !primary || next.Other != nil || (previous.Other != nil &&
			(previous.Phase != "switch-retiring" || next.Phase != "active" || len(previous.Other.Installed) != 0)) {
			return fail()
		}
		if next.Phase == "active" && previous.Phase == "guarded-updating" &&
			(len(next.Desired) == 0 || !completeGeneration(next.routeGeneration)) {
			return fail()
		}
	default:
		return fail()
	}
	return nil
}

func (o *owner) planGeneration(g routeGeneration, e routing.Inventory) routing.Report {
	scope := o.foreignScope()
	name := g.Selection
	if name == "" {
		name = "guest"
	}
	p := routing.PlanScoped(name, g.Policy, e, scope)
	if routing.CheckForeignScoped(g.Policy, e, scope) != nil {
		p.Decision = "refuse"
	}
	return p
}

// foreignScope collects every selected slot's priorities/tables and every
// selected, staged and retained issued mark before proving a foreign shape.
func (o *owner) foreignScope() (scope routing.ForeignScope) {
	seenMarks := make(map[uint32]bool)
	seenPriorities := make(map[uint32]bool)
	seenTables := make(map[uint32]bool)
	addMark := func(mark uint32) {
		if mark != 0 && !seenMarks[mark] {
			seenMarks[mark] = true
			scope.Marks = append(scope.Marks, mark)
		}
	}
	addTable := func(table uint32) {
		if table != 0 && !seenTables[table] {
			seenTables[table] = true
			scope.Tables = append(scope.Tables, table)
		}
	}
	addPolicy := func(p config.DirectPolicy) {
		addMark(p.Mark)
		addTable(p.Table)
		for _, pri := range p.Priorities {
			if pri != 0 && !seenPriorities[pri] {
				seenPriorities[pri] = true
				scope.Priorities = append(scope.Priorities, pri)
			}
		}
		for _, split := range p.Split {
			addTable(split.Table)
		}
	}
	addPolicy(o.g.Policy)
	for _, sel := range o.g.Selections {
		addPolicy(sel.Policy)
	}
	addPolicy(o.ledger.Policy)
	addMark(o.ledger.InitialMark)
	for _, mark := range o.ledger.Issued {
		addMark(mark)
	}
	if o.ledger.Other != nil {
		addPolicy(o.ledger.Other.Policy)
	}
	for mark := range o.history {
		addMark(mark)
	}
	return scope
}

func generationObjects(g routeGeneration, seen []routing.RouteObject) []routing.RouteObject {
	out := make([]routing.RouteObject, 0, len(g.Installed))
	for _, r := range seen {
		if r.Table == g.Policy.Table || r.Kind == "exception" && r.Mark == g.Policy.Mark {
			out = append(out, r)
		}
	}
	return out
}

func usableGeneration(g routeGeneration, v observation) bool {
	return len(g.Leases) != 0 && len(v.seen) == len(g.Installed) &&
		v.generation == g.Generation && v.uplinkEpoch == g.UplinkEpoch &&
		v.report.Decision == "propose" && validDeadline(v.deadline)
}

func preparedGeneration(g routeGeneration) bool {
	return len(g.Leases) != 0 && completeGeneration(g)
}

func verifyDeadlines(ls []routeLease, until uint64) error {
	for _, l := range ls {
		if got, err := l.deadline(); err != nil || got != until {
			return fmt.Errorf("unexpected slot lease deadline: %v", err)
		}
	}
	return nil
}

// Renew only from the bounded observation, not from operation completion.
// The witness retains both old and pending caps across worker death.
func (o *owner) renewSwitch(ctx context.Context, g routeGeneration, v observation, ls []routeLease, until *uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !usableGeneration(g, v) {
		return errSuperseded
	}
	if err := verifyDeadlines(ls, *until); err != nil {
		return err
	}
	if w, err := o.witness(witnessPacket{Kind: "renew", Slot: g.Slot, Epoch: v.epoch, Cap: v.deadline}); err != nil {
		if w.Kind == "stale" {
			return errSuperseded
		}
		return err
	}
	for _, l := range ls {
		if !validDeadline(v.deadline) {
			if err := o.closeSlot(g, ls, until); err != nil {
				return err
			}
			return errSuperseded
		}
		if err := l.update(v.deadline); err != nil {
			return errors.Join(err, o.closeSlot(g, ls, until))
		}
	}
	w, err := o.witness(witnessPacket{Kind: "renewed", Slot: g.Slot, Cap: v.deadline})
	*until = v.deadline
	if err != nil {
		return err
	}
	if w.Epoch != v.epoch || !validDeadline(v.deadline) {
		return errSuperseded
	}
	return nil
}

func (o *owner) closeSlot(g routeGeneration, ls []routeLease, until *uint64) error {
	for _, l := range ls {
		if err := l.update(0); err != nil {
			return err
		}
	}
	*until = 0
	_, err := o.witness(witnessPacket{Kind: "closed", Slot: g.Slot})
	return err
}

func (o *owner) setSwitchReport(v observation) {
	p := v.report
	p.Decision, p.Authority, p.Ownership, p.Resources.State = "verified", "owner", "verified", "owned"
	o.current, o.epoch, o.uplinkEpoch = p, v.epoch, v.uplinkEpoch
}

func (o *owner) refreshSwitch(ctx context.Context) error {
	v, err := o.observe()
	if err != nil {
		return err
	}
	if !usableGeneration(o.ledger.routeGeneration, v) || v.uplinkEpoch != o.uplinkEpoch {
		return errSuperseded
	}
	if err = o.renewSwitch(ctx, o.ledger.routeGeneration, v, o.leases, &o.until); err != nil {
		return err
	}
	o.setSwitchReport(v)
	return nil
}

var errCleanupBusy = errors.New("retiring lease pin temporarily busy")

// Withdraw all direct lookups before touching any exception, then withdraw
// the routes before removing their pins. Never mutate from stale provenance.
func (o *owner) retireOther(ctx context.Context) error {
	g := o.ledger.Other
	if g == nil || o.ledger.Phase != "switch-retiring" {
		return fmt.Errorf("no witnessed retiring slot")
	}
	if err := o.verifyProtection(); err != nil {
		return err
	}
	if err := o.closeSlot(*g, o.otherLeases, &o.otherUntil); err != nil {
		return err
	}
	if err := o.refreshSwitch(ctx); err != nil {
		return err
	}
	_, seen, err := o.evidence()
	if err != nil {
		return err
	}
	g.Installed = generationObjects(*g, seen)
	for _, kind := range []string{"selector", "exception", "throw", "route", "unreachable"} {
		for i := 0; i < len(g.Installed); {
			r := g.Installed[i]
			if r.Kind != kind {
				i++
				continue
			}
			if err = o.refreshSwitch(ctx); err != nil {
				return err
			}
			if err = o.record("switch-retiring", "remove verified "+kind); err != nil {
				return err
			}
			proof := observation{epoch: o.epoch, deadline: o.until}
			if err = o.mutate(r, false, -1, &proof); err != nil {
				if err == errSuperseded {
					return err
				}
				return routing.ObjectError("delete", r, err)
			}
			g.Installed = slices.Delete(g.Installed, i, i+1)
			if err = o.record("switch-retiring", "acknowledged removal"); err != nil {
				return err
			}
		}
	}
	if err = o.refreshSwitch(ctx); err != nil {
		return err
	}
	if len(o.otherLeases) != 0 && o.ledger.Intent != "remove verified retiring lease pins" {
		if err = o.record("switch-retiring", "remove verified retiring lease pins"); err != nil {
			return err
		}
	}
	removed := false
	for len(o.otherLeases) != 0 {
		i := len(o.otherLeases) - 1
		l := o.otherLeases[i]
		if err = l.verify(); err != nil {
			return err
		}
		if err = os.Remove(l.path("prog")); err != nil {
			if !removed && (errors.Is(err, unix.EBUSY) || errors.Is(err, unix.EROFS)) && l.verify() == nil {
				return errors.Join(errCleanupBusy, err)
			}
			return err
		}
		if err = os.Remove(l.path("map")); err != nil {
			return err
		}
		removed = true
		l.close()
		o.otherLeases = o.otherLeases[:i]
		g.Leases = g.Leases[:i]
	}
	if _, _, err = o.evidence(); err != nil {
		return err
	}
	o.ledger.Other = nil
	return o.record("active", "verified vacant retired slot")
}

func (o *owner) failSwitch(err error) error {
	o.uncertain, o.current = true, routing.Report{}
	revokeErr := o.revoke()
	_, _ = o.witness(witnessPacket{Kind: "poison"})
	return errors.Join(err, revokeErr)
}

func (o *owner) finishSwitch(ctx context.Context, published bool) error {
	if published {
		o.ledger.routeGeneration, *o.ledger.Other = *o.ledger.Other, o.ledger.routeGeneration
		o.leases, o.otherLeases = o.otherLeases, o.leases
		o.until, o.otherUntil = o.otherUntil, o.until
	}
	if err := o.verifyProtection(); err != nil {
		return o.failSwitch(err)
	}
	if err := o.record("switch-retiring", "classifier read back; withdraw inactive slot"); err != nil {
		return o.failSwitch(err)
	}
	return o.retryCleanup(ctx)
}

func (o *owner) retryCleanup(ctx context.Context) error {
	err := o.retireOther(ctx)
	if err == nil || errors.Is(err, errCleanupBusy) || err == errSuperseded {
		return err
	}
	return o.failSwitch(err)
}

func (o *owner) switchTo(ctx context.Context, name string) error {
	sel, ok := o.selection(name)
	if !ok || o.uncertain || o.ledger.Phase != "active" || o.ledger.Other != nil {
		return fmt.Errorf("selection unavailable or cleanup outstanding")
	}
	if sel.Slot == o.ledger.Slot || o.history[sel.Policy.Mark] || slices.Contains(o.ledger.Issued, sel.Policy.Mark) {
		return fmt.Errorf("selection needs a vacant slot and a never-issued mark")
	}
	if _, _, err := o.admission(); err != nil {
		return err
	}
	next := &routeGeneration{Selection: name, Slot: sel.Slot, Policy: sel.Policy, Acceptance: sel.Policy.Accept}
	old, candidate, err := o.observePair(o.ledger.routeGeneration, next)
	if err != nil {
		return err
	}
	if !usableGeneration(o.ledger.routeGeneration, old) || old.uplinkEpoch != o.uplinkEpoch ||
		candidate.report.Decision != "propose" || !validDeadline(candidate.deadline) {
		return fmt.Errorf("current or candidate policy is not verified")
	}
	next.Baseline, next.Generation = candidate.report, candidate.generation
	o.ledger.Issued = append(o.ledger.Issued, sel.Policy.Mark)
	o.ledger.Other = next
	if err = o.record("switch-staging", "reserve single-use mark before staging"); err != nil {
		return o.failSwitch(err)
	}
	barrier, err := o.witness(witnessPacket{Kind: "barrier"})
	if err != nil {
		return o.failSwitch(err)
	}
	next.UplinkEpoch = barrier.SlotUplinkEpoch[next.Slot]
	observe := func() (observation, error) {
		a, b, e := o.observePair(o.ledger.routeGeneration, next)
		if e != nil {
			return observation{}, e
		}
		if a.uplinkEpoch != o.uplinkEpoch {
			return observation{}, errSuperseded
		}
		if e = o.renewSwitch(ctx, o.ledger.routeGeneration, a, o.leases, &o.until); e != nil {
			return observation{}, e
		}
		o.setSwitchReport(a)
		if e = verifyDeadlines(o.otherLeases, o.otherUntil); e != nil {
			return observation{}, e
		}
		if b.uplinkEpoch != next.UplinkEpoch {
			// Old selection was verified and renewed, but do not finish
			// staging a candidate whose inputs changed then reverted.
			b.report.Decision = "refuse"
		}
		return b, nil
	}
	refuse := func(reason error) error {
		// A pending/ambiguous kernel transaction cannot safely be cleaned.
		// The witness checks for pending mutation at the retirement checkpoint.
		if _, e := observe(); e != nil {
			if e != errSuperseded {
				return o.failSwitch(errors.Join(reason, e))
			}
		}
		return errors.Join(reason, o.finishSwitch(ctx, false))
	}
	if err = o.stageGeneration(ctx, next, &o.otherLeases, candidate.report, "switch-staging", observe); err != nil {
		return refuse(err)
	}
	if !preparedGeneration(*next) {
		return o.failSwitch(fmt.Errorf("staged candidate incomplete"))
	}
	if err = o.record("switch-prepared", "both inventories prepared; before classifier publication"); err != nil {
		return o.failSwitch(err)
	}
	candidate, err = observe()
	if err != nil {
		return refuse(err)
	}
	if err = o.renewSwitch(ctx, *next, candidate, o.otherLeases, &o.otherUntil); err != nil {
		return refuse(err)
	}
	if err = o.verifyRecord(); err != nil {
		return o.failSwitch(err)
	}
	mark, err := o.classifier.mark()
	if err != nil || mark != o.ledger.Policy.Mark {
		return o.failSwitch(fmt.Errorf("unexpected prepublication classifier: %v", err))
	}
	if err = verifyDeadlines(o.leases, o.until); err != nil {
		return o.failSwitch(err)
	}
	if err = verifyDeadlines(o.otherLeases, o.otherUntil); err != nil {
		return o.failSwitch(err)
	}
	w, err := o.witness(witnessPacket{Kind: "barrier"})
	if err != nil {
		return o.failSwitch(err)
	}
	if ctx.Err() != nil || w.Epoch != candidate.epoch || !validDeadline(o.until) || !validDeadline(o.otherUntil) {
		return refuse(errSuperseded)
	}
	publishErr := o.classifier.publish(next.Policy.Mark)
	mark, err = o.classifier.mark()
	if err != nil {
		return o.failSwitch(err)
	}
	switch {
	case publishErr != nil && mark == o.ledger.Policy.Mark:
		return refuse(publishErr)
	case publishErr == nil && mark == next.Policy.Mark:
		o.uplinkEpoch = candidate.uplinkEpoch
		return o.finishSwitch(ctx, true)
	default:
		return o.failSwitch(fmt.Errorf("uncertain classifier publication: %v", publishErr))
	}
}

func adoptLeases(g routeGeneration, w witnessPacket, slots bool) ([]routeLease, uint64, error) {
	cap, pending := w.Cap, w.PendingCap
	if slots {
		cap, pending = w.SlotCap[g.Slot], w.SlotPendingCap[g.Slot]
	}
	var ls []routeLease
	var until uint64
	for _, id := range g.Leases {
		l, err := openLease(id)
		if err != nil {
			return ls, 0, err
		}
		ls = append(ls, l)
		d, err := l.deadline()
		if err != nil || d != 0 && d != cap && d != pending {
			return ls, 0, fmt.Errorf("route lease outside witnessed bound: %v", err)
		}
		until = d
	}
	return ls, until, nil
}

func (o *owner) validateRecovery(r issuanceRecord) error {
	if r.Version == 2 && o.g.Initial == "" && r.Phase == "active" && reflect.DeepEqual(r.Policy, o.g.Policy) {
		return nil
	}
	if err := validateSnapshot(r, o.g); err != nil {
		return err
	}
	if r.Phase == "guarded-updating" && r.Other == nil && r.Policy.BlockUnavailable && validGuardedUpdate(r.routeGeneration) ||
		r.Phase == "switch-prepared" && r.Other != nil && preparedGeneration(r.routeGeneration) && preparedGeneration(*r.Other) ||
		r.Phase == "switch-retiring" && r.Other != nil && validRetiring(*r.Other) ||
		r.Phase == "active" && r.Other == nil {
		return nil
	}
	return fmt.Errorf("no complete recoverable checkpoint")
}

func validRetiring(g routeGeneration) bool {
	// Each survivor must have been in the prepared desired generation.
	return len(g.Desired) != 0 && len(g.Leases) <= 2 && len(g.Installed) <= len(g.Desired) &&
		!slices.ContainsFunc(g.Installed, func(r routing.RouteObject) bool {
			r.Seen = nil
			return !slices.ContainsFunc(g.Desired, func(w routing.RouteObject) bool { return reflect.DeepEqual(r, w) })
		})
}

func (o *owner) recoverSwitch(ctx context.Context, w witnessPacket) error {
	mark, err := o.classifier.mark()
	if err != nil {
		return err
	}
	published, err := recoveredPublication(o.ledger, mark)
	if err != nil {
		return err
	}
	old, next, err := o.observePairMark(o.ledger.routeGeneration, o.ledger.Other, mark)
	if err != nil {
		return err
	}
	if o.ledger.Phase == "switch-prepared" &&
		(!usableGeneration(o.ledger.routeGeneration, old) || !usableGeneration(*o.ledger.Other, next)) {
		return fmt.Errorf("prepared generations no longer verified")
	}
	active := old
	if published {
		active = next
	}
	o.uplinkEpoch = active.uplinkEpoch
	// An expired witnessed cap is never extended without a fresh scan.
	// Close the selected maps before renewal if death interrupted a renewal.
	g, ls, until := o.ledger.routeGeneration, o.leases, &o.until
	if published {
		g, ls, until = *o.ledger.Other, o.otherLeases, &o.otherUntil
		if w.SlotCap[g.Slot] == 0 || w.SlotPendingCap[g.Slot] != 0 ||
			*until != w.SlotCap[g.Slot] || verifyDeadlines(ls, *until) != nil {
			return fmt.Errorf("published classifier without a completely witnessed candidate lease")
		}
	}
	if w.SlotPendingCap[g.Slot] != 0 {
		if err = o.closeSlot(g, ls, until); err != nil {
			return err
		}
	} else if err = verifyDeadlines(ls, *until); err != nil {
		return err
	}
	if err = o.renewSwitch(ctx, g, active, ls, until); err != nil {
		return err
	}
	if o.ledger.Phase == "switch-retiring" {
		err = o.retryCleanup(ctx)
	} else {
		err = o.finishSwitch(ctx, published)
	}
	if errors.Is(err, errCleanupBusy) || err == errSuperseded {
		return nil
	}
	return err
}

func recoveredPublication(r issuanceRecord, mark uint32) (bool, error) {
	switch {
	case r.Other == nil:
		return false, fmt.Errorf("checkpoint lacks second inventory")
	case mark == r.Policy.Mark:
		return false, nil
	case mark == r.Other.Policy.Mark && r.Phase == "switch-prepared":
		return true, nil
	default:
		return false, fmt.Errorf("live classifier does not match checkpoint")
	}
}
