package launcher

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"

	"github.com/dkartachov/byway/internal/routing"
)

func sameRouteObject(a, b routing.RouteObject) bool {
	a.Seen, b.Seen = nil, nil
	return reflect.DeepEqual(a, b)
}

func sameGuard(a, b routing.RouteObject) bool {
	a.Seen, b.Seen = nil, nil
	return a.Kind == b.Kind && a.Destination == b.Destination && a.Family == b.Family &&
		a.Table == b.Table && a.Priority == b.Priority && a.Mark == b.Mark &&
		a.Device == b.Device && a.Gateway == b.Gateway && a.IfIndex == b.IfIndex &&
		a.Lease == b.Lease && a.HopLimit == b.HopLimit
}

func leaseIdentityValid(id leaseIdentity) bool {
	if len(id.Name) != 34 || id.Name[:2] != "bw" || id.MapID == 0 || id.ProgID == 0 {
		return false
	}
	_, err := hex.DecodeString(id.Name[2:])
	return err == nil
}

// validGuardedUpdate validates an in-progress same-mark forwarding update.
// The complete protective set stays in Desired and is never removed from
// Installed; forwarding routes and leases are changed independently.
func validGuardedUpdate(g routeGeneration) bool {
	if !g.Policy.BlockUnavailable {
		return false
	}
	guards := routing.GuardObjects(g.Policy)
	if len(guards) == 0 {
		return false
	}
	desiredGuards := make([]bool, len(guards))
	var routes []routing.RouteObject
	for _, r := range g.Desired {
		matched := false
		for i, guard := range guards {
			if sameGuard(r, guard) {
				if desiredGuards[i] {
					return false
				}
				desiredGuards[i], matched = true, true
				break
			}
		}
		if matched {
			continue
		}
		if r.Kind != "route" || r.Table != g.Policy.Table || r.Family < 0 || r.Family > 1 || r.Lease == "" {
			return false
		}
		routes = append(routes, r)
	}
	for _, ok := range desiredGuards {
		if !ok {
			return false
		}
	}
	families := [2]bool{}
	leaseNames := make(map[string]bool)
	for _, r := range routes {
		if families[r.Family] || leaseNames[r.Lease] || r.Device != g.Policy.Interface || r.IfIndex == 0 || r.Gateway == "" {
			return false
		}
		families[r.Family], leaseNames[r.Lease] = true, true
	}
	if len(g.Leases) != len(routes) {
		return false
	}
	leaseByID := make(map[string]leaseIdentity)
	for i, id := range g.Leases {
		if !leaseIdentityValid(id) || leaseByID[id.Name].Name != "" || !leaseNames[id.Name] {
			return false
		}
		for j := 0; j < i; j++ {
			if g.Leases[j].MapID == id.MapID || g.Leases[j].ProgID == id.ProgID {
				return false
			}
		}
		leaseByID[id.Name] = id
	}
	for name := range leaseNames {
		if leaseByID[name].Name == "" {
			return false
		}
	}
	installedGuards := make([]bool, len(guards))
	installedRoutes := make(map[string]bool)
	for _, r := range g.Installed {
		matched := false
		for i, guard := range guards {
			if sameGuard(r, guard) {
				if installedGuards[i] {
					return false
				}
				installedGuards[i], matched = true, true
				break
			}
		}
		if matched {
			continue
		}
		if r.Kind != "route" || r.Lease == "" || installedRoutes[r.Lease] {
			return false
		}
		for _, want := range routes {
			if sameRouteObject(r, want) {
				installedRoutes[r.Lease], matched = true, true
				break
			}
		}
		if !matched {
			return false
		}
	}
	selectorInstalled := false
	for i, guard := range guards {
		if guard.Kind == "selector" && installedGuards[i] {
			selectorInstalled = true
		}
	}
	if selectorInstalled {
		for i, guard := range guards {
			if guard.Kind != "selector" && !installedGuards[i] {
				return false
			}
		}
	}
	return true
}

func guardListPresent(want []routing.RouteObject, got []routing.RouteObject) bool {
	if len(want) != len(got) {
		return false
	}
	used := make([]bool, len(got))
	for _, w := range want {
		found := false
		for i, g := range got {
			if !used[i] && sameGuard(w, g) {
				used[i], found = true, true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func guardedActiveMatches(g routeGeneration, v observation) bool {
	if !g.Policy.BlockUnavailable || len(g.Leases) == 0 {
		return false
	}
	want := routing.DesiredObjects(g.Policy, v.report)
	i := 0
	for k := range want {
		if want[k].Kind != "route" {
			continue
		}
		if i == len(g.Leases) || !leaseIdentityValid(g.Leases[i]) {
			return false
		}
		want[k].Lease = g.Leases[i].Name
		i++
	}
	if i != len(g.Leases) || len(g.Desired) != len(want) || len(g.Installed) != len(want) {
		return false
	}
	for k := range want {
		if !sameRouteObject(want[k], g.Desired[k]) {
			return false
		}
	}
	used := make([]bool, len(g.Installed))
	for _, w := range want {
		found := false
		for k, got := range g.Installed {
			if !used[k] && sameRouteObject(w, got) {
				used[k], found = true, true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func guardedOnlyMatches(g routeGeneration) bool {
	if !g.Policy.BlockUnavailable || len(g.Leases) != 0 {
		return false
	}
	guards := routing.GuardObjects(g.Policy)
	return guardListPresent(guards, g.Desired) && guardListPresent(guards, g.Installed)
}

func (o *owner) clearGuardedForwarding() error {
	for i := 0; i < len(o.ledger.Installed); {
		r := o.ledger.Installed[i]
		if r.Kind != "route" {
			i++
			continue
		}
		if err := o.record("guarded-updating", "remove leased guarded forwarding route"); err != nil {
			return err
		}
		if err := o.mutate(r, false, -1, nil); err != nil {
			return routing.ObjectError("delete", r, err)
		}
		o.ledger.Installed = slices.Delete(o.ledger.Installed, i, i+1)
		if err := o.record("guarded-updating", "acknowledged guarded forwarding removal"); err != nil {
			return err
		}
	}
	for len(o.leases) != 0 {
		l := o.leases[len(o.leases)-1]
		idx := -1
		for i, r := range o.ledger.Desired {
			if r.Kind == "route" && r.Lease == l.Name {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("guarded lease lacks desired forwarding route")
		}
		if err := o.record("guarded-updating", "remove verified guarded forwarding lease pins"); err != nil {
			return err
		}
		if err := l.verify(); err != nil {
			return err
		}
		if err := os.Remove(l.path("prog")); err != nil {
			return fmt.Errorf("remove guarded forwarding lease program: %w", err)
		}
		if err := os.Remove(l.path("map")); err != nil {
			return fmt.Errorf("remove guarded forwarding lease map: %w", err)
		}
		l.close()
		o.leases = o.leases[:len(o.leases)-1]
		o.ledger.Leases = slices.DeleteFunc(o.ledger.Leases, func(id leaseIdentity) bool { return id.Name == l.Name })
		o.ledger.Desired = slices.Delete(o.ledger.Desired, idx, idx+1)
		if err := o.record("guarded-updating", "acknowledged guarded forwarding lease removal"); err != nil {
			return err
		}
	}
	for _, r := range o.ledger.Desired {
		if r.Kind == "route" {
			return fmt.Errorf("guarded desired forwarding route lacks a lease")
		}
	}
	return nil
}

func (o *owner) ensureGuards(v observation) error {
	guards := routing.GuardObjects(o.ledger.Policy)
	installed := func(want routing.RouteObject) bool {
		for _, r := range o.ledger.Installed {
			if sameGuard(r, want) {
				return true
			}
		}
		return false
	}
	missingSelector := false
	for _, g := range guards {
		if g.Kind == "selector" && !installed(g) {
			missingSelector = true
		}
	}
	if missingSelector && !(v.report.Decision == "propose" || v.report.CanWaitForUplink()) {
		return fmt.Errorf("guarded mark staging refused while evidence is unknown or conflicting")
	}
	for _, selectors := range []bool{false, true} {
		for _, g := range guards {
			if (g.Kind == "selector") != selectors || installed(g) {
				continue
			}
			if err := o.record("guarded-updating", "exclusive add guarded "+g.Kind); err != nil {
				return err
			}
			var proof *observation
			if selectors {
				fresh, err := o.observe()
				if err != nil {
					return err
				}
				if !validDeadline(fresh.deadline) || fresh.generation != o.ledger.Generation ||
					fresh.uplinkEpoch != o.ledger.UplinkEpoch ||
					!(fresh.report.Decision == "propose" || fresh.report.CanWaitForUplink()) {
					return errSuperseded
				}
				proof = &observation{epoch: fresh.epoch, deadline: fresh.deadline}
			}
			if err := o.mutate(g, true, -1, proof); err != nil {
				return routing.ObjectError("add", g, err)
			}
			o.ledger.Installed = append(o.ledger.Installed, g)
			if err := o.record("guarded-updating", "acknowledged guarded add"); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o *owner) stageGuardedForwarding(ctx context.Context, v observation) (observation, error) {
	p := o.ledger.Policy
	guards := routing.GuardObjects(p)
	desired := routing.DesiredObjects(p, v.report)
	var routes []routing.RouteObject
	for _, r := range desired {
		if r.Kind == "route" {
			routes = append(routes, r)
		}
	}
	if len(routes) == 0 {
		return observation{}, fmt.Errorf("usable guarded policy has no forwarding family")
	}
	allocated := make([]routing.RouteObject, 0, len(routes))
	for i := range desired {
		if desired[i].Kind != "route" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return observation{}, err
		}
		if err := o.record("guarded-updating", "allocate closed guarded forwarding lease"); err != nil {
			return observation{}, err
		}
		l, err := createLease()
		if err != nil {
			return observation{}, err
		}
		desired[i].Lease = l.Name
		o.leases = append(o.leases, l)
		o.ledger.Leases = append(o.ledger.Leases, l.leaseIdentity)
		allocated = append(allocated, desired[i])
		o.ledger.Desired = append(append([]routing.RouteObject{}, guards...), allocated...)
	}
	if err := o.record("guarded-updating", "guarded forwarding leases allocated"); err != nil {
		return observation{}, err
	}
	o.ledger.Desired = desired
	for _, r := range desired {
		if r.Kind != "route" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return observation{}, err
		}
		fresh, err := o.observe()
		if err != nil {
			return observation{}, err
		}
		if fresh.report.Decision != "propose" || !validDeadline(fresh.deadline) ||
			fresh.generation != o.ledger.Generation || fresh.uplinkEpoch != o.ledger.UplinkEpoch {
			return observation{}, errSuperseded
		}
		fd := -1
		for _, l := range o.leases {
			if l.Name == r.Lease {
				if err := l.verify(); err != nil {
					return observation{}, err
				}
				fd = l.p
			}
		}
		if fd < 0 {
			return observation{}, fmt.Errorf("guarded forwarding route lacks verified lease")
		}
		if err := o.record("guarded-updating", "exclusive add leased guarded forwarding route"); err != nil {
			return observation{}, err
		}
		proof := &observation{epoch: fresh.epoch, deadline: fresh.deadline}
		if err := o.mutate(r, true, fd, proof); err != nil {
			return observation{}, routing.ObjectError("add", r, err)
		}
		o.ledger.Installed = append(o.ledger.Installed, r)
		if err := o.record("guarded-updating", "acknowledged guarded forwarding add"); err != nil {
			return observation{}, err
		}
	}
	fresh, err := o.observe()
	if err != nil {
		return observation{}, err
	}
	if fresh.report.Decision != "propose" || !validDeadline(fresh.deadline) ||
		fresh.generation != o.ledger.Generation || fresh.uplinkEpoch != o.ledger.UplinkEpoch ||
		len(fresh.seen) != len(o.ledger.Installed) {
		return observation{}, errSuperseded
	}
	o.ledger.Installed = fresh.seen
	return fresh, nil
}

func (o *owner) cleanupGuardedStaging(v observation) error {
	if err := o.revoke(); err != nil {
		return err
	}
	if err := o.clearGuardedForwarding(); err != nil {
		return err
	}
	o.ledger.Baseline, o.ledger.Generation, o.ledger.UplinkEpoch = v.report, v.generation, v.uplinkEpoch
	o.uplinkEpoch, o.until, o.dirty = v.uplinkEpoch, 0, true
	return o.record("active", "guarded forwarding staging superseded; guards retained")
}

func (o *owner) reconcileGuarded(ctx context.Context, v observation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	usable := v.report.Decision == "propose" && validDeadline(v.deadline)
	guards := routing.GuardObjects(o.ledger.Policy)
	if o.ledger.Phase == "active" && !o.dirty && usable && guardedActiveMatches(o.ledger.routeGeneration, v) &&
		v.generation == o.ledger.Generation && v.uplinkEpoch == o.ledger.UplinkEpoch &&
		len(v.seen) == len(o.ledger.Installed) {
		return o.renewActive(v)
	}
	if o.ledger.Phase == "active" && !o.dirty && !usable && len(o.leases) == 0 &&
		guardedOnlyMatches(o.ledger.routeGeneration) && v.generation == o.ledger.Generation &&
		v.uplinkEpoch == o.ledger.UplinkEpoch && len(v.seen) == len(o.ledger.Installed) {
		o.until = 0
		return nil
	}
	o.dirty = true
	if err := o.revoke(); err != nil {
		return err
	}
	// A witnessed link deletion may have removed only leased forwarding
	// defaults. Take the verified live owned set so cleanup never issues a
	// delete for an already absent route; all guards remain journaled.
	o.ledger.Installed = append([]routing.RouteObject{}, v.seen...)
	// Keep any already allocated forwarding routes/leases while clearing;
	// rebuild the desired list with the complete canonical guard set.
	desired := append([]routing.RouteObject{}, guards...)
	for _, r := range o.ledger.Desired {
		if r.Kind == "route" {
			desired = append(desired, r)
		}
	}
	o.ledger.Desired = desired
	o.ledger.Baseline, o.ledger.Generation, o.ledger.UplinkEpoch = v.report, v.generation, v.uplinkEpoch
	if o.ledger.Phase == "active" {
		if err := o.record("guarded-updating", "retain active guard set; reconcile forwarding"); err != nil {
			return err
		}
	}
	if err := o.clearGuardedForwarding(); err != nil {
		return err
	}
	if err := o.ensureGuards(v); err != nil {
		return err
	}
	after, err := o.observe()
	if err != nil {
		return err
	}
	if after.generation != o.ledger.Generation || after.uplinkEpoch != o.ledger.UplinkEpoch ||
		len(after.seen) != len(o.ledger.Installed) {
		return errSuperseded
	}
	o.ledger.Installed = after.seen
	o.ledger.Baseline, o.ledger.Generation, o.ledger.UplinkEpoch = after.report, after.generation, after.uplinkEpoch
	v = after
	usable = v.report.Decision == "propose" && validDeadline(v.deadline)
	if err := o.record("guarded-updating", "guard set verified; forwarding baseline updated"); err != nil {
		return err
	}
	if !usable {
		o.uplinkEpoch, o.until, o.dirty = v.uplinkEpoch, 0, false
		return o.record("active", "guarded no-forwarding state retained")
	}
	fresh, err := o.stageGuardedForwarding(ctx, v)
	if err != nil {
		if errors.Is(err, errSuperseded) {
			return o.cleanupGuardedStaging(v)
		}
		return err
	}
	if err := o.record("active", "guarded route generation staged closed"); err != nil {
		return err
	}
	o.uplinkEpoch, o.dirty = fresh.uplinkEpoch, false
	return o.renewActive(fresh)
}
