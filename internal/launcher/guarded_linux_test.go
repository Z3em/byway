package launcher

import (
	"encoding/binary"
	"syscall"
	"testing"

	"github.com/dkartachov/byway/internal/config"
	"github.com/dkartachov/byway/internal/routing"
	"golang.org/x/sys/unix"
)

func guardedTestPolicy() config.DirectPolicy {
	return config.DirectPolicy{Interface: "a", Mark: 0xb801, Table: 707, Priorities: [3]uint32{80, 81, 82},
		BlockUnavailable: true}
}

func guardedTestReport() routing.Report {
	var r routing.Report
	r.Decision = "propose"
	r.IfIndex = 3
	r.Families[0].Effective = "direct"
	r.Families[0].Gateway = "192.0.2.1"
	r.Families[1].Effective = "blocked"
	return r
}

func fmtLeaseName(i int) string {
	names := []string{
		"bw0123456789abcdef0123456789abcdef",
		"bw11111111111111111111111111111111",
	}
	if i >= len(names) {
		panic("test lease overflow")
	}
	return names[i]
}

func testLeaseIdentity(i int) leaseIdentity {
	return leaseIdentity{Name: fmtLeaseName(i), MapID: uint32(10 + i), ProgID: uint32(20 + i)}
}

func guardedGeneration(t *testing.T, p config.DirectPolicy, report routing.Report, leases int, installRoutes bool, seen bool) routeGeneration {
	t.Helper()
	g := routeGeneration{Policy: p, Baseline: report}
	for _, r := range routing.DesiredObjects(p, report) {
		if r.Kind != "route" || leases != 0 {
			g.Desired = append(g.Desired, r)
		}
	}
	routeIndex := 0
	for i := range g.Desired {
		if g.Desired[i].Kind != "route" {
			continue
		}
		if routeIndex >= leases {
			t.Fatalf("more desired routes than leases")
		}
		id := testLeaseIdentity(routeIndex)
		g.Desired[i].Lease = id.Name
		g.Leases = append(g.Leases, id)
		routeIndex++
	}
	if routeIndex != leases {
		t.Fatalf("unexpected route count %d for leases %d", routeIndex, leases)
	}
	for _, r := range g.Desired {
		if r.Kind == "route" && !installRoutes {
			continue
		}
		if seen {
			r.Seen = map[string]any{"table": r.Table}
		}
		g.Installed = append(g.Installed, r)
	}
	return g
}

func TestCompleteGuardedGeneration(t *testing.T) {
	p := guardedTestPolicy()
	report := guardedTestReport()
	complete := guardedGeneration(t, p, report, 1, true, true)
	if !completeGeneration(complete) {
		t.Fatal("complete guarded generation refused")
	}
	if len(complete.Leases) != 1 || len(complete.Installed) != len(routing.GuardObjects(p))+1 {
		t.Fatalf("unexpected complete generation: %+v", complete)
	}
	for _, mutate := range []func(*routeGeneration){
		func(g *routeGeneration) {
			for i, r := range g.Installed {
				if r.Kind == "unreachable" {
					g.Installed = append(g.Installed[:i], g.Installed[i+1:]...)
					return
				}
			}
		},
		func(g *routeGeneration) {
			for i, r := range g.Installed {
				if r.Kind == "unreachable" {
					g.Installed[i].Kind = "throw"
					return
				}
			}
		},
		func(g *routeGeneration) { g.Leases[0].Name = "bwxyz" },
		func(g *routeGeneration) { g.Leases = append(g.Leases, testLeaseIdentity(1)) },
	} {
		g := guardedGeneration(t, p, report, 1, true, true)
		mutate(&g)
		if completeGeneration(g) {
			t.Fatalf("incomplete or corrupted guarded generation accepted: %+v", g)
		}
	}
	// A guarded mark may retain zero forwarding leases with no ready family.
	for _, baseline := range []routing.Report{report, {}} {
		g := guardedGeneration(t, p, baseline, 0, false, false)
		if !completeGeneration(g) {
			t.Fatal("guarded zero-lease generation refused")
		}
		for i, r := range g.Installed {
			if r.Kind == "selector" {
				g.Installed = append(g.Installed[:i], g.Installed[i+1:]...)
				break
			}
		}
		if completeGeneration(g) {
			t.Fatal("guarded zero-lease generation with missing guard accepted")
		}
	}
	legacy := p
	legacy.BlockUnavailable = false
	legacyGen := guardedGeneration(t, legacy, report, 1, true, true)
	if !completeGeneration(legacyGen) {
		t.Fatal("complete legacy generation refused")
	}
	legacyGen.Desired = append(legacyGen.Desired, routing.RouteObject{Family: 0, Kind: "unreachable", Table: p.Table})
	if completeGeneration(legacyGen) {
		t.Fatal("legacy policy generation accepted guarded extras")
	}
	if !completeGeneration(routeGeneration{Policy: legacy, Baseline: report}) {
		t.Fatal("empty legacy generation refused")
	}
}

func TestValidGuardedUpdate(t *testing.T) {
	p := guardedTestPolicy()
	report := guardedTestReport()
	base := guardedGeneration(t, p, report, 1, false, false)
	guards := routing.GuardObjects(p)
	nonSelectors := make([]routing.RouteObject, 0, len(guards))
	for _, g := range guards {
		if g.Kind != "selector" {
			nonSelectors = append(nonSelectors, g)
		}
	}
	base.Installed = nonSelectors
	if !validGuardedUpdate(base) {
		t.Fatal("partial guarded non-selector set refused")
	}
	withSelector := guardedGeneration(t, p, report, 1, false, false)
	withSelector.Installed = append([]routing.RouteObject{}, nonSelectors...)
	for _, g := range guards {
		if g.Kind == "selector" && g.Family == 0 {
			withSelector.Installed = append(withSelector.Installed, g)
		}
	}
	if !validGuardedUpdate(withSelector) {
		t.Fatal("selector after full non-selector guards refused")
	}
	withoutGuard := withSelector
	withoutGuard.Installed = append([]routing.RouteObject{}, withSelector.Installed...)
	for i, r := range withoutGuard.Installed {
		if r.Kind == "throw" {
			withoutGuard.Installed = append(withoutGuard.Installed[:i], withoutGuard.Installed[i+1:]...)
			break
		}
	}
	if validGuardedUpdate(withoutGuard) {
		t.Fatal("selector without full protective set accepted")
	}
	withRoute := base
	withRoute.Installed = append(append([]routing.RouteObject{}, nonSelectors...), withRoute.Desired[len(guards)])
	if !validGuardedUpdate(withRoute) {
		t.Fatal("installed forwarding route not accepted")
	}
	extraRoute := withRoute
	extraRoute.Installed = append(append([]routing.RouteObject{}, withRoute.Installed...), routing.RouteObject{
		Family: 1, Kind: "route", Table: p.Table, IfIndex: 3, Device: p.Interface, Gateway: "fe80::1", Lease: testLeaseIdentity(1).Name})
	if validGuardedUpdate(extraRoute) {
		t.Fatal("unexpected forwarding route accepted in update")
	}
	missingLease := guardedGeneration(t, p, report, 1, false, false)
	missingLease.Leases = nil
	if validGuardedUpdate(missingLease) {
		t.Fatal("guarded route without lease accepted")
	}
	missingDesiredGuard := guardedGeneration(t, p, report, 1, false, false)
	for i, r := range missingDesiredGuard.Desired {
		if r.Kind == "unreachable" {
			missingDesiredGuard.Desired = append(missingDesiredGuard.Desired[:i], missingDesiredGuard.Desired[i+1:]...)
			break
		}
	}
	if validGuardedUpdate(missingDesiredGuard) {
		t.Fatal("guarded update without complete desired guard set accepted")
	}
	legacy := p
	legacy.BlockUnavailable = false
	if validGuardedUpdate(routeGeneration{Policy: legacy}) {
		t.Fatal("legacy policy admitted to guarded update")
	}
}

func TestGuardedCheckpointTransitions(t *testing.T) {
	p := guardedTestPolicy()
	report := guardedTestReport()
	complete := guardedGeneration(t, p, report, 1, true, true)
	previous := issuanceRecord{Version: 3, Revision: 1, Phase: "active", Issued: []uint32{p.Mark},
		routeGeneration: complete}
	partial := guardedGeneration(t, p, report, 1, false, false)
	next := previous
	next.Revision = 2
	next.Phase = "guarded-updating"
	next.routeGeneration = partial
	empty := next
	empty.Installed = nil
	if verifySwitchCheckpoint(previous, empty) == nil {
		t.Fatal("refresh forgot acknowledged guards")
	}
	initial := previous
	initial.routeGeneration = routeGeneration{Policy: p}
	if err := verifySwitchCheckpoint(initial, empty); err != nil {
		t.Fatalf("initial guard staging refused: %v", err)
	}
	if err := verifySwitchCheckpoint(previous, next); err != nil {
		t.Fatalf("active to guarded update refused: %v", err)
	}
	broken := next
	broken.Desired = append([]routing.RouteObject{}, partial.Desired...)
	broken.Installed = append([]routing.RouteObject{}, partial.Desired...)
	for i, r := range broken.Desired {
		if r.Kind == "unreachable" {
			broken.Desired = append(broken.Desired[:i], broken.Desired[i+1:]...)
			break
		}
	}
	if verifySwitchCheckpoint(previous, broken) == nil {
		t.Fatal("guarded update with incomplete guard set accepted")
	}
	guardedOnly := guardedGeneration(t, p, report, 0, false, false)
	active := next
	active.Revision = 3
	active.Phase = "active"
	active.routeGeneration = guardedOnly
	if err := verifySwitchCheckpoint(next, active); err != nil {
		t.Fatalf("guarded update to guarded active refused: %v", err)
	}
	lost := active
	lost.routeGeneration = guardedGeneration(t, p, report, 0, false, false)
	for i, r := range lost.Installed {
		if r.Kind == "selector" {
			lost.Installed = append(lost.Installed[:i], lost.Installed[i+1:]...)
			break
		}
	}
	if verifySwitchCheckpoint(next, lost) == nil {
		t.Fatal("active guarded checkpoint with lost guard accepted")
	}
	other := next
	other.Other = &routeGeneration{Policy: p}
	if verifySwitchCheckpoint(previous, other) == nil {
		t.Fatal("guarded update mixed with switch slot accepted")
	}
}

func guardedNetlink(r routing.RouteObject, add bool) syscall.NetlinkMessage {
	body := make([]byte, 12)
	body[0] = []byte{unix.AF_INET, unix.AF_INET6}[r.Family]
	attr := func(b []byte, typ uint16, value []byte) []byte {
		l := 4 + len(value)
		aligned := (l + 3) &^ 3
		b = binary.NativeEndian.AppendUint16(b, uint16(l))
		b = binary.NativeEndian.AppendUint16(b, typ)
		b = append(b, value...)
		return append(b, make([]byte, aligned-l)...)
	}
	body = attr(body, unix.RTA_TABLE, binary.NativeEndian.AppendUint32(nil, r.Table))
	metric := uint32(1)
	if r.Kind == "unreachable" {
		metric = 2
	}
	body = attr(body, unix.RTA_PRIORITY, binary.NativeEndian.AppendUint32(nil, metric))
	typ := uint16(unix.RTM_NEWROUTE)
	if !add {
		typ = unix.RTM_DELROUTE
	}
	return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: typ}, Data: body}
}

func TestGuardedSnapshotRecoveryAndValidation(t *testing.T) {
	p := guardedTestPolicy()
	q := p
	q.Mark, q.Table, q.Priorities = 0xb802, 708, [3]uint32{90, 91, 92}
	g := config.GuestProfile{UID: 65534, GID: 65534, Initial: "a", Policy: p,
		Selections: []config.Selection{{Name: "a", Policy: p, Slot: 0}, {Name: "b", Policy: q, Slot: 1}}}
	snapshot := guestSnapshot(g)
	q.BlockUnavailable = false
	g.Selections[1].Policy = q
	if guestSnapshot(g) == snapshot {
		t.Fatal("guest snapshot did not bind missing-family semantics")
	}
	g.Selections[1].Policy = p
	g.Selections[1].Policy.Mark, g.Selections[1].Policy.Table, g.Selections[1].Policy.Priorities = q.Mark, q.Table, q.Priorities
	report := guardedTestReport()
	record := issuanceRecord{Version: 3, Revision: 4, Phase: "active", Boot: "boot", NetworkNamespace: "ns",
		UID: g.UID, GID: g.GID, Snapshot: guestSnapshot(g), InitialMark: p.Mark,
		Issued: []uint32{p.Mark}, routeGeneration: guardedGeneration(t, p, report, 0, false, false)}
	record.Policy, record.Selection, record.Slot = p, "a", 0
	o := owner{g: g}
	if err := o.validateRecovery(record); err != nil {
		t.Fatalf("guarded zero-lease active recovery refused: %v", err)
	}
	if !completeGeneration(record.routeGeneration) {
		t.Fatal("guarded zero-lease active generation incomplete")
	}
	partial := guardedGeneration(t, p, report, 1, false, false)
	partial.Selection, partial.Slot = "a", 0
	partial.Installed = nil
	record.Phase = "guarded-updating"
	record.routeGeneration = partial
	if err := o.validateRecovery(record); err != nil {
		t.Fatalf("guarded update recovery refused: %v", err)
	}
	record.Installed = []routing.RouteObject{{Family: 0, Kind: "selector", Table: p.Table, Priority: p.Priorities[1], Mark: p.Mark}}
	if err := o.validateRecovery(record); err == nil {
		t.Fatal("guarded update recovery accepted a selector without its protective set")
	}
}

func TestGuardedNotificationMatching(t *testing.T) {
	p := guardedTestPolicy()
	g := config.GuestProfile{Initial: "a", Policy: p,
		Selections: []config.Selection{{Name: "a", Policy: p, Slot: 0}}}
	s := supervisorState{checkpoint: checkpoint{Phase: "guarded-updating"}}
	s.slots[0].hasGeneration = true
	guard := routing.RouteObject{Family: 0, Kind: "unreachable", Table: p.Table, Destination: "default"}
	add := guardedNetlink(guard, true)
	if ev, ok, err := routing.ProtectedEvent(add); err != nil || !ok || !ev.Add || !ev.Default || ev.Priority != 2 {
		t.Fatalf("unreachable add event decoded incorrectly: %+v %v %v", ev, ok, err)
	}
	expect := witnessPacket{Kind: "expect", Event: guard.Event(true)}
	if reply := s.replyAt(expect, g, 1); reply.Kind != "ok" {
		t.Fatalf("guarded update witness refused pending guard add: %+v", reply)
	}
	if err := s.notifySelections(add, g); err != nil || !s.observed {
		t.Fatalf("pending guard add not matched: %v %v", err, s.observed)
	}
	if reply := s.replyAt(witnessPacket{Kind: "mutated"}, g, 1); reply.Kind != "ok" {
		t.Fatalf("guarded mutation not accepted: %+v", reply)
	}
	// Removing an active unreachable guard outside a witnessed mutation is fatal.
	s.checkpoint.Phase = "active"
	s.pending, s.observed = nil, false
	del := guardedNetlink(guard, false)
	if err := s.notifySelections(del, g); err == nil {
		t.Fatal("unwitnessed unreachable guard deletion accepted")
	}
	if err := s.notify(del, p); err == nil {
		t.Fatal("unwitnessed unreachable guard deletion accepted in legacy notify")
	}
	s.pending, s.observed = nil, false
	// Kernel deletion of a leased forwarding default is retained as slot evidence.
	lease := routing.RouteObject{Family: 0, Kind: "route", Table: p.Table, IfIndex: 3, Device: "a", Gateway: "192.0.2.1"}
	leaseDel := guardedNetlink(lease, false)
	if err := s.notifySelections(leaseDel, g); err != nil || !s.slots[0].deleted[0] {
		t.Fatalf("leased forwarding deletion not witnessed: %v %+v", err, s.slots[0].deleted)
	}
	// A pending guarded removal during update/retirement is matched, not unexpected.
	s.checkpoint.Phase = "guarded-updating"
	s.pending, s.observed = nil, false
	if reply := s.replyAt(witnessPacket{Kind: "expect", Event: guard.Event(false)}, g, 1); reply.Kind != "ok" {
		t.Fatalf("pending guard removal refused: %+v", reply)
	}
	if err := s.notifySelections(del, g); err != nil || !s.observed {
		t.Fatalf("pending guard removal not matched: %v %v", err, s.observed)
	}
}
