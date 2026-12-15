package launcher

import (
	"encoding/binary"
	"encoding/json"
	"syscall"
	"testing"

	"github.com/dkartachov/byway/internal/config"
	"github.com/dkartachov/byway/internal/routing"
	"golang.org/x/sys/unix"
)

func switchProfile() config.GuestProfile {
	a := config.DirectPolicy{Interface: "a", Mark: 101, Table: 707, Priorities: [3]uint32{100, 101, 102},
		AcceptScope: 2, Accept: map[string]string{"socket-writers": "concrete fingerprint"}}
	b := a
	b.Interface, b.Mark, b.Table, b.Priorities = "b", 102, 708, [3]uint32{110, 111, 112}
	return config.GuestProfile{UID: 65534, GID: 65534, Initial: "a1", Policy: a,
		Selections: []config.Selection{{Name: "a1", Policy: a, Slot: 0}, {Name: "b1", Policy: b, Slot: 1}}}
}

func TestSwitchCheckpointKeepsProvenance(t *testing.T) {
	g := switchProfile()
	a, b := g.Selections[0], g.Selections[1]
	gen := func(sel config.Selection) routeGeneration {
		g := routeGeneration{Policy: sel.Policy, Selection: sel.Name, Slot: sel.Slot, Acceptance: sel.Policy.Accept}
		g.Baseline.Decision, g.Baseline.IfIndex = "propose", uint32(sel.Slot+2)
		g.Baseline.Families[0].Effective, g.Baseline.Families[0].Gateway = "direct", "192.0.2.1"
		g.Baseline.Families[1].Effective = "ambient"
		g.Desired = routing.DesiredObjects(g.Policy, g.Baseline)
		g.Leases = []leaseIdentity{{Name: "bw0123456789abcdef0123456789abcdef", MapID: 1, ProgID: 2}}
		for i, r := range g.Desired {
			if r.Kind == "route" {
				r.Lease = g.Leases[0].Name
				g.Desired[i] = r
			}
			r.Seen = map[string]any{"table": r.Table}
			g.Installed = append(g.Installed, r)
		}
		return g
	}
	active := issuanceRecord{
		Version: 3, Revision: 12, Phase: "active", Boot: "boot", NetworkNamespace: "ns", UID: g.UID, GID: g.GID,
		Snapshot: guestSnapshot(g), InitialMark: a.Policy.Mark, Issued: []uint32{a.Policy.Mark}, routeGeneration: gen(a),
	}
	staging := active
	staging.Phase = "switch-staging"
	staging.Issued = []uint32{a.Policy.Mark, b.Policy.Mark}
	other := gen(b)
	other.Desired, other.Installed, other.Leases = nil, nil, nil
	staging.Other = &other
	if err := verifySwitchCheckpoint(active, staging); err != nil {
		t.Fatal(err)
	}
	unissued := staging
	unissued.Issued = active.Issued
	if verifySwitchCheckpoint(active, unissued) == nil || unissued.validHistory() {
		t.Fatal("staging accepted before issuance")
	}
	prepared := staging
	prepared.Phase = "switch-prepared"
	if verifySwitchCheckpoint(staging, prepared) == nil {
		t.Fatal("vacant slot accepted as prepared")
	}
	built := gen(b)
	prepared.Other = &built
	if err := verifySwitchCheckpoint(staging, prepared); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mark uint32
		swap bool
		fail bool
	}{{a.Policy.Mark, false, false}, {b.Policy.Mark, true, false}, {103, false, true}, {0, false, true}} {
		swap, err := recoveredPublication(prepared, tc.mark)
		if swap != tc.swap || (err != nil) != tc.fail {
			t.Fatalf("mark %d: unexpected recovery: %t %v", tc.mark, swap, err)
		}
	}
	retiring := prepared
	retiring.Phase = "switch-retiring"
	retiring.routeGeneration, retiring.Other = *prepared.Other, &prepared.routeGeneration
	if verifySwitchCheckpoint(staging, retiring) == nil || verifySwitchCheckpoint(prepared, retiring) != nil {
		t.Fatal("active mark changed without prepared checkpoint, or prepared publication refused")
	}
	if _, err := recoveredPublication(retiring, a.Policy.Mark); err == nil {
		t.Fatal("retiring phase permitted rollback")
	}
	var decoded issuanceRecord
	if err := json.Unmarshal([]byte(marshalReport(retiring)), &decoded); err != nil {
		t.Fatal(err)
	}
	if err := validateSnapshot(decoded, g); err != nil || decoded.pathMark() != a.Policy.Mark {
		t.Fatalf("issuance lost selection/policy acceptance or stable path: %v", err)
	}
	decoded.Other.Acceptance = nil
	if validateSnapshot(decoded, g) == nil {
		t.Fatal("checkpoint without explicit acceptance validated")
	}
}

func TestForeignScopeIncludesSelectedStagedAndRetainedState(t *testing.T) {
	g := switchProfile()
	o := owner{g: g, history: map[uint32]bool{105: true}}
	o.ledger.Policy = g.Selections[1].Policy
	o.ledger.InitialMark = 101
	o.ledger.Issued = []uint32{101, 102, 103}
	o.ledger.Other = &routeGeneration{Policy: config.DirectPolicy{
		Interface: "a", Mark: 104, Table: 709, Priorities: [3]uint32{120, 121, 122}}}
	scope := o.foreignScope()
	has := func(list []uint32, want uint32) bool {
		for _, v := range list {
			if v == want {
				return true
			}
		}
		return false
	}
	for _, mark := range []uint32{101, 102, 103, 104, 105} {
		if !has(scope.Marks, mark) {
			t.Errorf("missing issued mark %d in %v", mark, scope.Marks)
		}
	}
	for _, priority := range []uint32{100, 101, 102, 110, 111, 112, 120, 121, 122} {
		if !has(scope.Priorities, priority) {
			t.Errorf("missing selected slot priority %d in %v", priority, scope.Priorities)
		}
	}
	for _, table := range []uint32{707, 708, 709} {
		if !has(scope.Tables, table) {
			t.Errorf("missing selected table %d in %v", table, scope.Tables)
		}
	}
}

func TestSwitchWitnessSeparatesSlotsAndDeadlines(t *testing.T) {
	g := switchProfile()
	s := supervisorState{checkpoint: checkpoint{Phase: "switch-staging"}, epoch: 3,
		slots: [2]slotWitness{{hasGeneration: true, uplink: 8}, {hasGeneration: true, uplink: 9}}}
	const now = uint64(1000)
	const deadline = now + 800_000_000
	renew := witnessPacket{Kind: "renew", Slot: 1, Epoch: 3, Cap: deadline}
	if s.replyAt(renew, g, now).Kind != "stale" {
		t.Fatal("staging candidate lease allowed before preparation")
	}
	s.checkpoint.Phase = "switch-prepared"
	if p := s.replyAt(renew, g, now); p.Kind != "ok" || p.SlotPendingCap != [2]uint64{0, deadline} {
		t.Fatalf("candidate cap not witnessed in its slot: %+v", p)
	}
	if p := s.replyAt(witnessPacket{Kind: "renewed", Slot: 1, Cap: deadline}, g, now); p.SlotCap != [2]uint64{0, deadline} {
		t.Fatal("candidate renewal affected old slot")
	}
	msg := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_DELLINK}, Data: make([]byte, 16)}
	binary.NativeEndian.PutUint32(msg.Data[4:], 9)
	if err := s.notifySelections(msg, g); err != nil {
		t.Fatal(err)
	}
	want := [2][2]bool{{false, false}, {true, true}}
	if p := s.replyAt(witnessPacket{Kind: "barrier"}, g, now); p.SlotDeleted != want || p.SlotUplinkEpoch != [2]uint64{0, 4} {
		t.Fatalf("deletion crossed reservation slots: %+v", p)
	}
	if s.replyAt(renew, g, now).Kind != "stale" {
		t.Fatal("candidate renewal crossed uplink observation epoch")
	}
	renew.Epoch = s.epoch
	if s.replyAt(renew, g, deadline).Kind != "stale" {
		t.Fatal("candidate renewal stretched the supporting deadline")
	}
}
