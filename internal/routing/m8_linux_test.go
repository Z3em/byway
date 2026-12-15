package routing

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dkartachov/byway/internal/config"
	"golang.org/x/sys/unix"
)

func TestBlockedFamiliesAndDesiredGuards(t *testing.T) {
	p, e := specimen()
	e.Families[1].Routes = []row{}
	p = acceptUnknowns(p, e)
	legacy := Plan("guest", p, e)
	if legacy.Decision != "propose" || legacy.Families[0].Effective != "direct" || legacy.Families[1].Effective != "ambient" {
		t.Fatalf("legacy one-family policy changed: %+v", legacy)
	}
	p.BlockUnavailable = true
	p = acceptUnknowns(p, e)
	blocked := Plan("guest", p, e)
	if blocked.Decision != "propose" || blocked.Families[0].Effective != "direct" || blocked.Families[1].Effective != "blocked" {
		t.Fatalf("missing family not reported blocked: %+v", blocked)
	}
	desired := DesiredObjects(p, blocked)
	guards := GuardObjects(p)
	if len(desired) != len(guards)+1 || desired[len(desired)-1].Kind != "route" || desired[len(desired)-1].Family != 0 {
		t.Fatalf("unexpected guarded desired objects: %+v", desired)
	}
	counts := map[string]map[int]int{}
	for _, r := range guards {
		if counts[r.Kind] == nil {
			counts[r.Kind] = map[int]int{}
		}
		counts[r.Kind][r.Family]++
		if r.Kind == "route" {
			t.Fatal("guard set contains a forwarding route")
		}
	}
	for _, kind := range []string{"throw", "unreachable", "exception", "selector"} {
		if counts[kind][0] != map[string]int{"throw": 5, "unreachable": 1, "exception": 1, "selector": 1}[kind] ||
			counts[kind][1] != map[string]int{"throw": 3, "unreachable": 1, "exception": 1, "selector": 1}[kind] {
			t.Fatalf("guard family counts for %s: %+v", kind, counts[kind])
		}
	}
	empty := blocked
	for i := range empty.Families {
		empty.Families[i].Effective = "none"
	}
	onlyGuards := DesiredObjects(p, empty)
	if len(onlyGuards) != len(guards) {
		t.Fatalf("blocked no-ready state did not retain only guards: %+v", onlyGuards)
	}
	p.BlockUnavailable = false
	if got := GuardObjects(p); len(got) != 0 {
		t.Fatal("legacy policy gained blocked guards")
	}
	legacyDesired := DesiredObjects(p, legacy)
	if len(legacyDesired) == 0 {
		t.Fatal("legacy desired generation vanished")
	}
	for _, r := range legacyDesired {
		if r.Kind == "unreachable" {
			t.Fatal("legacy policy gained an unreachable guard")
		}
	}
}

func TestUnreachableGuardEncodingAndReadback(t *testing.T) {
	p := config.DirectPolicy{Interface: "a", Mark: 0xb701, Table: 708, Priorities: [3]uint32{80, 81, 82}, BlockUnavailable: true}
	for i, family := range []string{"ipv4", "ipv6"} {
		r := RouteObject{Family: i, Kind: "unreachable", Table: p.Table, Destination: "default"}
		msg := r.message(true)
		d := msg[16:28]
		a, ok := attributes(msg[28:])
		if !ok || d[7] != unix.RTN_UNREACHABLE || d[5] != unix.RTPROT_STATIC ||
			attr32(a[unix.RTA_PRIORITY]) != 2 || attr32(a[unix.RTA_TABLE]) != p.Table ||
			a[unix.RTA_OIF] != nil || a[unix.RTA_DST] != nil || a[unix.RTA_GATEWAY] != nil ||
			a[unix.RTA_ENCAP] != nil || a[unix.RTA_ENCAP_TYPE] != nil {
			t.Fatalf("%s unreachable message encoded non-guard shape: %x", family, msg)
		}
		// Kernel IPv6 guard dump carries lo OIF, cacheinfo and pref medium.
		if i == 1 {
			a2 := map[uint16][]byte{}
			for k, v := range a {
				a2[k] = v
			}
			a2[unix.RTA_OIF] = []byte{1, 0, 0, 0}
			a2[unix.RTA_CACHEINFO] = make([]byte, 32)
			a2[unix.RTA_PREF] = []byte{0}
			if !matchRawGuard(d, a2, r) {
				t.Fatal("supported IPv6 raw guard shape refused")
			}
			if !matchRawGuard(d, a2, r) {
				t.Fatal("IPv6 raw guard readback refused")
			}
			a2[unix.RTA_PREF] = []byte{1}
			if matchRawGuard(d, a2, r) {
				t.Fatal("non-medium IPv6 guard pref accepted")
			}
			a2[unix.RTA_PREF] = []byte{0}
			a2[unix.RTA_OIF] = []byte{2, 0, 0, 0}
			if matchRawGuard(d, a2, r) {
				t.Fatal("guard OIF other than lo accepted")
			}
			a2[unix.RTA_OIF] = []byte{1, 0, 0, 0}
			delete(a2, unix.RTA_OIF)
			if matchRawGuard(d, a2, r) {
				t.Fatal("IPv6 guard without kernel lo OIF accepted")
			}
		} else {
			if !matchRawGuard(d, a, r) {
				t.Fatal("IPv4 raw guard readback refused")
			}
			a2 := map[uint16][]byte{}
			for k, v := range a {
				a2[k] = v
			}
			a2[unix.RTA_OIF] = []byte{1, 0, 0, 0}
			if matchRawGuard(d, a2, r) {
				t.Fatal("IPv4 guard with device accepted")
			}
			a2[unix.RTA_OIF] = nil
			delete(a2, unix.RTA_OIF)
			a2[unix.RTA_GATEWAY] = []byte{192, 0, 2, 1}
			if matchRawGuard(d, a2, r) {
				t.Fatal("guard with gateway accepted")
			}
		}
		// ip -j readback shape proven in the kernel guest.
		gwnil := map[string]any{"type": "unreachable", "dst": "default", "table": "708",
			"protocol": "static", "metric": "2", "flags": []any{}}
		if i == 1 {
			validRow := map[string]any{"type": "unreachable", "dst": "default", "table": "708",
				"protocol": "static", "metric": "2", "flags": []any{}, "dev": "lo", "pref": "medium"}
			if !r.matches(validRow) {
				t.Fatalf("%s JSON guard readback refused", family)
			}
			for _, bad := range []row{
				{"type": "unreachable", "dst": "default", "table": "708", "protocol": "static", "metric": "1", "flags": []any{}, "dev": "lo", "pref": "medium"},
				{"type": "unreachable", "dst": "default", "table": "708", "protocol": "static", "metric": "2", "flags": []any{}, "dev": "eth0", "pref": "medium"},
				{"type": "unreachable", "dst": "default", "table": "708", "protocol": "static", "metric": "2", "flags": []any{}, "dev": "lo", "pref": "low"},
				{"type": "unreachable", "dst": "default", "table": "708", "protocol": "boot", "metric": "2", "flags": []any{}, "dev": "lo", "pref": "medium"},
				{"type": "blackhole", "dst": "default", "table": "708", "protocol": "static", "metric": "2", "flags": []any{}, "dev": "lo", "pref": "medium"},
			} {
				if r.matches(bad) {
					t.Fatalf("invalid IPv6 guard row accepted: %+v", bad)
				}
			}
		} else if !r.matches(gwnil) {
			t.Fatal("IPv4 JSON guard readback refused")
		}
		if i == 0 && r.matches(map[string]any{"type": "unreachable", "dst": "default", "table": "708",
			"protocol": "static", "metric": "2", "flags": []any{}, "dev": "lo"}) {
			t.Fatal("IPv4 guard device accepted")
		}
	}
}

func TestBlockedPolicyFingerprintAndJSON(t *testing.T) {
	p, e := specimen()
	p.AcceptScope = 2
	old := acceptUnknowns(p, e)
	if report := Plan("guest", old, e); report.Decision != "propose" {
		t.Fatalf("legacy accepted policy refused: %+v", report)
	}
	raw, err := json.Marshal(p)
	if err != nil || strings.Contains(string(raw), "BlockUnavailable") {
		t.Fatalf("legacy policy JSON changed: %s %v", raw, err)
	}
	p.BlockUnavailable = true
	p.Accept = old.Accept
	if report := Plan("guest", p, e); report.Decision != "refuse" {
		t.Fatal("legacy acceptance promoted to blocking policy")
	}
	raw, err = json.Marshal(p)
	if err != nil || !strings.Contains(string(raw), `"BlockUnavailable":true`) {
		t.Fatalf("blocking semantics missing from policy JSON: %s %v", raw, err)
	}
	blocked := acceptUnknowns(p, e)
	for id, fp := range old.Accept {
		if blocked.Accept[id] == fp {
			t.Fatalf("blocking policy reused legacy fingerprint for %s", id)
		}
	}
	if report := Plan("guest", blocked, e); report.Decision != "propose" {
		t.Fatalf("fresh blocking acceptance refused: %+v", report)
	}
}

func TestUnreachableGuardSubtraction(t *testing.T) {
	p := config.DirectPolicy{Interface: "a", Mark: 0xb701, Table: 707, Priorities: [3]uint32{80, 81, 82}, BlockUnavailable: true}
	guard := RouteObject{Family: 0, Kind: "unreachable", Table: p.Table, Destination: "default"}
	seen := row{"type": "unreachable", "dst": "default", "table": "707", "protocol": "static", "metric": "2", "flags": []any{}}
	foreign := row{"dst": "192.0.2.0/24", "dev": "a"}
	inv := Inventory{Stable: true, Families: [2]familyEvidence{
		{Routes: []row{foreign, seen}, Rules: []row{}}, {Routes: []row{}, Rules: []row{}}}}
	left, found, err := SubtractOwned(inv, []RouteObject{guard})
	if err != nil || len(found) != 1 || len(left.Families[0].Routes) != 1 {
		t.Fatalf("guard subtraction failed: %+v %+v %v", left, found, err)
	}
	changed := Inventory{Stable: true, Families: [2]familyEvidence{
		{Routes: []row{foreign, {"type": "unreachable", "dst": "default", "table": "707", "protocol": "static", "metric": "1"}}, Rules: []row{}},
		{Routes: []row{}, Rules: []row{}}}}
	if _, _, err := SubtractOwned(changed, []RouteObject{guard}); err == nil {
		t.Fatal("changed guard shape was subtracted")
	}
}
