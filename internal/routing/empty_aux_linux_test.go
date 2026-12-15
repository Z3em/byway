package routing

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/dkartachov/byway/internal/config"
)

func blockingAuxSpecimen() (config.DirectPolicy, Inventory) {
	p, e := desktopSpecimen()
	p.BlockUnavailable = true
	// Unmasked alternative: one shared empty wildcard table in both families.
	// IPv4: local < slots < suppress < tunnel < auxiliary < main.
	// IPv6: local < slots < auxiliary < suppress < tunnel < main.
	e.Families[0].Rules = testRows(`[
		{"priority":0,"src":"all","table":"local"},
		{"priority":108,"src":"all","table":"main","suppress_prefixlength":0},
		{"priority":109,"src":"all","table":"51820","not":true,"fwmark":"0xca6c"},
		{"priority":220,"src":"all","table":"6002"},
		{"priority":32766,"src":"all","table":"main"}]`)
	e.Families[1].Rules = testRows(`[
		{"priority":0,"src":"all","table":"local"},
		{"priority":218,"src":"all","table":"6002"},
		{"priority":219,"src":"all","table":"main","suppress_prefixlength":0},
		{"priority":220,"src":"all","table":"51820","not":true,"fwmark":"0xca6c"},
		{"priority":32766,"src":"all","table":"main"}]`)
	return p, e
}

func dynamicBlockingAuxSpecimen() (config.DirectPolicy, Inventory) {
	p, e := blockingAuxSpecimen()
	info := e.Addresses[0]["addr_info"].([]any)
	object(info[0])["prefixlen"] = json.Number("24")
	object(info[1])["prefixlen"] = json.Number("64")
	return p, e
}

func legacyReviewFingerprint(name string, p config.DirectPolicy, e Inventory, id string) string {
	h := sha256.Sum256([]byte(safeJSON([]any{plannerVersion, name, p, e})))
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%x:%s", h, id))))
}

func TestBlockingEmptyAuxShapeAccepted(t *testing.T) {
	p, e := blockingAuxSpecimen()
	scope := ForeignScope{Marks: []uint32{0xb7b1, 0xb7b2}, Priorities: []uint32{90, 91, 92}, Tables: []uint32{708}}
	if err := CheckForeign(p, e); err != nil {
		t.Fatal(err)
	}
	if err := CheckForeignScoped(p, e, scope); err != nil {
		t.Fatal(err)
	}
	proof, err := proveForeignRules(p, e, scope)
	if err != nil || !proof.blockingEmptyAux || len(proof.unreachable[0]) != 0 || len(proof.unreachable[1]) != 0 {
		t.Fatalf("new shape proof: %+v %v", proof, err)
	}
	// Optional stock default remains accepted after main in both families.
	_, e2 := blockingAuxSpecimen()
	for i := range e2.Families {
		e2.Families[i].Rules = append(e2.Families[i].Rules, testRows(`[{"priority":32767,"src":"all","table":"default"}]`)...)
	}
	if err := CheckForeign(p, e2); err != nil {
		t.Fatalf("optional stock default: %v", err)
	}
	p = acceptUnknownsScoped(t, p, e, scope)
	report := PlanScoped("guest", p, e, scope)
	if report.Decision != "propose" || report.Compatibility != "assumed" {
		t.Fatalf("new shape planner: %+v", report)
	}
	for _, issue := range report.Issues {
		if issue.ID == "foreign-shape" || issue.ID == "ipv4.rule-denial" || issue.ID == "ipv6.rule-denial" {
			t.Fatalf("new shape gained a denial exemption or shape conflict: %+v", issue)
		}
	}
}

func TestBlockingEmptyAuxSeparateTunnelsAccepted(t *testing.T) {
	p, e := blockingAuxSpecimen()
	// Both families may have distinct tunnel tables, still disjoint from the
	// one shared auxiliary table.
	desktopRule(t, &e, 1, 220)["table"] = "51821"
	desktopRule(t, &e, 1, 220)["fwmark"] = "0xca6d"
	e.Families[1].Routes[3]["table"] = "51821"
	if err := CheckForeign(p, e); err != nil {
		t.Fatal(err)
	}
	desktopRule(t, &e, 0, 220)["table"] = "51821"
	desktopRule(t, &e, 1, 218)["table"] = "51821"
	expectBlockingAuxRejected(t, p, e, ForeignScope{}, "ipv6", true)
}

func TestBlockingEmptyAuxPreChangeApprovalRejected(t *testing.T) {
	for _, acceptScope := range []uint32{0, 2} {
		t.Run(fmt.Sprintf("scope-%d", acceptScope), func(t *testing.T) {
			p, e := dynamicBlockingAuxSpecimen()
			scope := ForeignScope{Priorities: []uint32{90, 91, 92}, Tables: []uint32{708}}
			if _, ok := dynamicEvidence(p, e, "ipv4.foreign-routing", true); !ok {
				t.Fatal("fixture does not exercise dynamic evidence")
			}
			baseline := PlanScoped("guest", p, e, scope)
			p.AcceptScope = acceptScope
			p.Accept = make(map[string]string)
			for _, issue := range baseline.Issues {
				if issue.Kind == "unknown" && issue.Fingerprint != "" {
					p.Accept[issue.ID] = legacyReviewFingerprint("guest", p, e, issue.ID)
				}
			}
			if report := PlanScoped("guest", p, e, scope); report.Decision != "refuse" {
				t.Fatalf("pre-change approval authorized new shape: %+v", report)
			}
			// Fresh approvals remain scoped to this shape's domain and can still
			// follow supported dynamic uplink evidence.
			p = acceptUnknownsScoped(t, p, e, scope)
			fresh := PlanScoped("guest", p, e, scope)
			if fresh.Decision != "propose" {
				t.Fatalf("fresh new-shape approval refused: %+v", fresh)
			}
			if acceptScope == 2 {
				found := false
				for _, issue := range fresh.Issues {
					if issue.Kind == "unknown" && issue.Fingerprint != "" {
						found = true
						if !strings.HasPrefix(issue.Fingerprint, "v2-") {
							t.Fatalf("new shape v2 fingerprint lost domain: %+v", issue)
						}
					}
				}
				if !found {
					t.Fatal("new shape produced no review fingerprints")
				}
			}
			// Dynamic uplink identity/address/route changes stay accepted only
			// in the dynamic v2 review domain; full-evidence v1 remains bound.
			e.Links[0]["ifindex"] = json.Number("8")
			e.Addresses[0]["ifindex"] = json.Number("8")
			object(e.Addresses[0]["addr_info"].([]any)[0])["local"] = "192.0.3.2"
			e.Families[0].Routes[0]["gateway"] = "192.0.3.1"
			e.Families[0].Routes[1]["dst"] = "192.0.3.0/24"
			drift := PlanScoped("guest", p, e, scope)
			if acceptScope == 2 && drift.Decision != "propose" {
				t.Fatalf("dynamic uplink drift invalidated new shape approval: %+v", drift)
			}
			if acceptScope == 0 && drift.Decision != "refuse" {
				t.Fatalf("v1 approval silently followed dynamic uplink drift: %+v", drift)
			}
			// Foreign rule drift still invalidates either approval domain.
			desktopRule(t, &e, 0, 109)["priority"] = "110"
			if report := PlanScoped("guest", p, e, scope); report.Decision != "refuse" {
				t.Fatalf("foreign drift did not invalidate new shape approval: %+v", report)
			}
		})
	}
}

func expectBlockingAuxRejected(t *testing.T, p config.DirectPolicy, e Inventory, scope ForeignScope, wantFamily string, wantShapeError bool) {
	t.Helper()
	err := CheckForeignScoped(p, e, scope)
	if err == nil {
		t.Fatal("accepted invalid blocking auxiliary shape")
	}
	var shape *shapeError
	if wantShapeError {
		if !errors.As(err, &shape) || shape.reason == "" || wantFamily != "" && shape.family != wantFamily {
			t.Fatalf("strict failure lacked actionable family reason: %T %v", err, err)
		}
	}
	p = acceptUnknownsScoped(t, p, e, scope)
	report := PlanScoped("guest", p, e, scope)
	if report.Decision != "refuse" {
		t.Fatalf("all-unknown acceptance authorized invalid shape: %+v", report)
	}
	found := false
	for _, issue := range report.Issues {
		if issue.ID == "foreign-shape" && issue.Kind == "conflict" {
			found = true
			if issue.Reason == "" {
				t.Fatalf("shape conflict omitted actionable reason: %+v", issue)
			}
			if wantFamily != "" && issue.Family != wantFamily {
				t.Fatalf("shape conflict family %q, want %q: %+v", issue.Family, wantFamily, issue)
			}
		}
	}
	if !found {
		t.Fatalf("strict failure was not a non-waivable conflict: %+v", report.Issues)
	}
}

func TestBlockingEmptyAuxRejectsPartialPairsAndExtraSelectors(t *testing.T) {
	cases := []struct {
		name       string
		wantFamily string
		wantShape  bool
		edit       func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope)
	}{
		{"missing ipv4 aux", "ipv4", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			deleteRule(t, e, 0, 220)
		}},
		{"missing ipv6 aux", "ipv6", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			deleteRule(t, e, 1, 218)
		}},
		{"missing ipv4 suppress", "ipv4", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			deleteRule(t, e, 0, 108)
		}},
		{"missing ipv4 tunnel", "ipv4", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			deleteRule(t, e, 0, 109)
		}},
		{"missing ipv6 suppress", "ipv6", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			deleteRule(t, e, 1, 219)
		}},
		{"missing ipv6 tunnel", "ipv6", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			deleteRule(t, e, 1, 220)
		}},
		{"missing aux and pair", "ipv4", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			deleteRule(t, e, 0, 108)
			deleteRule(t, e, 0, 109)
			deleteRule(t, e, 0, 220)
		}},
		{"missing stock local", "ipv4", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			deleteRule(t, e, 0, 0)
		}},
		{"missing stock main", "ipv6", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			deleteRule(t, e, 1, 32766)
		}},
		{"aux extra iif", "", false, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			desktopRule(t, e, 0, 220)["iif"] = "lo"
		}},
		{"aux extra protocol", "", false, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			desktopRule(t, e, 1, 218)["protocol"] = "kernel"
		}},
		{"aux extra selector", "", false, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			desktopRule(t, e, 0, 220)["uidrange"] = "1-2"
		}},
		{"suppress extra selector", "", false, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			desktopRule(t, e, 0, 108)["fwmark"] = "0x1"
		}},
		{"tunnel extra selector", "", false, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			desktopRule(t, e, 0, 109)["oif"] = "lo"
		}},
		{"duplicate auxiliary", "", false, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			e.Families[0].Rules = append(e.Families[0].Rules, testRows(`[{"priority":221,"src":"all","table":"6002"}]`)...)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, e := blockingAuxSpecimen()
			var scope ForeignScope
			c.edit(t, &p, &e, &scope)
			expectBlockingAuxRejected(t, p, e, scope, c.wantFamily, c.wantShape)
		})
	}
}

func TestBlockingEmptyAuxRejectsWrongOrdersAndPriorityConflicts(t *testing.T) {
	cases := []struct {
		name     string
		family   string
		edit     func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope)
		shapeErr bool
	}{
		{"ipv4 suppress after tunnel", "ipv4", func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			suppress, tunnel := desktopRule(t, e, 0, 108), desktopRule(t, e, 0, 109)
			suppress["priority"], tunnel["priority"] = "109", "108"
		}, true},
		{"ipv4 tunnel after aux", "ipv4", func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			desktopRule(t, e, 0, 109)["priority"] = "221"
		}, true},
		{"ipv6 aux after suppress", "ipv6", func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			aux, suppress := desktopRule(t, e, 1, 218), desktopRule(t, e, 1, 219)
			aux["priority"], suppress["priority"] = "219", "218"
		}, true},
		{"ipv6 suppress after tunnel", "ipv6", func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			suppress, tunnel := desktopRule(t, e, 1, 219), desktopRule(t, e, 1, 220)
			suppress["priority"], tunnel["priority"] = "220", "219"
		}, true},
		{"ipv6 aux after tunnel", "ipv6", func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			desktopRule(t, e, 1, 218)["priority"] = "221"
		}, true},
		{"equal duplicate foreign priority", "", func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			desktopRule(t, e, 0, 220)["priority"] = "109"
		}, false},
		{"foreign priority equals second own slot", "", func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			p.Priorities = [3]uint32{106, 107, 108}
		}, false},
		{"foreign priority equals selected slot", "ipv4", func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			scope.Priorities = []uint32{90, 91, 92}
			desktopRule(t, e, 0, 108)["priority"] = "90"
		}, true},
		{"ipv6 foreign priority equals second selected slot", "ipv6", func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			desktopRule(t, e, 0, 108)["priority"] = "300"
			desktopRule(t, e, 0, 109)["priority"] = "301"
			desktopRule(t, e, 0, 220)["priority"] = "302"
			scope.Priorities = []uint32{90, 218, 92}
		}, true},
		{"ipv4 slot priority equals second slot", "ipv4", func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			scope.Priorities = []uint32{90, 108, 92}
		}, true},
		{"zero selected slot priority", "ipv4", func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			scope.Priorities = []uint32{0}
		}, true},
		{"slot priority after first foreign", "ipv4", func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			scope.Priorities = []uint32{90, 91, 150}
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, e := blockingAuxSpecimen()
			var scope ForeignScope
			c.edit(t, &p, &e, &scope)
			expectBlockingAuxRejected(t, p, e, scope, c.family, c.shapeErr)
		})
	}
}

func TestBlockingEmptyAuxRejectsTableProblems(t *testing.T) {
	cases := []struct {
		name     string
		family   string
		shapeErr bool
		edit     func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope)
	}{
		{"unequal family tables", "", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			desktopRule(t, e, 1, 218)["table"] = "6003"
		}},
		{"overlaps ipv4 tunnel", "ipv4", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			desktopRule(t, e, 0, 220)["table"] = "51820"
			desktopRule(t, e, 1, 218)["table"] = "51820"
		}},
		{"overlaps ipv6 tunnel", "ipv6", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			desktopRule(t, e, 1, 220)["table"] = "51821"
			desktopRule(t, e, 1, 220)["fwmark"] = "0xca6d"
			e.Families[1].Routes[3]["table"] = "51821"
			desktopRule(t, e, 0, 220)["table"] = "51821"
			desktopRule(t, e, 1, 218)["table"] = "51821"
		}},
		{"overlaps owned table", "", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			desktopRule(t, e, 0, 220)["table"] = "707"
			desktopRule(t, e, 1, 218)["table"] = "707"
		}},
		{"overlaps selected slot table", "", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			scope.Tables = []uint32{6002}
		}},
		{"overlaps split table", "", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			p.Split = []config.SplitDefault{{Table: 6002, Device: "vpn", Prefixes: [2]string{"0.0.0.0/1", "128.0.0.0/1"}}}
		}},
		{"reserved main table", "", false, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			desktopRule(t, e, 0, 220)["table"] = "main"
			desktopRule(t, e, 1, 218)["table"] = "main"
		}},
		{"populated ipv4", "ipv4", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			e.Families[0].Routes = append(e.Families[0].Routes, testRows(`[{"dst":"203.0.113.0/24","dev":"a","table":"6002"}]`)...)
		}},
		{"populated ipv6", "ipv6", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			e.Families[1].Routes = append(e.Families[1].Routes, testRows(`[{"dst":"2001:db8:2::/64","dev":"a","table":"6002"}]`)...)
		}},
		{"nil ipv4 route evidence", "ipv4", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			e.Families[0].Routes = nil
		}},
		{"nil ipv6 route evidence", "ipv6", true, func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope) {
			e.Families[1].Routes = nil
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, e := blockingAuxSpecimen()
			var scope ForeignScope
			c.edit(t, &p, &e, &scope)
			expectBlockingAuxRejected(t, p, e, scope, c.family, c.shapeErr)
		})
	}
}

func TestBlockingEmptyAuxRejectsDenialAndFailedTunnel(t *testing.T) {
	t.Run("unmasked denial", func(t *testing.T) {
		p, e := blockingAuxSpecimen()
		e.Families[0].Rules = append(e.Families[0].Rules, testRows(`[{"priority":30000,"src":"all","action":"unreachable"}]`)...)
		expectBlockingAuxRejected(t, p, e, ForeignScope{}, "", false)
		// Existing generic denial conflict must remain, with no exemption.
		report := PlanScoped("guest", acceptUnknownsScoped(t, p, e, ForeignScope{}), e, ForeignScope{})
		found := false
		for _, issue := range report.Issues {
			if issue.ID == "ipv4.rule-denial" && issue.Kind == "conflict" {
				found = true
			}
		}
		if !found {
			t.Fatalf("generic denial conflict was lost: %+v", report.Issues)
		}
	})
	t.Run("masked denial without pair", func(t *testing.T) {
		p, e := blockingAuxSpecimen()
		e.Families[0].Rules = append(e.Families[0].Rules, testRows(`[{"priority":30000,"src":"all","fwmark":"0x12000000","fwmask":"0xbf000000","iif":"lo","action":"unreachable","protocol":"240"}]`)...)
		expectBlockingAuxRejected(t, p, e, ForeignScope{}, "", false)
	})
	t.Run("unverified tunnel device", func(t *testing.T) {
		p, e := blockingAuxSpecimen()
		e.Links[1]["linkinfo"] = row{"info_kind": "dummy"}
		expectBlockingAuxRejected(t, p, e, ForeignScope{}, "", false)
	})
	t.Run("missing tunnel default", func(t *testing.T) {
		p, e := blockingAuxSpecimen()
		e.Families[0].Routes = e.Families[0].Routes[:len(e.Families[0].Routes)-1]
		expectBlockingAuxRejected(t, p, e, ForeignScope{}, "", false)
	})
}

func TestBlockingEmptyAuxStaleAcceptanceCannotWaiveConflict(t *testing.T) {
	p, e := blockingAuxSpecimen()
	p.AcceptScope = 2
	// Accept every unknown fingerprint from the invalid shape itself, then
	// mutate the shape further. The strict failure stays a conflict.
	e.Families[0].Routes = append(e.Families[0].Routes, testRows(`[{"dst":"203.0.113.0/24","dev":"a","table":"6002"}]`)...)
	p = acceptUnknownsScoped(t, p, e, ForeignScope{})
	for _, issue := range PlanScoped("guest", p, e, ForeignScope{}).Issues {
		if issue.Kind == "unknown" && issue.Accepted != nil && !*issue.Accepted {
			t.Fatalf("unknown was not accepted for stale test: %+v", issue)
		}
	}
	desktopRule(t, &e, 0, 108)["priority"] = "110" // also wrong order
	report := PlanScoped("guest", p, e, ForeignScope{})
	if report.Decision != "refuse" || report.Compatibility != "conflict" {
		t.Fatalf("stale all-unknown acceptance waived conflict: %+v", report)
	}
	found := false
	for _, issue := range report.Issues {
		if issue.ID == "foreign-shape" && issue.Kind == "conflict" && issue.Reason != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("stale shape lost conflict: %+v", report.Issues)
	}
}

func TestLegacyShapesAndFingerprintsUnchanged(t *testing.T) {
	t.Run("legacy masked desktop", func(t *testing.T) {
		p, e := desktopSpecimen()
		scope := ForeignScope{Priorities: []uint32{90, 91, 92}, Tables: []uint32{708}}
		if err := CheckForeignScoped(p, e, scope); err != nil {
			t.Fatal(err)
		}
		p = acceptUnknownsScoped(t, p, e, scope)
		report := PlanScoped("guest", p, e, scope)
		if report.Decision != "propose" {
			t.Fatalf("legacy desktop shape changed: %+v", report)
		}
		for _, issue := range report.Issues {
			if issue.ID == "foreign-shape" {
				t.Fatalf("legacy shape gained new conflict: %+v", issue)
			}
			if issue.Kind == "unknown" && issue.Fingerprint != "" && issue.ID != "nft-helper-unavailable" {
				if issue.Fingerprint != legacyReviewFingerprint("guest", p, e, issue.ID) {
					t.Fatalf("legacy desktop fingerprint changed for %s: %s", issue.ID, issue.Fingerprint)
				}
			}
		}
	})
	t.Run("v2 masked desktop preserved", func(t *testing.T) {
		p, e := desktopSpecimen()
		p.BlockUnavailable = true
		scope := ForeignScope{Priorities: []uint32{90, 91, 92}, Tables: []uint32{708}}
		if err := CheckForeignScoped(p, e, scope); err != nil {
			t.Fatal(err)
		}
		p = acceptUnknownsScoped(t, p, e, scope)
		report := PlanScoped("guest", p, e, scope)
		if report.Decision != "propose" {
			t.Fatalf("v2 masked desktop shape changed: %+v", report)
		}
		for _, issue := range report.Issues {
			if issue.ID == "foreign-shape" {
				t.Fatalf("v2 masked desktop gained new conflict: %+v", issue)
			}
			if issue.Kind == "unknown" && issue.Fingerprint != "" {
				if issue.Fingerprint != legacyReviewFingerprint("guest", p, e, issue.ID) {
					t.Fatalf("v2 masked desktop fingerprint changed for %s: %s", issue.ID, issue.Fingerprint)
				}
			}
		}
	})
	t.Run("legacy rejects unmasked auxiliary without new conflict", func(t *testing.T) {
		p, e := blockingAuxSpecimen()
		p.BlockUnavailable = false
		if err := CheckForeignScoped(p, e, ForeignScope{}); err == nil {
			t.Fatal("legacy policy accepted new shape")
		}
		p = acceptUnknownsScoped(t, p, e, ForeignScope{})
		report := PlanScoped("guest", p, e, ForeignScope{})
		for _, issue := range report.Issues {
			if issue.ID == "foreign-shape" {
				t.Fatalf("legacy policy gained new strict conflict: %+v", issue)
			}
		}
		if report.Decision != "propose" {
			t.Fatalf("legacy unknown acceptance semantics changed: %+v", report)
		}
	})
}
