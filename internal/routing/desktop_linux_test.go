package routing

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dkartachov/byway/internal/config"
)

func desktopSpecimen() (config.DirectPolicy, Inventory) {
	p := config.DirectPolicy{Interface: "a", Mark: 0xb7b0, Table: 707, Priorities: [3]uint32{80, 81, 82}}
	e := Inventory{Boot: "boot", Namespace: "namespace", Stable: true, NFT: []row{},
		Links: testRows(`[
			{"ifname":"a","ifindex":3,"address":"02:00:00:00:00:01","link_type":"ether","flags":["UP","LOWER_UP"],"operstate":"UP","link_index":4},
			{"ifname":"wg0","ifindex":42,"linkinfo":{"info_kind":"wireguard"}}]`),
		Addresses: testRows(`[{"ifname":"a","ifindex":3,"addr_info":[
			{"family":"inet","local":"192.0.2.2","scope":"global","valid_life_time":4294967295},
			{"family":"inet6","local":"2001:db8:1::2","scope":"global","temporary":true,"valid_life_time":300}]}]`)}
	e.Families[0].Rules = testRows(`[
		{"priority":0,"src":"all","table":"local"},
		{"priority":108,"src":"all","table":"main","suppress_prefixlength":0},
		{"priority":109,"src":"all","table":"51820","not":true,"fwmark":"0xca6c"},
		{"priority":110,"src":"all","fwmark":"0x12000000","fwmask":"0xbf000000","iif":"lo","table":"6001","protocol":"240"},
		{"priority":111,"src":"all","fwmark":"0x12000000","fwmask":"0xbf000000","iif":"lo","action":"unreachable","protocol":"240"},
		{"priority":220,"src":"all","table":"6002"},
		{"priority":32766,"src":"all","table":"main"}]`)
	e.Families[1].Rules = testRows(`[
		{"priority":0,"src":"all","table":"local"},
		{"priority":218,"src":"all","table":"main","suppress_prefixlength":0},
		{"priority":219,"src":"all","table":"51820","not":true,"fwmark":"0xca6c"},
		{"priority":220,"src":"all","table":"6002"},
		{"priority":32766,"src":"all","table":"main"}]`)
	e.Families[0].Routes = testRows(`[
		{"dst":"default","gateway":"192.0.2.1","dev":"a","metric":10},
		{"dst":"192.0.2.0/24","dev":"a","scope":"link","protocol":"kernel"},
		{"dst":"203.0.113.0/24","gateway":"198.51.100.1","dev":"vpn"},
		{"dst":"127.0.0.1","dev":"lo","type":"local","table":"local"},
		{"dst":"default","dev":"wg0","table":"51820","flags":[]}]`)
	e.Families[1].Routes = testRows(`[
		{"dst":"default","gateway":"fe80::1","dev":"a","metric":10,"pref":"medium"},
		{"dst":"2001:db8:1::/64","dev":"a","protocol":"kernel","metric":256},
		{"dst":"fe80::/64","dev":"a","protocol":"kernel","metric":256},
		{"dst":"default","dev":"wg0","table":"51820","flags":[]}]`)
	return p, e
}

func desktopRule(t *testing.T, e *Inventory, family, priority int) row {
	t.Helper()
	for _, r := range e.Families[family].Rules {
		if n, ok := number(r["priority"]); ok && n == uint32(priority) {
			return r
		}
	}
	t.Fatalf("missing family %d rule priority %d", family, priority)
	return nil
}

func deleteRule(t *testing.T, e *Inventory, family, priority int) {
	t.Helper()
	rows := e.Families[family].Rules
	for i, r := range rows {
		if n, ok := number(r["priority"]); ok && n == uint32(priority) {
			e.Families[family].Rules = append(rows[:i], rows[i+1:]...)
			return
		}
	}
	t.Fatalf("missing family %d rule priority %d", family, priority)
}

func TestDesktopShapeAcceptedAndExemptsOnlyProvenUnreachable(t *testing.T) {
	p, e := desktopSpecimen()
	if err := CheckForeign(p, e); err != nil {
		t.Fatal(err)
	}
	scope := ForeignScope{Marks: []uint32{0xb7b1, 0xb7b2}, Priorities: []uint32{90, 91, 92}, Tables: []uint32{708}}
	if err := CheckForeignScoped(p, e, scope); err != nil {
		t.Fatal(err)
	}
	// Combined and mixed combined/separate masked predicates are identical.
	pos, neg := desktopRule(t, &e, 0, 110), desktopRule(t, &e, 0, 111)
	pos["fwmark"] = "0x12000000/0xbf000000"
	delete(pos, "fwmask")
	neg["fwmark"] = "0x12000000/0xbf000000"
	delete(neg, "fwmask")
	if err := CheckForeign(p, e); err != nil {
		t.Fatalf("combined predicate: %v", err)
	}
	neg["fwmark"], neg["fwmask"] = "0x12000000", "0xbf000000"
	if err := CheckForeign(p, e); err != nil {
		t.Fatalf("mixed combined/separate predicate: %v", err)
	}
	// Optional stock default lookup remains accepted.
	_, e2 := desktopSpecimen()
	for i := range e2.Families {
		e2.Families[i].Rules = append(e2.Families[i].Rules, testRows(`[{"priority":32767,"src":"all","table":"default"}]`)...)
	}
	if err := CheckForeign(p, e2); err != nil {
		t.Fatalf("optional default: %v", err)
	}
	p2 := acceptUnknowns(p, e)
	report := Plan("guest", p2, e)
	if report.Decision != "propose" || report.Compatibility != "assumed" {
		t.Fatalf("desktop shape planner: %+v", report)
	}
	foundForeign := false
	for _, issue := range report.Issues {
		if issue.ID == "ipv4.rule-denial" {
			t.Fatalf("proven desktop denial was not exempt: %+v", issue)
		}
		if issue.ID == "ipv4.foreign-routing" && issue.Kind == "unknown" {
			foundForeign = true
		}
	}
	if !foundForeign {
		t.Fatalf("generic foreign-routing assumption was not retained: %+v", report.Issues)
	}
	if scoped := PlanScoped("guest", p2, e, scope); scoped.Decision != "propose" {
		t.Fatalf("scoped desktop shape planner: %+v", scoped)
	}
}

func expectDesktopRejected(t *testing.T, p config.DirectPolicy, e Inventory, scope ForeignScope, substr string) {
	t.Helper()
	err := CheckForeignScoped(p, e, scope)
	if err == nil {
		t.Fatal("accepted invalid desktop shape")
	}
	if substr != "" && !strings.Contains(err.Error(), substr) {
		t.Fatalf("error %q does not contain %q", err, substr)
	}
}

func expectPlannerDenialConflict(t *testing.T, p config.DirectPolicy, e Inventory, scope ForeignScope) {
	t.Helper()
	p = acceptUnknownsScoped(t, p, e, scope)
	report := PlanScoped("guest", p, e, scope)
	if report.Decision != "refuse" {
		t.Fatalf("planner accepted invalid desktop shape: %+v", report)
	}
	for _, issue := range report.Issues {
		if issue.ID == "ipv4.rule-denial" && issue.Kind == "conflict" {
			return
		}
	}
	t.Fatalf("planner lost generic denial conflict: %+v", report.Issues)
}

func acceptUnknownsScoped(t *testing.T, p config.DirectPolicy, e Inventory, scope ForeignScope) config.DirectPolicy {
	t.Helper()
	p.Accept = make(map[string]string)
	for _, issue := range PlanScoped("guest", p, e, scope).Issues {
		if issue.Fingerprint != "" {
			p.Accept[issue.ID] = issue.Fingerprint
		}
	}
	return p
}

func TestDesktopShapeRejectsPredicateMismatches(t *testing.T) {
	cases := []struct {
		name string
		edit func(t *testing.T, p *config.DirectPolicy, e *Inventory, scope *ForeignScope)
		want string
	}{
		{"mark mismatch", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			desktopRule(t, e, 0, 111)["fwmark"] = "0x13000000"
		}, "predicates differ"},
		{"mask mismatch", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			desktopRule(t, e, 0, 111)["fwmask"] = "0x7f000000"
		}, "predicates differ"},
		{"iif mismatch", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			desktopRule(t, e, 0, 111)["iif"] = "a"
		}, "loopback"},
		{"protocol mismatch", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			desktopRule(t, e, 0, 111)["protocol"] = "241"
		}, "predicates differ"},
		{"inverted positive", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			desktopRule(t, e, 0, 110)["not"] = true
		}, "non-inverted"},
		{"inverted negative", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			desktopRule(t, e, 0, 111)["not"] = true
		}, "non-inverted"},
		{"missing explicit mask", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			for _, pr := range []int{110, 111} {
				r := desktopRule(t, e, 0, pr)
				r["fwmark"] = "0x12000000"
				delete(r, "fwmask")
			}
		}, "explicit"},
		{"zero mask", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			for _, pr := range []int{110, 111} {
				desktopRule(t, e, 0, pr)["fwmask"] = "0x0"
			}
		}, "mask is zero"},
		{"masked zero", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			for _, pr := range []int{110, 111} {
				r := desktopRule(t, e, 0, pr)
				r["fwmark"], r["fwmask"] = "0x80000000", "0x40000000"
			}
		}, "matches zero"},
		{"unmasked bits", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			for _, pr := range []int{110, 111} {
				desktopRule(t, e, 0, pr)["fwmark"] = "0x52000000"
			}
		}, "outside its mask"},
		{"overlaps own mark", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			p.Mark = 0x12000000
		}, "overlaps routed mark"},
		{"overlaps selected mark", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			s.Marks = []uint32{0x52000000}
		}, "overlaps routed mark"},
		{"positive extra selector", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			desktopRule(t, e, 0, 110)["oif"] = "lo"
		}, "unsupported foreign"},
		{"negative extra selector", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			desktopRule(t, e, 0, 111)["uidrange"] = "1-2"
		}, "unsupported foreign"},
		{"aux selector", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			desktopRule(t, e, 0, 220)["iif"] = "lo"
		}, "unsupported foreign"},
		{"blackhole action", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			desktopRule(t, e, 0, 111)["action"] = "blackhole"
		}, "denial"},
		{"prohibit action", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			desktopRule(t, e, 0, 111)["action"] = "prohibit"
		}, "denial"},
		{"negative with table", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			desktopRule(t, e, 0, 111)["table"] = "6001"
		}, "unsupported foreign"},
		{"positive with action", func(t *testing.T, p *config.DirectPolicy, e *Inventory, s *ForeignScope) {
			desktopRule(t, e, 0, 110)["action"] = "unreachable"
		}, "unsupported foreign"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, e := desktopSpecimen()
			var scope ForeignScope
			c.edit(t, &p, &e, &scope)
			expectDesktopRejected(t, p, e, scope, c.want)
			if c.name == "overlaps selected mark" || c.name == "overlaps own mark" {
				expectPlannerDenialConflict(t, p, e, scope)
			}
		})
	}
}

func TestDesktopShapeRejectsPriorityAndShapeMismatches(t *testing.T) {
	t.Run("non-adjacent denial", func(t *testing.T) {
		p, e := desktopSpecimen()
		desktopRule(t, &e, 0, 111)["priority"] = "112"
		expectDesktopRejected(t, p, e, ForeignScope{}, "adjacent")
	})
	t.Run("positive not after tunnel", func(t *testing.T) {
		p, e := desktopSpecimen()
		desktopRule(t, &e, 0, 109)["priority"] = "112"
		expectDesktopRejected(t, p, e, ForeignScope{}, "positive lookup must follow")
	})
	t.Run("aux not after pair", func(t *testing.T) {
		p, e := desktopSpecimen()
		desktopRule(t, &e, 0, 110)["priority"] = "112"
		desktopRule(t, &e, 0, 111)["priority"] = "113"
		desktopRule(t, &e, 0, 220)["priority"] = "110"
		expectDesktopRejected(t, p, e, ForeignScope{}, "auxiliary lookup must follow the denial pair")
	})
	t.Run("aux not after ipv6 tunnel", func(t *testing.T) {
		p, e := desktopSpecimen()
		tunnel, aux := desktopRule(t, &e, 1, 219), desktopRule(t, &e, 1, 220)
		tunnel["priority"], aux["priority"] = "220", "219"
		expectDesktopRejected(t, p, e, ForeignScope{}, "IPv6 auxiliary lookup must follow")
	})
	t.Run("suppress after tunnel", func(t *testing.T) {
		p, e := desktopSpecimen()
		suppress, tunnel := desktopRule(t, &e, 0, 108), desktopRule(t, &e, 0, 109)
		suppress["priority"], tunnel["priority"] = "109", "108"
		expectDesktopRejected(t, p, e, ForeignScope{}, "quick suppression must precede")
	})
	t.Run("both slots before suppress", func(t *testing.T) {
		p, e := desktopSpecimen()
		desktopRule(t, &e, 0, 108)["priority"] = "83"
		desktopRule(t, &e, 0, 109)["priority"] = "84"
		desktopRule(t, &e, 0, 110)["priority"] = "85"
		desktopRule(t, &e, 0, 111)["priority"] = "86"
		desktopRule(t, &e, 0, 220)["priority"] = "87"
		if err := CheckForeign(p, e); err != nil {
			t.Fatalf("single slot shape should still be ordered: %v", err)
		}
		scope := ForeignScope{Priorities: []uint32{90, 91, 92}}
		if err := CheckForeignScoped(p, e, scope); err == nil || !strings.Contains(err.Error(), "selected slot priority") {
			t.Fatalf("second slot priority was not ordered: %v", err)
		}
		expectPlannerDenialConflict(t, p, e, scope)
	})
	t.Run("own slot before suppress", func(t *testing.T) {
		p, e := desktopSpecimen()
		p.Priorities = [3]uint32{106, 107, 108}
		expectDesktopRejected(t, p, e, ForeignScope{}, "unsupported foreign priority")
	})
	t.Run("duplicate priority", func(t *testing.T) {
		p, e := desktopSpecimen()
		e.Families[0].Rules = append(e.Families[0].Rules, testRows(`[{"priority":220,"src":"all","table":"7000"}]`)...)
		expectDesktopRejected(t, p, e, ForeignScope{}, "duplicate routing priority")
	})
	t.Run("aux after main", func(t *testing.T) {
		p, e := desktopSpecimen()
		desktopRule(t, &e, 0, 220)["priority"] = "32766"
		expectDesktopRejected(t, p, e, ForeignScope{}, "unsupported foreign priority")
	})
	t.Run("missing ipv6 aux", func(t *testing.T) {
		p, e := desktopSpecimen()
		deleteRule(t, &e, 1, 220)
		expectDesktopRejected(t, p, e, ForeignScope{}, "IPv6 wildcard auxiliary")
	})
	t.Run("missing ipv4 pair", func(t *testing.T) {
		p, e := desktopSpecimen()
		deleteRule(t, &e, 0, 110)
		deleteRule(t, &e, 0, 111)
		expectDesktopRejected(t, p, e, ForeignScope{}, "IPv4 positive/unreachable pair")
	})
	t.Run("missing ipv4 aux", func(t *testing.T) {
		p, e := desktopSpecimen()
		deleteRule(t, &e, 0, 220)
		expectDesktopRejected(t, p, e, ForeignScope{}, "auxiliary")
	})
	t.Run("ipv6 pair", func(t *testing.T) {
		p, e := desktopSpecimen()
		e.Families[1].Rules = testRows(`[
			{"priority":0,"src":"all","table":"local"},
			{"priority":218,"src":"all","table":"main","suppress_prefixlength":0},
			{"priority":219,"src":"all","table":"51820","not":true,"fwmark":"0xca6c"},
			{"priority":220,"src":"all","fwmark":"0x12000000","fwmask":"0xbf000000","iif":"lo","table":"6001","protocol":"240"},
			{"priority":221,"src":"all","fwmark":"0x12000000","fwmask":"0xbf000000","iif":"lo","action":"unreachable","protocol":"240"},
			{"priority":222,"src":"all","table":"6002"},
			{"priority":32766,"src":"all","table":"main"}]`)
		expectDesktopRejected(t, p, e, ForeignScope{}, "IPv4-only")
	})
	t.Run("arbitrary empty table lookup", func(t *testing.T) {
		p, e := desktopSpecimen()
		e.Families[0].Rules = append(e.Families[0].Rules, testRows(`[{"priority":30000,"src":"all","table":"5555"}]`)...)
		expectDesktopRejected(t, p, e, ForeignScope{}, "unsupported foreign")
	})
	t.Run("duplicate stock main", func(t *testing.T) {
		p, e := desktopSpecimen()
		e.Families[0].Rules = append(e.Families[0].Rules, testRows(`[{"priority":32766,"src":"all","table":"main"}]`)...)
		expectDesktopRejected(t, p, e, ForeignScope{}, "duplicate")
	})
	t.Run("missing stock main", func(t *testing.T) {
		p, e := desktopSpecimen()
		deleteRule(t, &e, 0, 32766)
		expectDesktopRejected(t, p, e, ForeignScope{}, "stock local/main")
	})
}

func TestDesktopPlannerRequiresVerifiedTunnel(t *testing.T) {
	p, e := desktopSpecimen()
	e.Links[1]["linkinfo"] = row{"info_kind": "dummy"}
	expectDesktopRejected(t, p, e, ForeignScope{}, "verified WireGuard")
	expectPlannerDenialConflict(t, p, e, ForeignScope{})
}

func TestDesktopShapeRejectsTableConflictsAndPopulation(t *testing.T) {
	t.Run("reserved positive table", func(t *testing.T) {
		p, e := desktopSpecimen()
		desktopRule(t, &e, 0, 110)["table"] = "main"
		expectDesktopRejected(t, p, e, ForeignScope{}, "reserved")
	})
	t.Run("positive and aux overlap", func(t *testing.T) {
		p, e := desktopSpecimen()
		desktopRule(t, &e, 0, 220)["table"] = "6001"
		expectDesktopRejected(t, p, e, ForeignScope{}, "overlaps")
	})
	t.Run("aux overlaps ipv6 positive table", func(t *testing.T) {
		p, e := desktopSpecimen()
		desktopRule(t, &e, 1, 220)["table"] = "6001"
		expectDesktopRejected(t, p, e, ForeignScope{}, "overlaps the positive")
	})
	t.Run("owned table overlap", func(t *testing.T) {
		p, e := desktopSpecimen()
		desktopRule(t, &e, 0, 220)["table"] = "707"
		expectDesktopRejected(t, p, e, ForeignScope{}, "declared routing table")
	})
	t.Run("selected slot table overlap", func(t *testing.T) {
		p, e := desktopSpecimen()
		expectDesktopRejected(t, p, e, ForeignScope{Tables: []uint32{6002}}, "declared routing table")
	})
	t.Run("tunnel table overlap", func(t *testing.T) {
		p, e := desktopSpecimen()
		desktopRule(t, &e, 0, 220)["table"] = "51820"
		expectDesktopRejected(t, p, e, ForeignScope{}, "tunnel lookup table")
	})
	t.Run("populated positive ipv4", func(t *testing.T) {
		p, e := desktopSpecimen()
		e.Families[0].Routes = append(e.Families[0].Routes, testRows(`[{"dst":"203.0.113.0/24","dev":"a","table":"6001"}]`)...)
		expectDesktopRejected(t, p, e, ForeignScope{}, "positive lookup table 6001 is populated")
		expectPlannerDenialConflict(t, p, e, ForeignScope{})
	})
	t.Run("populated aux ipv4", func(t *testing.T) {
		p, e := desktopSpecimen()
		e.Families[0].Routes = append(e.Families[0].Routes, testRows(`[{"dst":"203.0.113.0/24","dev":"a","table":"6002"}]`)...)
		expectDesktopRejected(t, p, e, ForeignScope{}, "auxiliary lookup table 6002 is populated")
		expectPlannerDenialConflict(t, p, e, ForeignScope{})
	})
	t.Run("populated aux ipv6", func(t *testing.T) {
		p, e := desktopSpecimen()
		e.Families[1].Routes = append(e.Families[1].Routes, testRows(`[{"dst":"2001:db8:2::/64","dev":"a","table":"6002"}]`)...)
		expectDesktopRejected(t, p, e, ForeignScope{}, "auxiliary lookup table 6002 is populated")
	})
	t.Run("unverified table emptiness", func(t *testing.T) {
		p, e := desktopSpecimen()
		e.Families[1].Routes = nil
		expectDesktopRejected(t, p, e, ForeignScope{}, "emptiness is unverified")
	})
}

func TestGenericUnreachableStillConflicts(t *testing.T) {
	p, e := desktopSpecimen()
	e.Families[0].Rules = append(e.Families[0].Rules, testRows(`[{"priority":30000,"src":"all","action":"unreachable"}]`)...)
	expectDesktopRejected(t, p, e, ForeignScope{}, "denial")
	expectPlannerDenialConflict(t, p, e, ForeignScope{})
}

func bridgeLinks(masterGC, masterFDB, portFD, portHold, portMsg, portFDB, portState string, masterPriority, bridgeID string, slaveMaster bool) []row {
	master := map[string]any{"ifname": "br0", "ifindex": "10"}
	master["linkinfo"] = map[string]any{
		"info_kind": "bridge",
		"info_data": map[string]any{
			"stp_state": "0", "priority": json.Number(masterPriority), "vlan_filtering": "0",
			"vlan_protocol": "802.1Q", "bridge_id": bridgeID, "root_id": bridgeID,
			"root_port": "0", "root_path_cost": "0", "topology_change": false,
			"topology_change_timer": json.Number("0.01"), "tcn_timer": json.Number("0.02"),
			"gc_timer": json.Number(masterGC), "hello_timer": json.Number("0.03"),
			"hello_time": "200", "max_age": "2000", "ageing_time": "30000",
			"forward_delay": "1500", "fdb_n_learned": json.Number(masterFDB),
		},
	}
	port := map[string]any{"ifname": "port0", "ifindex": "11"}
	if slaveMaster {
		port["master"] = "br0"
	}
	port["linkinfo"] = map[string]any{
		"info_slave_kind": "bridge",
		"info_slave_data": map[string]any{
			"state": json.Number(portState), "priority": "32", "cost": "100",
			"learning": "1", "isolated": "0", "hold_timer": json.Number(portHold),
			"message_age_timer": json.Number(portMsg), "forward_delay_timer": json.Number(portFD),
			"fdb_n_learned": json.Number(portFDB),
		},
	}
	veth := map[string]any{"ifname": "veth0", "ifindex": "12",
		"linkinfo": map[string]any{"info_kind": "veth", "info_data": map[string]any{"gc_timer": "9", "stp_state": "1"}}}
	return []row{master, port, veth}
}

func TestBridgeTelemetryNormalization(t *testing.T) {
	a := bridgeLinks("15.02", "5", "0.11", "0.04", "0.05", "6", "3", "32768", "8000.020000000001", true)
	b := bridgeLinks("29.99", "9", "0.99", "0.88", "0.77", "12", "3", "32768", "8000.020000000001", true)
	normalizeBridgeTelemetry(a)
	normalizeBridgeTelemetry(b)
	if safeJSON(a) != safeJSON(b) {
		t.Fatal("volatile bridge telemetry broke stable inventory")
	}
	master := object(object(a[0]["linkinfo"])["info_data"])
	priority, ok := number(master["priority"])
	if text(master, "bridge_id") != "8000.020000000001" || text(master, "vlan_protocol") != "802.1Q" ||
		!ok || priority != 32768 || truth(master["topology_change"]) {
		t.Fatalf("bridge configuration changed: %v", master)
	}
	portData := object(object(a[1]["linkinfo"])["info_slave_data"])
	if n, ok := number(portData["state"]); !ok || n != 3 || text(portData, "learning") != "1" ||
		text(portData, "cost") != "100" || text(a[1], "master") != "br0" {
		t.Fatalf("port state/configuration/membership changed: %v %v", a[1], portData)
	}
	veth := object(object(a[2]["linkinfo"])["info_data"])
	if text(veth, "gc_timer") != "9" || text(veth, "stp_state") != "1" {
		t.Fatalf("non-bridge opaque data normalized: %v", veth)
	}
	// Configuration, state and membership changes remain visible.
	c := bridgeLinks("15.02", "5", "0.11", "0.04", "0.05", "6", "3", "32769", "8000.020000000001", true)
	normalizeBridgeTelemetry(c)
	if safeJSON(a) == safeJSON(c) {
		t.Fatal("bridge priority change was hidden")
	}
	d := bridgeLinks("15.02", "5", "0.11", "0.04", "0.05", "6", "2", "32768", "8000.020000000001", true)
	normalizeBridgeTelemetry(d)
	if safeJSON(a) == safeJSON(d) {
		t.Fatal("port state change was hidden")
	}
	e := bridgeLinks("15.02", "5", "0.11", "0.04", "0.05", "6", "3", "32768", "8000.020000000001", false)
	normalizeBridgeTelemetry(e)
	if safeJSON(a) == safeJSON(e) {
		t.Fatal("bridge membership change was hidden")
	}
	// Bridge addition itself remains opaque and invalidates an approval.
	p, inv := specimen()
	p = acceptUnknowns(p, inv)
	inv.Links = append(inv.Links, a...)
	if Plan("guest", p, inv).Decision != "refuse" {
		t.Fatal("bridge addition did not invalidate approval")
	}
}

func TestBridgeTelemetryFingerprintPreservedButTopologyBound(t *testing.T) {
	p, e := specimen()
	e.Links = append(e.Links, bridgeLinks("15.02", "5", "0.11", "0.04", "0.05", "6", "3", "32768", "8000.020000000001", true)...)
	normalizeBridgeTelemetry(e.Links)
	p = acceptUnknowns(p, e)
	other := e
	links := bridgeLinks("29.99", "9", "0.99", "0.88", "0.77", "12", "3", "32768", "8000.020000000001", true)
	normalizeBridgeTelemetry(links)
	other.Links = append(append([]row{}, e.Links[:1]...), links...)
	if Plan("guest", p, other).Decision != "propose" {
		t.Fatal("volatile bridge timers invalidated an otherwise matching approval")
	}
	// Same acceptance must bind the bridge configuration as well as timer noise.
	changed := other
	changed.Links = bridgeLinks("29.99", "9", "0.99", "0.88", "0.77", "12", "3", "32769", "8000.020000000001", true)
	normalizeBridgeTelemetry(changed.Links)
	changed.Links = append(append([]row{}, e.Links[:1]...), changed.Links...)
	if Plan("guest", p, changed).Decision != "refuse" {
		t.Fatal("bridge configuration change did not invalidate approval")
	}
}
