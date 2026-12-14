package routing

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/dkartachov/byway/internal/config"
)

func testRows(s string) []row {
	rr := decodeRows([]byte(s), false)
	if rr == nil {
		panic(s)
	}
	return rr
}
func specimen() (config.DirectPolicy, Inventory) {
	p := config.DirectPolicy{Interface: "a", Mark: 0xb701, Table: 707, Priorities: [3]uint32{17070, 17071, 17072}}
	e := Inventory{Boot: "boot", Namespace: "namespace", Stable: true, NFT: []row{},
		Links: testRows(`[{"ifname":"a","ifindex":3,"address":"02:00:00:00:00:01","link_type":"ether","flags":["UP","LOWER_UP"],"operstate":"UP","link_index":4}]`),
		Addresses: testRows(`[{"ifname":"a","ifindex":3,"addr_info":[
			{"family":"inet","local":"192.0.2.2","scope":"global","valid_life_time":4294967295},
			{"family":"inet6","local":"2001:db8:1::2","scope":"global","temporary":true,"valid_life_time":300}]}]`)}
	e.Families[0].Routes = testRows(`[
		{"dst":"default","gateway":"192.0.2.1","dev":"a","metric":10},
		{"dst":"192.0.2.0/24","dev":"a","scope":"link","protocol":"kernel"},
		{"dst":"203.0.113.0/24","gateway":"198.51.100.1","dev":"vpn"},
		{"dst":"127.0.0.1","dev":"lo","type":"local","table":"local"}]`)
	e.Families[1].Routes = testRows(`[
		{"dst":"default","gateway":"fe80::1","dev":"a","metric":10,"pref":"medium"},
		{"dst":"2001:db8:1::/64","dev":"a","protocol":"kernel","metric":256},
		{"dst":"fe80::/64","dev":"a","protocol":"kernel","metric":256}]`)
	for i := range e.Families {
		e.Families[i].Rules = testRows(`[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"}]`)
	}
	return p, e
}

func acceptUnknowns(p config.DirectPolicy, e Inventory) config.DirectPolicy {
	p.Accept = make(map[string]string)
	for _, issue := range Plan("guest", p, e).Issues {
		if issue.Fingerprint != "" {
			p.Accept[issue.ID] = issue.Fingerprint
		}
	}
	return p
}

func TestReadinessAndResources(t *testing.T) {
	cases := []struct {
		name                        string
		change                      func(*Inventory)
		v4, v6, decision, resources string
	}{
		{"dual", func(*Inventory) {}, "ready", "ready", "propose", "vacant"},
		{"single", func(e *Inventory) { e.Families[1].Routes = []row{} }, "ready", "absent", "propose", "vacant"},
		{"absent", func(e *Inventory) { e.Links = []row{} }, "absent", "absent", "refuse", "vacant"},
		{"missing inventory", func(e *Inventory) { e.Families[1].Routes = nil }, "ready", "unknown", "refuse", "unknown"},
		{"ambiguous gateway", func(e *Inventory) {
			e.Families[0].Routes = append(e.Families[0].Routes, testRows(`[{"dst":"default","gateway":"192.0.2.3","dev":"a","metric":10}]`)...)
		}, "unknown", "ready", "refuse", "vacant"},
		{"expired", func(e *Inventory) { e.Families[1].Routes[0]["expires"] = json.Number("0") }, "ready", "unknown", "refuse", "vacant"},
		{"tentative", func(e *Inventory) { object(e.Addresses[0]["addr_info"].([]any)[1])["tentative"] = true }, "ready", "unknown", "refuse", "vacant"},
		{"stale", func(e *Inventory) { e.Stable = false }, "unknown", "unknown", "refuse", "unknown"},
		{"used table", func(e *Inventory) {
			e.Families[0].Routes = append(e.Families[0].Routes, testRows(`[{"dst":"default","gateway":"192.0.2.1","dev":"a","table":707}]`)...)
		}, "ready", "ready", "refuse", "collision"},
		{"used priority", func(e *Inventory) {
			e.Families[1].Rules = append(e.Families[1].Rules, testRows(`[{"src":"all","priority":17071,"table":"main"}]`)...)
		}, "ready", "ready", "refuse", "collision"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, e := specimen()
			c.change(&e)
			r := Plan("guest", acceptUnknowns(p, e), e)
			if r.Families[0].Readiness != c.v4 || r.Families[1].Readiness != c.v6 || r.Decision != c.decision ||
				r.Resources.State != c.resources || r.Authority != "planner-only" || r.Ownership != "unproven" {
				t.Fatalf("%+v", r)
			}
			if r.Decision == "refuse" && (r.Families[0].Effective != "none" || r.Families[1].Effective != "none") {
				t.Fatal(r.Families)
			}
			if c.name == "single" && (r.Families[0].Effective != "direct" || r.Families[1].Effective != "ambient") {
				t.Fatal(r.Families)
			}
		})
	}
}

func TestCompatibility(t *testing.T) {
	const nftChain = `[{"chain":{"family":"inet","table":"filter","name":"output","type":"filter","hook":"output","prio":0,"policy":"accept"}},{"rule":{"family":"inet","table":"filter","chain":"output","expr":EXPR}}]`
	cases := []struct {
		name, id, kind string
		change         func(*Inventory)
	}{
		{"socket unknown", "socket-writers", "unknown", func(*Inventory) {}},
		{"socket known", "socket-writer-overlap", "conflict", func(e *Inventory) { e.SocketWriters = []socketWriter{{0x1234, true}} }},
		{"masked later inactive family", "ipv6.mark-reader", "conflict", func(e *Inventory) {
			e.Families[1].Routes = []row{}
			e.Families[1].Rules = append(e.Families[1].Rules, testRows(`[{"priority":32800,"src":"all","fwmark":"0xb700","fwmask":"0xff00","table":100}]`)...)
		}},
		{"inverted zero", "ipv4.mark-reader", "conflict", func(e *Inventory) {
			e.Families[0].Rules = append(e.Families[0].Rules, testRows(`[{"priority":45000,"not":true,"src":"all","fwmark":"0x0/0xff00","table":100}]`)...)
		}},
		{"other masked mark", "ipv4.foreign-routing", "unknown", func(e *Inventory) {
			e.Families[0].Rules = append(e.Families[0].Rules, testRows(`[{"priority":200,"not":true,"src":"all","fwmark":"0xd000","fwmask":"0xff00","table":100}]`)...)
		}},
		{"simple denied", "nft-preserved-denial", "preserved", func(e *Inventory) {
			e.NFT = testRows(strings.Replace(nftChain, "EXPR", `[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},{"counter":{"packets":1,"bytes":52}},{"drop":null}]`, 1))
		}},
		{"packet writer", "packet-writer-overlap", "conflict", func(e *Inventory) {
			e.NFT = testRows(strings.Replace(nftChain, "EXPR", `[{"mangle":{"key":{"meta":{"key":"mark"}},"value":4660}}]`, 1))
		}},
		{"computed writer", "packet-writer", "unknown", func(e *Inventory) {
			e.NFT = testRows(strings.Replace(nftChain, "EXPR", `[{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"ct":{"key":"mark"}}}}]`, 1))
		}},
		{"masked mark denial", "packet-mark-denial", "conflict", func(e *Inventory) {
			e.NFT = testRows(strings.Replace(nftChain, "EXPR", `[{"match":{"op":"==","left":{"&":[{"meta":{"key":"mark"}},65280]},"right":0}},{"counter":null},{"drop":null}]`, 1))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, e := specimen()
			c.change(&e)
			if r := Plan("guest", p, e); r.Decision != "refuse" {
				t.Fatal(r)
			}
			r := Plan("guest", acceptUnknowns(p, e), e)
			found := false
			for _, issue := range r.Issues {
				if issue.ID == c.id && issue.Kind == c.kind {
					found = true
				}
			}
			if !found || (r.Decision == "refuse") != (c.kind == "conflict") {
				t.Fatal(r)
			}
		})
	}
}

func TestRoutes(t *testing.T) {
	p, e := specimen()
	e.Families[0].Routes = append(e.Families[0].Routes, testRows(`[
		{"dst":"0.0.0.0/1","dev":"vpn","gateway":"198.51.100.1","metric":42},
		{"dst":"128.0.0.0/1","dev":"vpn","gateway":"198.51.100.1","metric":42}]`)...)
	action := func(r Report, prefix string) string {
		for _, a := range r.Families[0].Actions {
			if a.Prefix == prefix {
				return a.Kind
			}
		}
		return ""
	}
	r := Plan("preserve", p, e)
	if action(r, "203.0.113.0/24") != "preserve-specific" || action(r, "0.0.0.0/1") != "preserve-specific" {
		t.Fatal(r)
	}
	p.Overrides = []string{"127.0.0.1/32", "169.254.0.0/16", "192.0.2.0/24", "203.0.113.0/24"}
	p.Split = []config.SplitDefault{{Table: 254, Device: "vpn", Prefixes: [2]string{"0.0.0.0/1", "128.0.0.0/1"}}}
	r = Plan("override", p, e)
	for prefix, want := range map[string]string{
		"203.0.113.0/24": "override-specific", "0.0.0.0/1": "override-split", "128.0.0.0/1": "override-split",
		"192.0.2.0/24": "preserve-connected", "169.254.0.0/16": "preserve-scoped", "127.0.0.1/32": "preserve-local",
	} {
		if action(r, prefix) != want {
			t.Errorf("%s: got %q; want %q", prefix, action(r, prefix), want)
		}
	}
	e.Families[0].Routes[5]["metric"] = json.Number("43")
	r = Plan("guest", acceptUnknowns(p, e), e)
	if r.Decision != "refuse" || action(r, "0.0.0.0/1") != "preserve-specific" {
		t.Fatal(r)
	}
}

func TestFingerprint(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*config.DirectPolicy, *Inventory)
	}{
		{"policy", func(p *config.DirectPolicy, e *Inventory) { p.Mark++ }},
		{"namespace", func(p *config.DirectPolicy, e *Inventory) { e.Namespace += "new" }},
		{"boot", func(p *config.DirectPolicy, e *Inventory) { e.Boot += "new" }},
		{"device", func(p *config.DirectPolicy, e *Inventory) { e.Links[0]["link_index"] = json.Number("9") }},
		{"route", func(p *config.DirectPolicy, e *Inventory) { e.Families[0].Routes[2]["gateway"] = "198.51.100.2" }},
		{"rules", func(p *config.DirectPolicy, e *Inventory) { e.Families[1].Rules[1]["protocol"] = "kernel" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, e := specimen()
			p = acceptUnknowns(p, e)
			r := Plan("guest", p, e)
			if r.Decision != "propose" || r.Compatibility != "assumed" || safeJSON(r) != safeJSON(Plan("guest", p, e)) {
				t.Fatal(r)
			}
			if Plan("other", p, e).Decision != "refuse" {
				t.Fatal("name not bound")
			}
			c.change(&p, &e)
			if Plan("guest", p, e).Decision != "refuse" {
				t.Fatal("stale acceptance")
			}
		})
	}
	p, e := specimen()
	e.Families[1].Routes[0]["expires"] = json.Number("9")
	normalizeLifetime(e.Families[1].Routes[0], "expires")
	e.NFT = testRows(`[{"counter":{"family":"inet","table":"test","name":"x","packets":3,"bytes":100}}]`)
	normalizeNFT(e.NFT)
	p = acceptUnknowns(p, e)
	e.Families[1].Routes[0]["expires"] = json.Number("5")
	normalizeLifetime(e.Families[1].Routes[0], "expires")
	e.NFT = testRows(`[{"counter":{"family":"inet","table":"test","name":"x","packets":4,"bytes":200}}]`)
	normalizeNFT(e.NFT)
	if Plan("guest", p, e).Decision != "propose" {
		t.Fatal("counter or ticking lifetime invalidated acceptance")
	}
}

func TestBoundedDumpCopy(t *testing.T) {
	var b boundedDump
	src := io.LimitReader(strings.NewReader(strings.Repeat("x", dumpLimit+1)), dumpLimit+1)
	n, err := io.Copy(&b, src)
	if n != dumpLimit || b.buf.Len() != dumpLimit || err == nil {
		t.Fatalf("copied %d bytes, buffer %d bytes, err %v", n, b.buf.Len(), err)
	}
}

func TestFixedHelperSelection(t *testing.T) {
	var checked []string
	got := selectHelper(func(path string) error {
		checked = append(checked, path)
		if path == "/usr/sbin/ip" {
			return errors.New("symlink")
		}
		return nil
	}, "/usr/sbin/ip", "/usr/bin/ip")
	if got != "/usr/bin/ip" || strings.Join(checked, ",") != "/usr/sbin/ip,/usr/bin/ip" {
		t.Fatalf("selected %q after checking %v", got, checked)
	}
	p, e := specimen()
	e.IPHelperUnavailable, e.NFTHelperUnavailable = true, true
	report := Plan("guest", p, e)
	for _, id := range []string{"ip-helper-unavailable", "nft-helper-unavailable"} {
		found := false
		for _, issue := range report.Issues {
			if issue.ID == id && issue.Fingerprint == "" {
				found = true
			}
		}
		if !found {
			t.Errorf("no non-acceptance diagnostic for %s", id)
		}
	}
}

func TestInterfaceAndUnavailableFamilyActions(t *testing.T) {
	p, e := specimen()
	p.Overrides = []string{"203.0.113.0/24"}
	p.Split = []config.SplitDefault{{Table: 254, Device: "vpn", Prefixes: [2]string{"0.0.0.0/1", "128.0.0.0/1"}}}
	e.Families[0].Routes = testRows(`[
		{"dst":"203.0.113.0/24","gateway":"198.51.100.1","dev":"vpn"},
		{"dst":"0.0.0.0/1","dev":"vpn"},{"dst":"128.0.0.0/1","dev":"vpn"}]`)
	r := Plan("guest", p, e)
	if r.Interface != "a" || r.IfIndex != 3 || r.Families[0].Readiness != "absent" {
		t.Fatal(r)
	}
	specific := 0
	for _, action := range r.Families[0].Actions {
		if !strings.HasPrefix(action.Kind, "preserve-") {
			t.Fatal(action)
		}
		if action.Kind == "preserve-specific" {
			specific++
		}
	}
	if specific != 3 {
		t.Fatal(r.Families[0].Actions)
	}
	e.Links = append(e.Links, e.Links[0])
	if r = Plan("guest", p, e); r.IfIndex != 0 || r.Families[0].Readiness != "unknown" {
		t.Fatal(r)
	}
}

func TestGuestIPRuleRendering(t *testing.T) {
	rows := testRows(`[{"priority":32764,"src":"all","table":"main","suppress_prefixlen":0},
		{"priority":32765,"not":null,"src":"all","fwmark":"0xca6c","table":"51820"}]`)
	for _, r := range rows {
		normalizeRule(r)
	}
	if n, ok := number(rows[0]["suppress_prefixlength"]); !ok || n != 0 ||
		hasKey(rows[0], "not") || !truth(rows[1]["not"]) || hasKey(rows[0], "suppress_prefixlen") {
		t.Fatal(rows)
	}
}

func TestGuestExactSubtractionAndOrdering(t *testing.T) {
	r := RouteObject{Family: 0, Kind: "selector", Table: 707, Priority: 32761, Mark: 0xb701}
	owned := row{"priority": "32761", "src": "all", "table": "707", "fwmark": "0xb701"}
	foreign := row{"priority": "32766", "src": "all", "table": "main"}
	baseline := Inventory{Stable: true, Families: [2]familyEvidence{{Routes: []row{}, Rules: []row{owned, foreign}}, {Routes: []row{}, Rules: []row{}}}}
	e, found, err := SubtractOwned(baseline, []RouteObject{r})
	if err != nil || len(found) != 1 || safeJSON(e.Families[0].Rules) != safeJSON([]row{foreign}) ||
		len(baseline.Families[0].Rules) != 2 {
		t.Fatalf("wrong subtraction: %+v %+v %v", e, found, err)
	}
	for _, changed := range [][]row{
		{foreign}, {owned, owned, foreign},
		{{"priority": "32761", "src": "all", "table": "707", "fwmark": "0xb701", "fwmask": "0xff00"}},
		{{"priority": "32761", "src": "all", "table": "707", "fwmark": "0xb701", "oif": "b"}},
	} {
		e := baseline
		e.Families[0].Rules = changed
		if _, _, err := SubtractOwned(e, []RouteObject{r}); err == nil {
			t.Fatalf("unverified object subtracted: %v", changed)
		}
		if _, _, err := SubtractOwned(e, found); err == nil {
			t.Fatalf("changed journal object subtracted: %v", changed)
		}
	}
	p := config.DirectPolicy{Mark: r.Mark, Table: r.Table, Interface: "b", Priorities: [3]uint32{32760, 32761, 32762}}
	rs := DesiredObjects(p, Report{IfIndex: 2, Families: [2]familyPlan{{Effective: "ambient"}, {Effective: "direct", Gateway: "fe80::1"}}})
	for _, r := range rs {
		if r.Family != 1 {
			t.Fatal("absent family leaked a staged object")
		}
		m := r.message(true)
		if flags := binary.NativeEndian.Uint16(m[6:8]); flags&(unix.NLM_F_EXCL|unix.NLM_F_CREATE) != (unix.NLM_F_EXCL|unix.NLM_F_CREATE) ||
			flags&unix.NLM_F_REPLACE != 0 {
			t.Fatal("routing request not exclusive")
		}
	}
	if len(rs) < 3 || rs[0].Kind != "route" || rs[len(rs)-2].Kind != "exception" || rs[len(rs)-1].Kind != "selector" {
		t.Fatal("unsafe routing staging order")
	}
}

func TestSubtractSlotsPreservesForeignEvidenceAndBindsDeletion(t *testing.T) {
	aRow := row{"table": "707", "dev": "a"}
	bRow := row{"table": "708", "dev": "b"}
	aForeign := row{"table": "main", "dev": "a", "dst": "192.0.2.0/24"}
	bForeign := row{"table": "main", "dev": "b", "dst": "198.51.100.0/24"}
	a := RouteObject{Family: 0, Kind: "route", Table: 707, Lease: "a", Seen: aRow}
	b := RouteObject{Family: 0, Kind: "route", Table: 708, Lease: "b", Seen: bRow}
	e := Inventory{Stable: true, Families: [2]familyEvidence{
		{Routes: []row{aForeign, aRow, bForeign, bRow}, Rules: []row{}},
		{Routes: []row{}, Rules: []row{}},
	}}
	f, found, err := SubtractSlots(e, []RouteObject{a, b}, nil)
	if err != nil || len(found) != 2 || safeJSON(f.Families[0].Routes) != safeJSON([]row{aForeign, bForeign}) {
		t.Fatalf("union subtraction removed foreign evidence or left owned objects: %+v %v", f, err)
	}
	e.Families[0].Routes = []row{aForeign, bRow, bForeign}
	aDeleted := map[uint32][2]bool{707: {true, false}}
	if _, got, err := SubtractSlots(e, []RouteObject{a, b}, aDeleted); err != nil || len(got) != 1 || got[0].Table != b.Table {
		t.Fatalf("witnessed slot deletion refused: %+v %v", got, err)
	}
	for _, invalid := range []map[uint32][2]bool{{708: {true, false}}, {707: {false, true}}} {
		if _, _, err := SubtractSlots(e, []RouteObject{a, b}, invalid); err == nil {
			t.Fatal("deletion evidence from another slot/family excused missing route")
		}
	}
	e.Families[0].Routes = append(e.Families[0].Routes, aRow)
	if _, _, err := SubtractSlots(e, []RouteObject{a, b}, aDeleted); err == nil {
		t.Fatal("reappearing route after witnessed removal was accepted")
	}
}

func TestGuestFixedForeignWireGuardShape(t *testing.T) {
	p := config.DirectPolicy{Mark: 0xb701, Interface: "b", Priorities: [3]uint32{32760, 32761, 32762}}
	local := row{"priority": "0", "src": "all", "table": "local"}
	main := row{"priority": "32766", "src": "all", "table": "main"}
	suppress := row{"priority": "32764", "src": "all", "table": "main", "suppress_prefixlength": "0"}
	tunnel := row{"priority": "32765", "src": "all", "table": "51820", "not": true, "fwmark": "0xca6c"}
	def := row{"dst": "default", "dev": "wg0", "table": "51820", "flags": []any{}}
	e := Inventory{
		Links: []row{{"ifname": "wg0", "ifindex": "42", "linkinfo": map[string]any{"info_kind": "wireguard"}}},
		Families: [2]familyEvidence{{Rules: []row{local, suppress, tunnel, main}, Routes: []row{def}},
			{Rules: []row{local, main}, Routes: []row{}}},
	}
	if err := CheckForeign(p, e); err != nil {
		t.Fatal(err)
	}
	info := e.Links[0]["linkinfo"].(map[string]any)
	info["info_kind"] = "amneziawg"
	if err := CheckForeign(p, e); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"", "tun", "awg", "amneziawg-go", "AmneziaWG"} {
		info["info_kind"] = kind
		if err := CheckForeign(p, e); err == nil {
			t.Fatalf("same-name link with kind %q admitted", kind)
		}
	}
	info["info_kind"] = "amneziawg"
	for _, invalid := range []any{nil, "0", "bogus", "2147483648"} {
		e.Links[0]["ifindex"] = invalid
		if err := CheckForeign(p, e); err == nil {
			t.Fatalf("invalid interface index %v admitted", invalid)
		}
	}
	e.Links[0]["ifindex"] = "42"
	for _, duplicate := range []row{{"ifname": "other", "ifindex": "42"}, {"ifname": "wg0", "ifindex": "43"}} {
		e.Links = append(e.Links, duplicate)
		if err := CheckForeign(p, e); err == nil {
			t.Fatal("duplicate interface identity admitted")
		}
		e.Links = e.Links[:1]
	}
	e.Families[0].Routes = append(e.Families[0].Routes, row{"dst": "192.0.2.0/24", "dev": "wg0", "table": "51820"})
	if err := CheckForeign(p, e); err == nil {
		t.Fatal("later tunnel-specific prefix would be overridden")
	}
	e.Families[0].Routes = e.Families[0].Routes[:1]
	tunnel["priority"] = "32759"
	if err := CheckForeign(p, e); err == nil {
		t.Fatal("early tunnel rule could hide direct selector")
	}
	tunnel["priority"] = "32765"
	tunnel["fwmask"] = "0xff00"
	if err := CheckForeign(p, e); err == nil {
		t.Fatal("unreviewed masked rule admitted")
	}
}

func TestQuickTunnelShapeDoesNotExemptNFT(t *testing.T) {
	for _, kind := range []string{"wireguard", "amneziawg"} {
		t.Run(kind, func(t *testing.T) {
			p, e := specimen()
			p.AcceptScope = 2
			e.Links = append(e.Links, row{"ifname": "wg0", "ifindex": "42", "linkinfo": map[string]any{"info_kind": kind}})
			e.Families[0].Rules = append(e.Families[0].Rules, testRows(`[
				{"priority":32764,"src":"all","table":"main","suppress_prefixlength":0},
				{"priority":32765,"src":"all","table":51820,"not":true,"fwmark":"0xca6c"}]`)...)
			e.Families[0].Routes = append(e.Families[0].Routes, row{"dst": "default", "dev": "wg0", "table": "51820"})
			e.NFT = testRows(`[
				{"chain":{"family":"ip","table":"wg-quick-wg0","name":"premangle","type":"filter","hook":"prerouting","prio":-150,"policy":"accept"}},
				{"rule":{"family":"ip","table":"wg-quick-wg0","chain":"premangle","expr":[
					{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"udp"}},
					{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"ct":{"key":"mark"}}}}]}}
			]`)
			if err := CheckForeign(p, e); err != nil {
				t.Fatal(err)
			}
			report := Plan("guest", p, e)
			found := map[string]bool{}
			for _, i := range report.Issues {
				if i.Kind == "unknown" && len(i.Fingerprint) == 64 && i.Accepted != nil && !*i.Accepted {
					found[i.ID] = true
				}
			}
			if report.Decision != "refuse" || !found["packet-writer"] || !found["nft-unsupported"] {
				t.Fatalf("quick-chain evidence was not retained: %+v", report.Issues)
			}
		})
	}
}
