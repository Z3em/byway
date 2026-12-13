package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func testRows(s string) []row {
	rr := decodeRows([]byte(s), false)
	if rr == nil {
		panic(s)
	}
	return rr
}
func specimen() (directPolicy, inventory) {
	p := directPolicy{Interface: "a", Mark: 0xb701, Table: 707, Priorities: [3]uint32{17070, 17071, 17072}}
	e := inventory{Boot: "boot", Namespace: "namespace", Stable: true, NFT: []row{},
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

func acceptUnknowns(p directPolicy, e inventory) directPolicy {
	p.Accept = make(map[string]string)
	for _, issue := range plan("guest", p, e).Issues {
		if issue.Fingerprint != "" {
			p.Accept[issue.ID] = issue.Fingerprint
		}
	}
	return p
}

func TestReadinessAndResources(t *testing.T) {
	cases := []struct {
		name                        string
		change                      func(*inventory)
		v4, v6, decision, resources string
	}{
		{"dual", func(*inventory) {}, "ready", "ready", "propose", "vacant"},
		{"single", func(e *inventory) { e.Families[1].Routes = []row{} }, "ready", "absent", "propose", "vacant"},
		{"absent", func(e *inventory) { e.Links = []row{} }, "absent", "absent", "refuse", "vacant"},
		{"missing inventory", func(e *inventory) { e.Families[1].Routes = nil }, "ready", "unknown", "refuse", "unknown"},
		{"ambiguous gateway", func(e *inventory) {
			e.Families[0].Routes = append(e.Families[0].Routes, testRows(`[{"dst":"default","gateway":"192.0.2.3","dev":"a","metric":10}]`)...)
		}, "unknown", "ready", "refuse", "vacant"},
		{"expired", func(e *inventory) { e.Families[1].Routes[0]["expires"] = json.Number("0") }, "ready", "unknown", "refuse", "vacant"},
		{"tentative", func(e *inventory) { object(e.Addresses[0]["addr_info"].([]any)[1])["tentative"] = true }, "ready", "unknown", "refuse", "vacant"},
		{"stale", func(e *inventory) { e.Stable = false }, "unknown", "unknown", "refuse", "unknown"},
		{"used table", func(e *inventory) {
			e.Families[0].Routes = append(e.Families[0].Routes, testRows(`[{"dst":"default","gateway":"192.0.2.1","dev":"a","table":707}]`)...)
		}, "ready", "ready", "refuse", "collision"},
		{"used priority", func(e *inventory) {
			e.Families[1].Rules = append(e.Families[1].Rules, testRows(`[{"src":"all","priority":17071,"table":"main"}]`)...)
		}, "ready", "ready", "refuse", "collision"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, e := specimen()
			c.change(&e)
			r := plan("guest", acceptUnknowns(p, e), e)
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
		change         func(*inventory)
	}{
		{"socket unknown", "socket-writers", "unknown", func(*inventory) {}},
		{"socket known", "socket-writer-overlap", "conflict", func(e *inventory) { e.SocketWriters = []socketWriter{{0x1234, true}} }},
		{"masked later inactive family", "ipv6.mark-reader", "conflict", func(e *inventory) {
			e.Families[1].Routes = []row{}
			e.Families[1].Rules = append(e.Families[1].Rules, testRows(`[{"priority":32800,"src":"all","fwmark":"0xb700","fwmask":"0xff00","table":100}]`)...)
		}},
		{"inverted zero", "ipv4.mark-reader", "conflict", func(e *inventory) {
			e.Families[0].Rules = append(e.Families[0].Rules, testRows(`[{"priority":45000,"not":true,"src":"all","fwmark":"0x0/0xff00","table":100}]`)...)
		}},
		{"other masked mark", "ipv4.foreign-routing", "unknown", func(e *inventory) {
			e.Families[0].Rules = append(e.Families[0].Rules, testRows(`[{"priority":200,"not":true,"src":"all","fwmark":"0xd000","fwmask":"0xff00","table":100}]`)...)
		}},
		{"simple denied", "nft-preserved-denial", "preserved", func(e *inventory) {
			e.NFT = testRows(strings.Replace(nftChain, "EXPR", `[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},{"counter":{"packets":1,"bytes":52}},{"drop":null}]`, 1))
		}},
		{"packet writer", "packet-writer-overlap", "conflict", func(e *inventory) {
			e.NFT = testRows(strings.Replace(nftChain, "EXPR", `[{"mangle":{"key":{"meta":{"key":"mark"}},"value":4660}}]`, 1))
		}},
		{"computed writer", "packet-writer", "unknown", func(e *inventory) {
			e.NFT = testRows(strings.Replace(nftChain, "EXPR", `[{"mangle":{"key":{"meta":{"key":"mark"}},"value":{"ct":{"key":"mark"}}}}]`, 1))
		}},
		{"masked mark denial", "packet-mark-denial", "conflict", func(e *inventory) {
			e.NFT = testRows(strings.Replace(nftChain, "EXPR", `[{"match":{"op":"==","left":{"&":[{"meta":{"key":"mark"}},65280]},"right":0}},{"counter":null},{"drop":null}]`, 1))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, e := specimen()
			c.change(&e)
			if r := plan("guest", p, e); r.Decision != "refuse" {
				t.Fatal(r)
			}
			r := plan("guest", acceptUnknowns(p, e), e)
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
	action := func(r planReport, prefix string) string {
		for _, a := range r.Families[0].Actions {
			if a.Prefix == prefix {
				return a.Kind
			}
		}
		return ""
	}
	r := plan("preserve", p, e)
	if action(r, "203.0.113.0/24") != "preserve-specific" || action(r, "0.0.0.0/1") != "preserve-specific" {
		t.Fatal(r)
	}
	p.Overrides = []string{"127.0.0.1/32", "169.254.0.0/16", "192.0.2.0/24", "203.0.113.0/24"}
	p.Split = []splitDefault{{254, "vpn", [2]string{"0.0.0.0/1", "128.0.0.0/1"}}}
	r = plan("override", p, e)
	for prefix, want := range map[string]string{
		"203.0.113.0/24": "override-specific", "0.0.0.0/1": "override-split", "128.0.0.0/1": "override-split",
		"192.0.2.0/24": "preserve-connected", "169.254.0.0/16": "preserve-scoped", "127.0.0.1/32": "preserve-local",
	} {
		if action(r, prefix) != want {
			t.Errorf("%s: got %q; want %q", prefix, action(r, prefix), want)
		}
	}
	e.Families[0].Routes[5]["metric"] = json.Number("43")
	r = plan("guest", acceptUnknowns(p, e), e)
	if r.Decision != "refuse" || action(r, "0.0.0.0/1") != "preserve-specific" {
		t.Fatal(r)
	}
}

func TestFingerprint(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*directPolicy, *inventory)
	}{
		{"policy", func(p *directPolicy, e *inventory) { p.Mark++ }},
		{"namespace", func(p *directPolicy, e *inventory) { e.Namespace += "new" }},
		{"boot", func(p *directPolicy, e *inventory) { e.Boot += "new" }},
		{"device", func(p *directPolicy, e *inventory) { e.Links[0]["link_index"] = json.Number("9") }},
		{"route", func(p *directPolicy, e *inventory) { e.Families[0].Routes[2]["gateway"] = "198.51.100.2" }},
		{"rules", func(p *directPolicy, e *inventory) { e.Families[1].Rules[1]["protocol"] = "kernel" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, e := specimen()
			p = acceptUnknowns(p, e)
			r := plan("guest", p, e)
			if r.Decision != "propose" || r.Compatibility != "assumed" || safeJSON(r) != safeJSON(plan("guest", p, e)) {
				t.Fatal(r)
			}
			if plan("other", p, e).Decision != "refuse" {
				t.Fatal("name not bound")
			}
			c.change(&p, &e)
			if plan("guest", p, e).Decision != "refuse" {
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
	if plan("guest", p, e).Decision != "propose" {
		t.Fatal("counter or ticking lifetime invalidated acceptance")
	}
}

func TestPolicyFile(t *testing.T) {
	b, err := os.ReadFile("example-policies.toml")
	if err != nil {
		t.Fatal(err)
	}
	base := string(b)
	if _, err := parsePolicies(base + `
[[policies.guest.split]]
table = 254
device = "vpn"
prefixes = ["128.0.0.0/1","0.0.0.0/1"]
[policies.guest.accept]
socket-writers = "` + strings.Repeat("a", 64) + `"`); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(base, "version = 1", "version = 2", 1),
		strings.Replace(base, "interface =", "Interface =", 1),
		strings.Replace(base, "overrides = []", `overrides = ["203.0.113.2/24"]`, 1),
		strings.Replace(base, "17071", "17771", 1),
		strings.Replace(base, "707", "254", 1),
		strings.Replace(base, "707", "4294968003", 1),
		strings.Replace(base, "0xb701", "0x10000b701", 1),
		strings.Replace(base, "0xb701", "-1", 1),
		base + "\n[policies.guest.accept]\nsocket-writers = \"invalid\"\n",
		base + "\n[[policies.guest.split]]\ntable=254\ndevice=\"vpn\"\nprefixes=[\"128.0.0.0/1\",\"192.0.0.0/2\"]\n",
	} {
		if _, err := parsePolicies(bad); err == nil {
			t.Fatalf("accepted invalid file: %s", bad)
		}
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
	report := plan("guest", p, e)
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
	p.Split = []splitDefault{{254, "vpn", [2]string{"0.0.0.0/1", "128.0.0.0/1"}}}
	e.Families[0].Routes = testRows(`[
		{"dst":"203.0.113.0/24","gateway":"198.51.100.1","dev":"vpn"},
		{"dst":"0.0.0.0/1","dev":"vpn"},{"dst":"128.0.0.0/1","dev":"vpn"}]`)
	r := plan("guest", p, e)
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
	if r = plan("guest", p, e); r.IfIndex != 0 || r.Families[0].Readiness != "unknown" {
		t.Fatal(r)
	}
}
