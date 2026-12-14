package routing

import (
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDynamicAcceptanceScope(t *testing.T) {
	p, e := specimen()
	addresses := e.Addresses[0]["addr_info"].([]any)
	object(addresses[0])["prefixlen"] = json.Number("24")
	object(addresses[1])["prefixlen"] = json.Number("64")
	addresses = append(addresses, map[string]any{"family": "inet6", "local": "fe80::2", "prefixlen": json.Number("64"), "scope": "link"})
	e.Addresses[0]["addr_info"] = addresses
	e.Families[0].Routes = append(e.Families[0].Routes, testRows(`[{"dst":"192.0.2.2","dev":"a","table":"local","type":"local","protocol":"kernel","scope":"host","prefsrc":"192.0.2.2"}]`)...)
	v1 := acceptUnknowns(p, e)
	p.AcceptScope = 2
	p = acceptUnknowns(p, e)
	for id, fp := range p.Accept {
		if !strings.HasPrefix(fp, "v2-") || fp == v1.Accept[id] {
			t.Fatalf("scope did not produce fresh domain: %s", id)
		}
	}
	if Plan("guest", p, e).Decision != "propose" {
		t.Fatal("initial v2 review refused")
	}
	e.Links[0]["ifindex"] = json.Number("8")
	e.Addresses[0]["ifindex"] = json.Number("8")
	object(addresses[0])["local"] = "192.0.3.2"
	e.Families[0].Routes[0]["gateway"] = "192.0.3.1"
	e.Families[0].Routes[1]["dst"] = "192.0.3.0/24"
	e.Families[0].Routes[4]["dst"], e.Families[0].Routes[4]["prefsrc"] = "192.0.3.2", "192.0.3.2"
	e.Families[1].Routes = e.Families[1].Routes[1:]
	e.Families[1].Routes = append(e.Families[1].Routes, testRows(`[{"type":"multicast","dev":"a","table":"local","dst":"ff00::/8","protocol":"kernel","metric":256,"flags":[],"pref":"medium"}]`)...)
	if r := Plan("guest", p, e); r.Decision != "propose" || r.IfIndex != 8 || r.Families[1].Effective != "ambient" {
		t.Fatalf("v2 did not cover supported live uplink change: %+v", r)
	}
	if Plan("guest", v1, e).Decision != "refuse" {
		t.Fatal("v1 silently accepted drift")
	}
	e.Families[0].Routes[2]["gateway"] = "198.51.100.2"
	if Plan("guest", p, e).Decision != "refuse" {
		t.Fatal("v2 did not bind a foreign specific destination")
	}
}

func TestRALifetimeAndHoplimit(t *testing.T) {
	p, e := specimen()
	ra := e.Families[1].Routes[0]
	ra["protocol"] = "ra"
	ra["metrics"] = []any{map[string]any{"hoplimit": json.Number("64")}}
	if r := Plan("guest", acceptUnknowns(p, e), e); r.Decision != "refuse" || r.Families[1].Readiness != "unknown" {
		t.Fatalf("accepted RA with ambiguous expiry: %+v", r)
	}
	ra["expires"] = json.Number("4")
	r := Plan("guest", acceptUnknowns(p, e), e)
	if r.Decision != "propose" || r.Families[1].HopLimit != 64 {
		t.Fatalf("valid RA metrics were not preserved: %+v", r)
	}
	e.deadline = 42 + leaseWindow
	e.capLifetime(ra["expires"], false)
	if e.Deadline() != 42+leaseWindow {
		t.Fatal("positive lifetime improperly reduced the one-second window")
	}
	e.capLifetime(json.Number("1"), false)
	if e.Deadline() != 0 {
		t.Fatal("rounded upstream expiry incorrectly authorized")
	}
}

func TestLeaseRawBinding(t *testing.T) {
	r := RouteObject{Family: 0, Kind: "route", Table: 707, IfIndex: 5, Gateway: "192.0.2.1", Lease: "bw0123456789abcdef0123456789abcdef"}
	msg := r.routeMessage(true, 23)
	a, ok := attributes(msg[28:])
	lwt, _ := attributes(a[unix.RTA_ENCAP])
	prog, _ := attributes(lwt[2])
	if !ok || attr32(prog[1]) != 23 || string(prog[2]) != r.Lease+"\x00" {
		t.Fatal("exclusive route request not bound to held program FD and name")
	}
	// Linux strips the FD from the dump; a name alone is not provenance.
	a[unix.RTA_ENCAP] = appendRTAttr(nil, 2, appendRTAttr(nil, 2, prog[2]))
	if !matchRawLease(msg[16:28], a, r) {
		t.Fatal("supported raw readback refused")
	}
	a[unix.RTA_OIF] = binary.NativeEndian.AppendUint32(nil, 6)
	if matchRawLease(msg[16:28], a, r) {
		t.Fatal("name-only adoption")
	}
}
