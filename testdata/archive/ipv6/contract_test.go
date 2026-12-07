package main

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

// These are scripted observations, not an ACK protocol or kernel ownership
// mechanism. A matching value does not establish the creation incarnation.
type contractObject[T comparable] struct {
	value T
	owner string
}

type contractSlot[T comparable] struct {
	object *contractObject[T]
}

type contractHook struct {
	request                  ipv6Request
	namespace, link, profile string
}

type contractPlacement struct {
	profile             string
	protected, hostIPv4 bool
}

type contractScript struct {
	createFault, faultAt string // reject, lost-ack, wrong-readback, foreign
	replacement          string // matching foreign replacement after staging
	withdrawFault        string // detach-pending, rule-lost-ack, rule-readback
	observerLost, stop   bool   // before release
}

type contractBackend struct {
	contractScript
	trace          []string
	operands       []any
	open, released bool
	route          contractSlot[ipv6RouteIntent]
	rule           contractSlot[ipv6RuleIntent]
	hook           contractSlot[contractHook]
}

func (b *contractBackend) record(event string) { b.trace = append(b.trace, event) }

const contractOwner = "this exclusive creation"

func contractOwned[T comparable](slot *contractSlot[T], value T) bool {
	return slot.object != nil && *slot.object == (contractObject[T]{value, contractOwner})
}

func contractCreate[T comparable](b *contractBackend, name string, slot *contractSlot[T], value T) bool {
	b.record("create-exclusive-" + name)
	b.operands = append(b.operands, value)
	if slot.object != nil || b.faultAt == name && b.createFault == "reject" {
		return false
	}
	slot.object = &contractObject[T]{value, contractOwner}
	if b.faultAt == name && b.createFault == "lost-ack" {
		slot.object.owner = "ambiguous"
		return false
	}
	b.record("ack-" + name)
	if b.faultAt == name {
		switch b.createFault {
		case "wrong-readback":
			// Even a known creation incarnation is not enough if the
			// current operand does not match.
			var wrong T
			slot.object.value = wrong
		case "foreign":
			slot.object.owner = "foreign"
		}
	}
	b.record("read-" + name)
	return contractOwned(slot, value)
}

func contractWithdraw[T comparable](b *contractBackend, name string, slot *contractSlot[T], value T) bool {
	b.record("verify-" + name)
	if slot.object == nil {
		b.record("absent-" + name)
		return true
	}
	if !contractOwned(slot, value) {
		b.record("preserve-" + name)
		return false
	}
	b.record("remove-" + name)
	b.operands = append(b.operands, value)
	if name == "hook" && b.withdrawFault == "detach-pending" {
		b.record("pending-hook")
		return false
	}
	if name == "rule" && b.withdrawFault == "rule-lost-ack" {
		// Script an ambiguous removal; do not conclude absence.
		b.record("uncertain-rule")
		return false
	}
	b.record("removed-ack-" + name)
	if name != "rule" || b.withdrawFault != "rule-readback" {
		slot.object = nil
	}
	if slot.object != nil {
		b.record("read-present-" + name)
		return false
	}
	b.record("read-absence-" + name)
	return true
}

type contractInput struct {
	request      ipv6Request
	start, fresh ipv6Snapshot
	now          func() time.Time
	beforeUse    func(*ipv6Snapshot)
	placement    contractPlacement
}

// Test-only serial lifecycle. Fresh evidence is a trusted synthetic baseline
// projection: it omits only this attempt's staging effects, which are checked
// separately against exact typed operands and creation identity.
func contractLifecycle(b *contractBackend, in contractInput) (ipv6Plan, ipv6Reason) {
	const maxAge, margin = 30 * time.Second, 2 * time.Second
	closeEntry := func() { b.open = false; b.record("close") }
	closeEntry()
	b.record("admit")
	p, why := planIPv6(in.request, in.start, in.now(), maxAge, margin)
	if why != ipv6Admitted {
		return p, why
	}
	h := contractHook{in.request, p.Namespace, p.Link, p.Profile}
	defer func() {
		closeEntry()
		// One bounded attempt; pending hook status never gates rule removal.
		contractWithdraw(b, "hook", &b.hook, h)
		if contractWithdraw(b, "rule", &b.rule, p.Rule) {
			contractWithdraw(b, "route", &b.route, p.Route)
		}
	}()
	if !contractCreate(b, "route", &b.route, p.Route) ||
		!contractCreate(b, "rule", &b.rule, p.Rule) ||
		!contractCreate(b, "hook", &b.hook, h) {
		return p, why
	}
	if in.beforeUse != nil {
		in.beforeUse(&in.fresh)
	}
	switch b.replacement {
	case "hook":
		b.hook.object.owner = "foreign"
	case "rule":
		b.rule.object.owner = "foreign"
	case "route":
		b.route.object.owner = "foreign"
	}
	b.record("placement")
	if in.placement != (contractPlacement{p.Profile, true, true}) {
		return p, why
	}
	b.record("revalidate")
	now := in.now()
	fresh, decision := planIPv6(in.request, in.fresh, now, maxAge, margin)
	originalDeadline := p.UseBefore
	freshDeadline := fresh.UseBefore
	fresh.UseBefore = originalDeadline // compare all typed operands and identities
	if b.observerLost || b.stop || !now.Before(originalDeadline) || !now.Before(freshDeadline) ||
		!in.fresh.ObservedAt.After(in.start.ObservedAt) ||
		decision != ipv6Admitted || fresh != p ||
		in.start.M1Mask != in.fresh.M1Mask || in.start.ExternalMask != in.fresh.ExternalMask ||
		!contractOwned(&b.route, p.Route) || !contractOwned(&b.rule, p.Rule) ||
		!contractOwned(&b.hook, h) {
		return p, why
	}
	b.open, b.released = true, true
	b.record("release-fixed-probe")
	// The successful serial run now receives a stop; no process was launched.
	b.record("stop")
	return p, why
}

func TestIPv6LifecycleContract(t *testing.T) {
	const (
		admit  = "close admit"
		route  = " create-exclusive-route ack-route read-route"
		rule   = " create-exclusive-rule ack-rule read-rule"
		hook   = " create-exclusive-hook ack-hook read-hook"
		stage  = admit + route + rule + hook
		check  = " placement revalidate"
		run    = " release-fixed-probe stop"
		close  = " close"
		dHook  = " verify-hook remove-hook removed-ack-hook read-absence-hook"
		dRule  = " verify-rule remove-rule removed-ack-rule read-absence-rule"
		dRoute = " verify-route remove-route removed-ack-route read-absence-route"
		clean  = close + dHook + dRule + dRoute
	)
	for _, tc := range []struct {
		name, trace string
		script      contractScript
		change      func(*contractInput, *time.Time)
		refusal     ipv6Reason
		released    bool
		// Expected final object owners, in hook/rule/route order.
		residue [3]string
	}{
		{name: "success", trace: stage + check + run + clean, released: true},
		{name: "M1 enabled", trace: admit, refusal: ipv6Placement, change: func(in *contractInput, _ *time.Time) {
			in.start.LegacyReactiveM1 = ipv6Yes
		}},
		{name: "M1 unknown", trace: admit, refusal: ipv6Placement, change: func(in *contractInput, _ *time.Time) {
			in.start.LegacyReactiveM1 = ipv6State(0)
		}},
		{name: "unprotected placement", trace: stage + " placement" + clean, change: func(in *contractInput, _ *time.Time) {
			in.placement.protected = false
		}},
		{name: "IPv4 not host policy", trace: stage + " placement" + clean, change: func(in *contractInput, _ *time.Time) {
			in.placement.hostIPv4 = false
		}},
		{name: "different request evidence", trace: stage + check + clean, change: func(in *contractInput, _ *time.Time) {
			in.fresh.For.Priority++
		}},
		{name: "link incarnation drift", trace: stage + check + clean, change: func(in *contractInput, _ *time.Time) {
			in.fresh.Link = "replacement-link"
		}},
		{name: "source operand drift", trace: stage + check + clean, change: func(in *contractInput, _ *time.Time) {
			in.fresh.Addresses[0].IP = netip.MustParseAddr("2400::3")
		}},
		{name: "reservation drift without operand change", trace: stage + check + clean, change: func(in *contractInput, _ *time.Time) {
			in.fresh.ExternalMask |= 1
		}},
		{name: "stale evidence", trace: stage + check + clean, change: func(in *contractInput, now *time.Time) {
			in.fresh.ObservedAt = now.Add(-time.Minute)
		}},
		{name: "replayed admission evidence", trace: stage + check + clean, change: func(in *contractInput, _ *time.Time) {
			in.fresh.ObservedAt = in.start.ObservedAt
		}},
		{name: "observer lost", trace: stage + check + clean, script: contractScript{observerLost: true}},
		{name: "stop before release", trace: stage + check + clean, script: contractScript{stop: true}},
		{name: "original deadline cannot be renewed in place", trace: stage + check + clean, change: func(in *contractInput, now *time.Time) {
			in.beforeUse = func(fresh *ipv6Snapshot) {
				*now = now.Add(10 * time.Second)
				fresh.ObservedAt = *now
				fresh.Addresses[0].Preference.Until = now.Add(time.Minute)
			}
		}},
		{name: "partial stage", trace: admit + route + " create-exclusive-rule close verify-hook absent-hook verify-rule absent-rule" + dRoute,
			script: contractScript{faultAt: "rule", createFault: "reject"}},
		{name: "wrong route readback", trace: admit + route + " close verify-hook absent-hook verify-rule absent-rule verify-route preserve-route",
			script: contractScript{faultAt: "route", createFault: "wrong-readback"}, residue: [3]string{"", "", contractOwner}},
		{name: "matching rule without create ACK", trace: admit + route + " create-exclusive-rule close verify-hook absent-hook verify-rule preserve-rule",
			script: contractScript{faultAt: "rule", createFault: "lost-ack"}, residue: [3]string{"", "ambiguous", contractOwner}},
		{name: "matching foreign hook at readback", trace: stage + " close verify-hook preserve-hook" + dRule + dRoute,
			script: contractScript{faultAt: "hook", createFault: "foreign"}, residue: [3]string{"foreign"}},
		{name: "matching foreign hook before release", trace: stage + check + " close verify-hook preserve-hook" + dRule + dRoute,
			script: contractScript{replacement: "hook"}, residue: [3]string{"foreign"}},
		{name: "matching foreign rule before release", trace: stage + check + close + dHook + " verify-rule preserve-rule",
			script: contractScript{replacement: "rule"}, residue: [3]string{"", "foreign", contractOwner}},
		{name: "matching foreign route before release", trace: stage + check + close + dHook + dRule + " verify-route preserve-route",
			script: contractScript{replacement: "route"}, residue: [3]string{"", "", "foreign"}},
		{name: "pending detach does not block containment", trace: stage + check + run + " close verify-hook remove-hook pending-hook" + dRule + dRoute,
			script: contractScript{withdrawFault: "detach-pending"}, released: true, residue: [3]string{contractOwner}},
		{name: "uncertain rule withdrawal retains route", trace: stage + check + close + dHook + " verify-rule remove-rule uncertain-rule",
			script: contractScript{observerLost: true, withdrawFault: "rule-lost-ack"}, residue: [3]string{"", contractOwner, contractOwner}},
		{name: "rule withdrawal ACK without absence retains route", trace: stage + check + run + close + dHook + " verify-rule remove-rule removed-ack-rule read-present-rule",
			script: contractScript{withdrawFault: "rule-readback"}, released: true, residue: [3]string{"", contractOwner, contractOwner}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, start, now := ipv6PlanFixture()
			prefix := netip.MustParsePrefix("2606:4700::1111/128")
			want := ipv6Plan{
				Profile: "explicit", Namespace: "ns-incarnation", Link: "link-incarnation",
				Route:     ipv6RouteIntent{Table: 1718, Prefix: prefix, IfIndex: 7, Gateway: netip.MustParseAddr("fe80::1"), Source: netip.MustParseAddr("2400::2"), OnLink: true},
				Rule:      ipv6RuleIntent{Table: 1718, Priority: 100, Destination: prefix, Mark: 0x10000, Mask: 0xffffffff, LocalOutputOnly: true},
				UseBefore: now.Add(10 * time.Second),
			}
			_, fresh, _ := ipv6PlanFixture() // independent slices
			fresh.ObservedAt = now
			in := contractInput{
				request: req, start: start, fresh: fresh, now: func() time.Time { return now },
				placement: contractPlacement{"explicit", true, true},
			}
			if tc.change != nil {
				tc.change(&in, &now)
			}
			b := contractBackend{contractScript: tc.script}
			got, reason := contractLifecycle(&b, in)
			wantReason := ipv6Admitted
			if tc.refusal != "" {
				want, wantReason = ipv6Plan{}, tc.refusal
			}
			if got != want || reason != wantReason {
				t.Fatalf("plan %+v (%s), want %+v (%s)", got, reason, want, wantReason)
			}
			if b.open || b.released != tc.released || !reflect.DeepEqual(b.trace, strings.Fields(tc.trace)) {
				t.Fatalf("open=%t released=%t (want %t)\ntrace: %s\n want: %s", b.open, b.released, tc.released, strings.Join(b.trace, " "), tc.trace)
			}
			wantHook := contractHook{req, want.Namespace, want.Link, want.Profile}
			var operands []any
			for _, event := range strings.Fields(tc.trace) {
				switch event {
				case "create-exclusive-route", "remove-route":
					operands = append(operands, want.Route)
				case "create-exclusive-rule", "remove-rule":
					operands = append(operands, want.Rule)
				case "create-exclusive-hook", "remove-hook":
					operands = append(operands, wantHook)
				}
			}
			if !reflect.DeepEqual(b.operands, operands) {
				t.Errorf("effect operands: got %+v, want %+v", b.operands, operands)
			}
			wantRoute := want.Route
			if tc.script.createFault == "wrong-readback" {
				wantRoute = ipv6RouteIntent{}
			}
			contractResidue(t, "route", b.route, tc.residue[2], wantRoute)
			contractResidue(t, "rule", b.rule, tc.residue[1], want.Rule)
			contractResidue(t, "hook", b.hook, tc.residue[0], wantHook)
		})
	}
}

func contractResidue[T comparable](t *testing.T, name string, slot contractSlot[T], owner string, value T) {
	t.Helper()
	if owner == "" {
		if slot.object != nil {
			t.Errorf("%s unexpectedly remains: %+v", name, slot.object)
		}
		return
	}
	want := contractObject[T]{value, owner}
	if slot.object == nil || *slot.object != want {
		t.Errorf("%s residue: got %+v, want %+v", name, slot.object, want)
	}
}
