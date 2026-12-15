package config

import (
	"strings"
	"testing"
)

func TestGuestNamedSelections(t *testing.T) {
	const profile = `version = 2
reserved = true
uid = 65534
gid = 65534
initial = "a1"
selections = ["a1", "b1", "a2"]
`
	policies := func() map[string]DirectPolicy {
		a := DirectPolicy{Interface: "a", Mark: 0xb701, Table: 707, Priorities: [3]uint32{17070, 17071, 17072},
			AcceptScope: 2, Accept: map[string]string{"socket-writers": "v2-" + strings.Repeat("a", 64)}}
		b, a2 := a, a
		b.Interface, b.Mark, b.Table, b.Priorities = "b", 0xb702, 708, [3]uint32{17080, 17081, 17082}
		a2.Mark = 0xb703
		return map[string]DirectPolicy{"a1": a, "b1": b, "a2": a2}
	}
	parse := func(text string, p map[string]DirectPolicy) (GuestProfile, error) {
		return parseGuestWithPolicies(text, func() (map[string]DirectPolicy, error) { return p, nil })
	}
	g, err := parse(profile, policies())
	if err != nil || len(g.Selections) != 3 || g.Policy.Mark != 0xb701 ||
		g.Selections[0].Slot != g.Selections[2].Slot || g.Selections[1].Slot == g.Selections[0].Slot {
		t.Fatalf("unexpected named profile: %+v; %v", g, err)
	}
	blocked := policies()
	for name, p := range blocked {
		p.BlockUnavailable = true
		blocked[name] = p
	}
	if g, err := parse(profile, blocked); err != nil || !g.Policy.BlockUnavailable || !g.Selections[0].Policy.BlockUnavailable {
		t.Fatalf("blocking named profile refused: %+v; %v", g, err)
	}
	for _, bad := range []string{
		strings.Replace(profile, `"a1"`, `"missing"`, 1),
		strings.Replace(profile, `, "b1"`, "", 1),
		strings.Replace(profile, `"a2"`, `"b1"`, 1),
		strings.Replace(profile, "uid = 65534", "uid = 1234", 1),
		profile + "mark = 42\n",
	} {
		if _, err := parse(bad, policies()); err == nil {
			t.Errorf("accepted invalid profile %q", bad)
		}
	}
	for name, modify := range map[string]func(*DirectPolicy){
		"shared mark":     func(p *DirectPolicy) { p.Mark = 0xb701 },
		"shared table":    func(p *DirectPolicy) { p.Table = 707 },
		"shared priority": func(p *DirectPolicy) { p.Priorities[0] = 17072 },
		"no scope":        func(p *DirectPolicy) { p.AcceptScope = 0 },
		"no acceptance":   func(p *DirectPolicy) { p.Accept = nil },
		"override":        func(p *DirectPolicy) { p.Overrides = []string{"203.0.113.0/24"} },
		"split":           func(p *DirectPolicy) { p.Split = []SplitDefault{{Table: 42}} },
		"mixed semantics": func(p *DirectPolicy) { p.BlockUnavailable = true },
	} {
		t.Run(name, func(t *testing.T) {
			p := policies()
			b := p["b1"]
			modify(&b)
			p["b1"] = b
			if _, err := parse(profile, p); err == nil {
				t.Fatal("accepted invalid selection")
			}
		})
	}
}
