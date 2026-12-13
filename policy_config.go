package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
)

type splitDefault struct {
	Table    uint32
	Device   string
	Prefixes [2]string
}

type directPolicy struct {
	Interface   string
	Mark, Table uint32
	Priorities  [3]uint32
	Overrides   []string
	Split       []splitDefault
	Accept      map[string]string `json:"-"`
}

var (
	policyName      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,62}$`)
	deviceName      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)
	acceptID        = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,127}$`)
	fingerprintText = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func uintValue(v any) (uint32, bool) {
	n, ok := v.(int64)
	return uint32(n), ok && n >= 0 && n <= 0xffffffff
}

func policyPrefix(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	return p, err == nil && p.Bits() > 0 && p == p.Masked() && !p.Addr().Is4In6() && p.String() == s
}

func parsePolicies(data string) (map[string]directPolicy, error) {
	if len(data) > maxConfig || !utf8.ValidString(data) {
		return nil, fmt.Errorf("invalid policy file size or encoding")
	}
	var doc map[string]any
	if _, err := toml.Decode(data, &doc); err != nil {
		return nil, err
	}
	tables, ok := doc["policies"].(map[string]any)
	if !ok || len(tables) == 0 || len(doc) != 2 || doc["version"] != int64(1) {
		return nil, fmt.Errorf("expected version = 1 and nonempty policies")
	}
	out := make(map[string]directPolicy)
	for name, raw := range tables {
		m, ok := raw.(map[string]any)
		if !ok || !policyName.MatchString(name) {
			return nil, fmt.Errorf("invalid policy table %q", name)
		}
		p, err := parsePolicy(m)
		if err != nil {
			return nil, fmt.Errorf("policy %q: %w", name, err)
		}
		out[name] = p
	}
	return out, nil
}

func parsePolicy(m map[string]any) (p directPolicy, err error) {
	p.Interface, _ = m["interface"].(string)
	var markOK, tableOK bool
	p.Mark, markOK = uintValue(m["mark"])
	p.Table, tableOK = uintValue(m["table"])
	priorities, _ := m["priorities"].([]any)
	if !deviceName.MatchString(p.Interface) || !markOK || p.Mark == 0 || !tableOK || !usableTable(p.Table) || len(priorities) != 3 {
		return p, fmt.Errorf("requires interface, nonzero mark, non-reserved table and three priorities")
	}
	for i, v := range priorities {
		n, ok := uintValue(v)
		if !ok || n == 0 || n >= 32766 || (i > 0 && n != p.Priorities[i-1]+1) {
			return p, fmt.Errorf("priorities must be consecutive, greater than 0 and below 32766")
		}
		p.Priorities[i] = n
	}
	for k, v := range m {
		switch k {
		case "interface", "mark", "table", "priorities":
		case "overrides":
			a, ok := v.([]any)
			if !ok {
				return p, fmt.Errorf("overrides must be an array")
			}
			for _, item := range a {
				s, _ := item.(string)
				if _, ok := policyPrefix(s); !ok || slices.Contains(p.Overrides, s) {
					return p, fmt.Errorf("invalid or duplicate exact override %q", s)
				}
				p.Overrides = append(p.Overrides, s)
			}
			slices.Sort(p.Overrides)
		case "split":
			a, ok := v.([]map[string]any)
			if !ok || len(a) > 2 {
				return p, fmt.Errorf("split requires array-of-tables, at most one per family")
			}
			for _, m := range a {
				t, ok := uintValue(m["table"])
				d, _ := m["device"].(string)
				pair, _ := m["prefixes"].([]any)
				if len(m) != 3 || !ok || t == p.Table || (t != 254 && !usableTable(t)) ||
					!deviceName.MatchString(d) || d == p.Interface || len(pair) != 2 {
					return p, fmt.Errorf("invalid split declaration")
				}
				x, _ := pair[0].(string)
				y, _ := pair[1].(string)
				if y < x {
					x, y = y, x
				}
				if !((x == "0.0.0.0/1" && y == "128.0.0.0/1") || (x == "8000::/1" && y == "::/1")) ||
					(len(p.Split) > 0 && strings.Contains(p.Split[0].Prefixes[0], ":") == strings.Contains(x, ":")) {
					return p, fmt.Errorf("split prefixes must be exact complementary /1s, one pair per family")
				}
				p.Split = append(p.Split, splitDefault{t, d, [2]string{x, y}})
			}
			slices.SortFunc(p.Split, func(a, b splitDefault) int { return strings.Compare(a.Prefixes[0], b.Prefixes[0]) })
		case "accept":
			a, ok := v.(map[string]any)
			if !ok {
				return p, fmt.Errorf("accept must be a table")
			}
			p.Accept = make(map[string]string)
			for id, v := range a {
				s, _ := v.(string)
				if !acceptID.MatchString(id) || !fingerprintText.MatchString(s) {
					return p, fmt.Errorf("invalid acceptance ID or fingerprint")
				}
				p.Accept[id] = s
			}
		default:
			return p, fmt.Errorf("unknown key %q", k)
		}
	}
	return p, nil
}

func usableTable(n uint32) bool { return n > 0 && (n < 253 || n > 255) }
