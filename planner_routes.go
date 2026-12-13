package main

import (
	"net/netip"
	"slices"
	"strings"
)

func routeContext(rt row) string {
	copy := make(row)
	for k, v := range rt {
		if k != "dst" && k != "expires" && k != "table" {
			copy[k] = v
		}
	}
	return safeJSON(copy)
}

func (f *familyPlan) routes(report *planReport, p directPolicy, routes []row, i int) {
	splitRows := make(map[int]bool)
	for _, s := range p.Split {
		if f.Readiness != "ready" || strings.Contains(s.Prefixes[0], ":") != (i == 1) {
			continue
		}
		matches := [2]int{-1, -1}
		ambiguous := false
		for j, rt := range routes {
			t, tok := routeTable(rt)
			prefix, valid := routePrefix(rt, i)
			if !tok || t != s.Table || !valid {
				continue
			}
			for k, want := range s.Prefixes {
				if prefix.String() == want {
					if matches[k] >= 0 || !plainRoute(rt) || text(rt, "dev") != s.Device || rt["expires"] != nil {
						ambiguous = true
					}
					matches[k] = j
				}
			}
		}
		if !ambiguous && matches[0] >= 0 && matches[1] >= 0 &&
			routeContext(routes[matches[0]]) == routeContext(routes[matches[1]]) {
			splitRows[matches[0]], splitRows[matches[1]] = true, true
		} else {
			report.issue(f.Family+".split-unmatched", "conflict", f.Family, "Declared split pair is not uniquely matched in the same forwarding context")
		}
	}
	protected := []netip.Prefix{}
	for _, rt := range routes {
		prefix, valid := routePrefix(rt, i)
		t, _ := routeTable(rt)
		if valid && prefix.Bits() != 0 && (t == 255 || connected(rt, i) || routeKind(rt) != "unicast") {
			protected = append(protected, prefix)
		}
	}
	for j, rt := range routes {
		if defaultRoute(rt, i) {
			if routeDenial(rt) {
				report.issue(f.Family+".route-denial", "conflict", f.Family, "A non-unicast default cannot be assumed preserved")
			} else if !plainRoute(rt) {
				report.issue(f.Family+".route-form", "unknown", f.Family, "Unmodeled route attributes may affect routing")
			}
			continue
		}
		prefix, valid := routePrefix(rt, i)
		if !valid {
			report.issue(f.Family+".route-form", "unknown", f.Family, "Unmodeled route attributes may affect routing")
			continue
		}
		t, _ := routeTable(rt)
		kind := "preserve-specific"
		switch {
		case t == 255 || routeKind(rt) == "local" || routeKind(rt) == "broadcast":
			kind = "preserve-local"
		case connected(rt, i):
			kind = "preserve-connected"
		case splitRows[j]:
			kind = "override-split"
		case scoped(prefix, false):
			kind = "preserve-scoped"
		case f.Readiness == "ready" && slices.Contains(p.Overrides, prefix.String()):
			if plainRoute(rt) && !scoped(prefix, true) && !slices.ContainsFunc(protected, prefix.Overlaps) {
				kind = "override-specific"
			} else {
				report.issue(f.Family+".override-protected", "conflict", f.Family, "Exact override overlaps protected routing or cannot be verified off-link")
			}
		}
		if !plainRoute(rt) && kind == "preserve-specific" {
			report.issue(f.Family+".route-form", "unknown", f.Family, "Unmodeled route attributes may affect routing")
		}
		if routeDenial(rt) && kind == "preserve-specific" {
			report.issue(f.Family+".route-denial", "conflict", f.Family, "A non-unicast specific route cannot be assumed preserved")
		}
		f.Actions = append(f.Actions, planAction{kind, prefix.String()})
	}
	for _, prefix := range strings.Fields([]string{"127.0.0.0/8 169.254.0.0/16 224.0.0.0/4", "::1/128 fe80::/10 ff00::/8"}[i]) {
		f.Actions = append(f.Actions, planAction{"preserve-scoped", prefix})
	}
	slices.SortFunc(f.Actions, func(a, b planAction) int {
		if a.Prefix != b.Prefix {
			return strings.Compare(a.Prefix, b.Prefix)
		}
		return strings.Compare(a.Kind, b.Kind)
	})
	f.Actions = slices.Compact(f.Actions)
}
