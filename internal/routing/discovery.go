package routing

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/dkartachov/byway/internal/config"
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

func (f *familyPlan) routes(report *Report, p config.DirectPolicy, routes []row, i int) {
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

func routeKind(r row) string {
	if s := text(r, "type"); s != "" {
		return s
	}
	return "unicast"
}
func routeHopLimit(r row) (uint32, bool) {
	a, ok := r["metrics"].([]any)
	if !ok || len(a) != 1 || len(object(a[0])) != 1 || text(r, "protocol") != "ra" {
		return 0, false
	}
	n, ok := number(object(a[0])["hoplimit"])
	return n, ok && n > 0 && n <= 255
}

func routeDenial(r row) bool {
	switch routeKind(r) {
	case "blackhole", "unreachable", "prohibit":
		return true
	}
	return false
}
func plainRoute(r row) bool {
	if _, present := r["metrics"]; present {
		if _, ok := routeHopLimit(r); !ok {
			return false
		}
	}
	flags, _ := r["flags"].([]any)
	return routeKind(r) == "unicast" && (r["flags"] == nil || len(flags) == 0 && flags != nil) &&
		hasOnly(r, "dst dev gateway table type protocol scope prefsrc metric flags pref expires metrics")
}
func familyAddr(a netip.Addr, i int) bool {
	return a.IsValid() && !a.Is4In6() && a.Zone() == "" && a.Is4() == (i == 0)
}
func routePrefix(r row, i int) (netip.Prefix, bool) {
	s := text(r, "dst")
	if p, err := netip.ParsePrefix(s); err == nil && familyAddr(p.Addr(), i) {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil && familyAddr(a, i) {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}
func defaultRoute(r row, i int) bool {
	if text(r, "dst") == "default" {
		return true
	}
	p, ok := routePrefix(r, i)
	return ok && p.Bits() == 0
}
func connected(r row, i int) bool {
	p, valid := routePrefix(r, i)
	if !valid || p.Bits() == 0 || !plainRoute(r) || text(r, "dev") == "" || r["gateway"] != nil {
		return false
	}
	proto := text(r, "protocol")
	if r["expires"] != nil && zeroOrMissing(r, "expires") {
		return false
	}
	return proto == "kernel" && (text(r, "scope") == "link" || i == 1)
}
func scoped(p netip.Prefix, partial bool) bool {
	check := func(scope string) bool {
		s := netip.MustParsePrefix(scope)
		return partial && p.Overlaps(s) || s.Bits() <= p.Bits() && s.Contains(p.Addr())
	}
	if p.Addr().Is4() {
		return check("127.0.0.0/8") || check("169.254.0.0/16") ||
			check("224.0.0.0/4") || check("0.0.0.0/8") || check("255.255.255.255/32")
	}
	return check("fe80::/10") || check("ff00::/8") || check("::/127") || check("::ffff:0:0/96")
}

func findUplink(links []row, name string) (row, string) {
	var link row
	for _, l := range links {
		if text(l, "ifname") == name {
			if link != nil {
				return nil, "Ambiguous interface identity"
			}
			link = l
		}
	}
	return link, ""
}

func uplinkIndex(link row) uint32 {
	index, ok := number(link["ifindex"])
	if !ok || text(link, "address") == "" || text(link, "link_type") != "ether" {
		return 0
	}
	return index
}

func (f *familyPlan) discover(report *Report, p config.DirectPolicy, e Inventory, i int, link row, linkErr string) {
	family := f.Family
	unknown := func(reason string) { report.issue(family+".readiness", "readiness", family, reason) }
	routes := e.Families[i].Routes
	if e.Links == nil || e.Addresses == nil || routes == nil {
		unknown("Link, address or route dump unavailable")
		return
	}
	if linkErr != "" {
		unknown(linkErr)
		return
	}
	if link == nil {
		f.Readiness = "absent"
		return
	}
	index := uplinkIndex(link)
	if index == 0 {
		unknown("Unsupported uplink identity")
		return
	}
	if !arrayHas(link["flags"], "UP") || text(link, "operstate") == "DOWN" || text(link, "operstate") == "LOWERLAYERDOWN" {
		f.Readiness = "absent"
		return
	}
	if !arrayHas(link["flags"], "LOWER_UP") {
		unknown("Carrier not verified")
		return
	}
	found, source, uncertain := false, false, false
	for _, l := range e.Addresses {
		if text(l, "ifname") != p.Interface {
			continue
		}
		n, ok := number(l["ifindex"])
		a, aok := l["addr_info"].([]any)
		if found || !ok || n != index || !aok {
			unknown("Address dump does not match uplink identity")
			return
		}
		found = true
		for _, v := range a {
			ar, ok := v.(map[string]any)
			if !ok {
				uncertain = true
				continue
			}
			if text(ar, "family") != []string{"inet", "inet6"}[i] || text(ar, "scope") != "global" {
				continue
			}
			addr, err := netip.ParseAddr(text(ar, "local"))
			if err != nil || !familyAddr(addr, i) || !addr.IsGlobalUnicast() || addr.IsLinkLocalUnicast() {
				uncertain = true
				continue
			}
			if truth(ar["dadfailed"]) {
				continue
			}
			if truth(ar["tentative"]) || arrayHas(ar["flags"], "tentative") {
				uncertain = true
				continue
			}
			if valid, known := number(ar["valid_life_time"]); !known || valid == 0 {
				uncertain = true
				continue
			}
			source = true
		}
	}
	if !found || !source && uncertain {
		unknown("Address coverage or source usability is uncertain")
		return
	}
	if !source {
		f.Readiness = "absent"
		return
	}
	best := ^uint32(0)
	candidate := false
	alternate := false
	for _, rt := range routes {
		if !defaultRoute(rt, i) {
			continue
		}
		t, tok := routeTable(rt)
		if !tok {
			unknown("Default route table is not understood")
			return
		}
		if t != 254 {
			alternate = alternate || text(rt, "dev") == p.Interface || rt["nexthops"] != nil || rt["nhid"] != nil
			continue
		}
		if text(rt, "dev") != p.Interface {
			if rt["nexthops"] != nil || rt["nhid"] != nil {
				unknown("A main default has unresolved nexthops")
				return
			}
			continue
		}
		gw, err := netip.ParseAddr(text(rt, "gateway"))
		if !plainRoute(rt) || rt["metrics"] != nil && i != 1 || err != nil || !familyAddr(gw, i) ||
			(!gw.IsGlobalUnicast() && !(i == 1 && gw.IsLinkLocalUnicast())) {
			unknown("Unsupported uplink default")
			return
		}
		if rt["expires"] != nil {
			valid, ok := number(rt["expires"])
			if !ok || valid == 0 {
				unknown("Uplink default is expiring or expiry is unrecognized")
				return
			}
		} else if text(rt, "protocol") == "ra" {
			unknown("RA default has no verified expiry")
			return
		}
		onlink := i == 1 && gw.IsLinkLocalUnicast()
		for _, c := range routes {
			t, ok := routeTable(c)
			if ok && t == 254 && text(c, "dev") == p.Interface && connected(c, i) {
				prefix, _ := routePrefix(c, i)
				onlink = onlink || prefix.Contains(gw)
			}
		}
		if !onlink {
			unknown("Gateway has no verified on-link context")
			return
		}
		metric, ok := number(rt["metric"])
		if rt["metric"] != nil && !ok {
			unknown("Unrecognized route metric")
			return
		}
		if !candidate || metric < best {
			candidate, best, f.Gateway = true, metric, gw.String()
			f.HopLimit, _ = routeHopLimit(rt)
		} else if metric == best {
			h, _ := routeHopLimit(rt)
			if f.Gateway != gw.String() || f.HopLimit != h {
				f.Gateway = ""
			}
		}
	}
	if !candidate {
		if alternate {
			unknown("Uplink default may exist only in an unsupported forwarding table")
			return
		}
		f.Readiness = "absent"
		return
	}
	if f.Gateway == "" {
		unknown("Best-metric gateways are ambiguous")
		return
	}
	f.Readiness = "ready"
	f.Actions = append(f.Actions, planAction{Kind: "direct-default"})
}
