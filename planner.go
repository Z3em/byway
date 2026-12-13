package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

type row map[string]any

// Nil dumps denote unavailable evidence; an empty non-nil dump was observed.
type familyEvidence struct{ Routes, Rules []row }
type inventory struct {
	IPHelperUnavailable, NFTHelperUnavailable bool
	Boot, Namespace                           string
	Stable                                    bool
	Links, Addresses, NFT                     []row
	Families                                  [2]familyEvidence
	SocketWriters                             []socketWriter // nil means coverage unavailable
}

type socketWriter struct {
	Mark    uint32
	Applies bool // independently established overlap with the proposed socket scope
}

type planIssue struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Reason      string `json:"reason"`
	Family      string `json:"family,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Accepted    *bool  `json:"accepted,omitempty"`
}
type planAction struct {
	Kind   string `json:"kind"`
	Prefix string `json:"prefix,omitempty"`
}
type familyPlan struct {
	Family    string       `json:"family"`
	Readiness string       `json:"readiness"`
	Effective string       `json:"effective"`
	Gateway   string       `json:"gateway,omitempty"`
	Actions   []planAction `json:"actions"`
}
type resourcePlan struct {
	Mark       uint32    `json:"mark"`
	Table      uint32    `json:"table"`
	Priorities [3]uint32 `json:"priorities"`
	State      string    `json:"state"`
}
type planReport struct {
	Version       int           `json:"version"`
	Policy        string        `json:"policy"`
	Interface     string        `json:"interface"`
	IfIndex       uint32        `json:"ifindex"`
	Decision      string        `json:"decision"`
	Authority     string        `json:"authority"`
	Ownership     string        `json:"ownership"`
	Compatibility string        `json:"compatibility"`
	Resources     resourcePlan  `json:"resources"`
	Families      [2]familyPlan `json:"families"`
	Issues        []planIssue   `json:"issues"`
}

const plannerVersion = 1 // bump when evidence interpretation or fingerprints change

func text(r row, k string) string { s, _ := r[k].(string); return s }
func number(v any) (uint32, bool) {
	switch n := v.(type) {
	case json.Number:
		v = string(n)
	}
	if s, ok := v.(string); ok {
		base := 10
		if strings.HasPrefix(s, "0x") {
			base, s = 16, s[2:]
		}
		n, err := strconv.ParseUint(s, base, 32)
		return uint32(n), err == nil
	}
	return uintValue(v)
}
func tableID(v any) (uint32, bool) {
	switch v {
	case "unspec":
		return 0, true
	case "default":
		return 253, true
	case "main":
		return 254, true
	case "local":
		return 255, true
	}
	return number(v)
}
func routeTable(r row) (uint32, bool) {
	if _, ok := r["table"]; !ok {
		return 254, true
	}
	return tableID(r["table"])
}
func hasOnly(r row, allowed string) bool {
	for k := range r {
		if !strings.Contains(" "+allowed+" ", " "+k+" ") {
			return false
		}
	}
	return true
}
func arrayHas(v any, s string) bool {
	a, _ := v.([]any)
	return slices.Contains(a, any(s))
}
func truth(v any) bool { b, _ := v.(bool); return b }
func zeroOrMissing(r row, k string) bool {
	n, ok := number(r[k])
	return r[k] == nil || ok && n == 0
}
func safeJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	} // internal evidence has only JSON types
	return string(b)
}

func (r *planReport) issue(id, kind, family, reason string) {
	for _, issue := range r.Issues {
		if issue.ID == id {
			return
		}
	}
	r.Issues = append(r.Issues, planIssue{ID: id, Kind: kind, Family: family, Reason: reason})
}

func plan(name string, p directPolicy, e inventory) planReport {
	r := planReport{Version: plannerVersion, Policy: name, Interface: p.Interface, Decision: "refuse", Authority: "planner-only",
		Ownership: "unproven", Compatibility: "bounded", Resources: resourcePlan{p.Mark, p.Table, p.Priorities, "vacant"},
		Issues: []planIssue{}}
	if !e.Stable || e.Boot == "" || e.Namespace == "" {
		r.issue("snapshot-unverified", "readiness", "", "Inventory is incomplete, changing, or lacks boot/namespace identity")
		r.Resources.State = "unknown"
	}
	if e.IPHelperUnavailable {
		r.issue("ip-helper-unavailable", "readiness", "", "No trusted native ip executable at /usr/bin/ip or /usr/sbin/ip")
	}
	if e.NFTHelperUnavailable {
		r.issue("nft-helper-unavailable", "unknown", "", "No trusted native nft executable at /usr/sbin/nft or /usr/bin/nft")
	}
	link, linkErr := findUplink(e.Links, p.Interface)
	if e.Stable && e.Boot != "" && e.Namespace != "" && linkErr == "" {
		r.IfIndex = uplinkIndex(link)
	}
	if e.SocketWriters == nil {
		r.issue("socket-writers", "unknown", "", "Socket mark writers (including cgroup programs and application SO_MARK) are not inventoried")
	}
	for _, writer := range e.SocketWriters {
		if writer.Applies && writer.Mark != 0 {
			r.issue("socket-writer-overlap", "conflict", "", "Applicable socket writer can preempt or overwrite Byway classification")
		}
	}
	r.issue("other-packet-hooks", "unknown", "", "Packet paths outside the supported nftables model (including tc, BPF and legacy xtables) are not inventoried")
	for i, family := range []string{"ipv4", "ipv6"} {
		fp := familyPlan{Family: family, Effective: "none", Readiness: "unknown", Actions: []planAction{}}
		if e.Stable && e.Boot != "" && e.Namespace != "" {
			fp.discover(&r, p, e, i, link, linkErr)
			if routes := e.Families[i].Routes; routes != nil {
				fp.routes(&r, p, routes, i)
			}
		}
		r.routing(p, e.Families[i], family)
		r.Families[i] = fp
	}
	r.firewall(p.Mark, e.NFT)
	if r.Families[0].Readiness != "ready" && r.Families[1].Readiness != "ready" {
		r.issue("no-ready-family", "readiness", "", "No address family is verified ready")
	}
	slices.SortFunc(r.Issues, func(a, b planIssue) int { return strings.Compare(a.ID, b.ID) })
	// Policy acceptance itself is excluded. Unknown ID and version domain-separate
	// otherwise identical evidence so any opt-in applies to one interaction.
	h := sha256.Sum256([]byte(safeJSON([]any{plannerVersion, name, p, e})))
	blocked, unknown, assumed, conflict := false, false, false, false
	for i := range r.Issues {
		it := &r.Issues[i]
		switch it.Kind {
		case "unknown":
			match := false
			if e.Stable && e.Boot != "" && e.Namespace != "" && it.ID != "nft-unavailable" && it.ID != "nft-helper-unavailable" {
				it.Fingerprint = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%x:%s", h, it.ID))))
				match = p.Accept[it.ID] == it.Fingerprint
			}
			it.Accepted = &match
			unknown, assumed = unknown || !match, assumed || match
		case "conflict":
			conflict = true
		case "readiness", "resource":
			blocked = true
		}
	}
	switch {
	case conflict:
		r.Compatibility = "conflict"
	case unknown:
		r.Compatibility = "unknown"
	case assumed:
		r.Compatibility = "assumed"
	}
	if !blocked && !unknown && !conflict && r.Resources.State == "vacant" {
		r.Decision = "propose"
		for i := range r.Families {
			f := &r.Families[i]
			f.Effective = "ambient"
			if f.Readiness == "ready" {
				f.Effective = "direct"
			}
		}
	}
	return r
}

func (r *planReport) resourceUnknown(family string) {
	if r.Resources.State != "collision" {
		r.Resources.State = "unknown"
	}
	r.issue(family+".resources-unobserved", "resource", family, "Cannot verify vacancy of declared routing slots")
}
func (r *planReport) collision(family string) {
	r.Resources.State = "collision"
	r.issue(family+".resource-collision", "resource", family, "Declared table, rule priority or exact rule mark is already in use")
}

func (r *planReport) routing(p directPolicy, e familyEvidence, family string) {
	if e.Routes == nil || e.Rules == nil {
		r.resourceUnknown(family)
	}
	for _, rt := range e.Routes {
		t, ok := routeTable(rt)
		if !ok {
			r.resourceUnknown(family)
		} else if t == p.Table {
			r.collision(family)
		}
	}
	localRules := 0
	for _, rr := range e.Rules {
		priority, ok := number(rr["priority"])
		if !ok {
			r.resourceUnknown(family)
		} else if slices.Contains(p.Priorities[:], priority) {
			r.collision(family)
		}
		if target, ok := number(rr["goto"]); ok && slices.Contains(p.Priorities[:], target) {
			r.collision(family)
		}
		t, tableOK := tableID(rr["table"])
		if rr["table"] != nil && !tableOK {
			r.resourceUnknown(family)
		} else if tableOK && t == p.Table {
			r.collision(family)
		}
		if m, present := rr["fwmark"]; present || rr["fwmask"] != nil {
			mark, mok := number(m)
			if !present {
				mok = true
			}
			mask, maskOK := number(rr["fwmask"])
			if rr["fwmask"] == nil {
				// Also tolerate the combined iproute2 rendering.
				mask, maskOK = ^uint32(0), true
				if a, b, yes := strings.Cut(text(rr, "fwmark"), "/"); yes {
					mark, mok = number(a)
					mask, maskOK = number(b)
				}
			}
			if !mok || !maskOK || (rr["not"] != nil && rr["not"] != true && rr["not"] != false) {
				r.issue(family+".mark-reader-unsupported", "unknown", family, "A routing mark predicate could not be decoded")
			} else {
				// Inverting the predicate cannot undo a change in its truth value.
				if mask == ^uint32(0) && mark == p.Mark {
					r.collision(family)
				}
				if (mark&mask == 0) != (mark&mask == p.Mark&mask) {
					r.issue(family+".mark-reader", "conflict", family, "Foreign rule distinguishes zero and the declared mark, including without direct selectors")
				}
			}
		}
		stock := ok && tableOK && text(rr, "src") == "all" && hasOnly(rr, "priority src table protocol")
		if stock && priority == 0 && t == 255 {
			localRules++
		}
		stock = stock && ((priority == 0 && t == 255) || (priority == 32766 && t == 254) || (priority == 32767 && t == 253))
		if text(rr, "action") == "blackhole" || text(rr, "action") == "unreachable" || text(rr, "action") == "prohibit" ||
			text(rr, "type") == "blackhole" || text(rr, "type") == "unreachable" || text(rr, "type") == "prohibit" {
			r.issue(family+".rule-denial", "conflict", family, "A foreign routing rule denial cannot be assumed preserved")
		}
		if !stock {
			r.issue(family+".foreign-routing", "unknown", family, "Non-stock policy rules require review of preserved destinations and ambient, active and retired paths")
		}
	}
	if e.Rules != nil && localRules != 1 {
		r.issue(family+".local-routing", "conflict", family, "Stock first local lookup is missing or ambiguous")
	}
}

func routeKind(r row) string {
	if s := text(r, "type"); s != "" {
		return s
	}
	return "unicast"
}
func routeDenial(r row) bool {
	switch routeKind(r) {
	case "blackhole", "unreachable", "prohibit":
		return true
	}
	return false
}
func plainRoute(r row) bool {
	flags, _ := r["flags"].([]any)
	return routeKind(r) == "unicast" && (r["flags"] == nil || len(flags) == 0 && flags != nil) &&
		hasOnly(r, "dst dev gateway table type protocol scope prefsrc metric flags pref expires")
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

func (f *familyPlan) discover(report *planReport, p directPolicy, e inventory, i int, link row, linkErr string) {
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
		if !plainRoute(rt) || err != nil || !familyAddr(gw, i) ||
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
		} else if metric == best && f.Gateway != gw.String() {
			f.Gateway = ""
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
