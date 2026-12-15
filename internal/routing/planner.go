package routing

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/dkartachov/byway/internal/config"
)

type row map[string]any

// Nil dumps denote unavailable evidence; an empty non-nil dump was observed.
type familyEvidence struct{ Routes, Rules []row }
type Inventory struct {
	deadline                                  uint64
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
	HopLimit  uint32       `json:"hoplimit,omitempty"`
	Actions   []planAction `json:"actions"`
}
type resourcePlan struct {
	Mark       uint32    `json:"mark"`
	Table      uint32    `json:"table"`
	Priorities [3]uint32 `json:"priorities"`
	State      string    `json:"state"`
}
type Report struct {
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

const plannerVersion = 1 // original full-inventory fingerprint domain

// CanWaitForUplink permits an owner to start without any direct selector,
// but not to treat an unknown or incompatible uplink as positively absent.
func (r Report) CanWaitForUplink() bool {
	if r.Resources.State != "vacant" || r.Families[0].Readiness != "absent" || r.Families[1].Readiness != "absent" {
		return false
	}
	for _, issue := range r.Issues {
		if issue.ID != "no-ready-family" && (issue.Kind != "unknown" || issue.Accepted == nil || !*issue.Accepted) {
			return false
		}
	}
	return true
}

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
	return config.Uint32(v)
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

func (r *Report) issue(id, kind, family, reason string) {
	for _, issue := range r.Issues {
		if issue.ID == id {
			return
		}
	}
	r.Issues = append(r.Issues, planIssue{ID: id, Kind: kind, Family: family, Reason: reason})
}

func Plan(name string, p config.DirectPolicy, e Inventory) Report {
	return PlanScoped(name, p, e, ForeignScope{})
}

func PlanScoped(name string, p config.DirectPolicy, e Inventory, scope ForeignScope) Report {
	r := Report{Version: plannerVersion, Policy: name, Interface: p.Interface, Decision: "refuse", Authority: "planner-only",
		Ownership: "unproven", Compatibility: "bounded", Resources: resourcePlan{p.Mark, p.Table, p.Priorities, "vacant"},
		Issues: []planIssue{}}
	var proof foreignProof
	compatible := false
	stable := e.Stable && e.Boot != "" && e.Namespace != ""
	var strictErr error
	if stable {
		candidate, err := proveForeignRules(p, e, scope)
		if err == nil {
			err = candidate.checkTables(e)
		}
		if err == nil {
			proof, compatible = candidate, true
		} else {
			strictErr = err
		}
	}
	if !stable {
		r.issue("snapshot-unverified", "readiness", "", "Inventory is incomplete, changing, or lacks boot/namespace identity")
		r.Resources.State = "unknown"
	}
	if p.BlockUnavailable && stable && strictErr != nil {
		family := ""
		var shape *shapeError
		if errors.As(strictErr, &shape) {
			family = shape.family
		}
		r.issue("foreign-shape", "conflict", family, strictErr.Error())
	}
	if e.IPHelperUnavailable {
		r.issue("ip-helper-unavailable", "readiness", "", "No trusted native ip executable at /usr/bin/ip or /usr/sbin/ip")
	}
	if e.NFTHelperUnavailable {
		r.issue("nft-helper-unavailable", "unknown", "", "No trusted native nft executable at /usr/sbin/nft or /usr/bin/nft")
	}
	link, linkErr := findUplink(e.Links, p.Interface)
	if stable && linkErr == "" {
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
		if stable {
			fp.discover(&r, p, e, i, link, linkErr)
			if routes := e.Families[i].Routes; routes != nil {
				fp.routes(&r, p, routes, i)
			}
		}
		r.routingRules(p, e.Families[i], family, proof.unreachable[i])
		r.Families[i] = fp
	}
	r.firewall(p.Mark, e.NFT)
	if r.Families[0].Readiness != "ready" && r.Families[1].Readiness != "ready" {
		r.issue("no-ready-family", "readiness", "", "No address family is verified ready")
	}
	slices.SortFunc(r.Issues, func(a, b planIssue) int { return strings.Compare(a.ID, b.ID) })
	// Policy acceptance itself is excluded. Unknown ID and version domain-separate
	// otherwise identical evidence so any opt-in applies to one interaction.
	// The detached empty-auxiliary shape has its own review domain so approvals
	// issued before this alternative was recognized cannot authorize it.
	hDomain := []any{plannerVersion, name, p, e}
	if proof.blockingEmptyAux {
		hDomain = []any{plannerVersion, "blocking-empty-aux", name, p, e}
	}
	h := sha256.Sum256([]byte(safeJSON(hDomain)))
	blocked, unknown, assumed, conflict := false, false, false, false
	for i := range r.Issues {
		it := &r.Issues[i]
		switch it.Kind {
		case "unknown":
			match := false
			if stable && it.ID != "nft-unavailable" && it.ID != "nft-helper-unavailable" {
				it.Fingerprint = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%x:%s", h, it.ID))))
				match = p.Accept[it.ID] == it.Fingerprint
				if scoped, ok := dynamicEvidence(p, e, it.ID, compatible); p.AcceptScope == 2 && ok {
					v2Domain := []any{2, name, p, it.ID, scoped}
					if proof.blockingEmptyAux {
						v2Domain = []any{2, "blocking-empty-aux", name, p, it.ID, scoped}
					}
					v2 := fmt.Sprintf("v2-%x", sha256.Sum256([]byte(safeJSON(v2Domain))))
					match = p.Accept[it.ID] == v2
					it.Fingerprint = v2
				}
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
			if p.BlockUnavailable {
				f.Effective = "none"
				if f.Readiness == "ready" {
					f.Effective = "direct"
				} else if f.Readiness == "absent" {
					f.Effective = "blocked"
				}
			} else {
				f.Effective = "ambient"
				if f.Readiness == "ready" {
					f.Effective = "direct"
				}
			}
		}
	}
	return r
}

func (r *Report) resourceUnknown(family string) {
	if r.Resources.State != "collision" {
		r.Resources.State = "unknown"
	}
	r.issue(family+".resources-unobserved", "resource", family, "Cannot verify vacancy of declared routing slots")
}
func (r *Report) collision(family string) {
	r.Resources.State = "collision"
	r.issue(family+".resource-collision", "resource", family, "Declared table, rule priority or exact rule mark is already in use")
}

func (r *Report) routing(p config.DirectPolicy, e familyEvidence, family string) {
	r.routingRules(p, e, family, nil)
}

func (r *Report) routingRules(p config.DirectPolicy, e familyEvidence, family string, exemptUnreachable map[int]bool) {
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
	for idx, rr := range e.Rules {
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
			if !(exemptUnreachable != nil && exemptUnreachable[idx] && text(rr, "action") == "unreachable") {
				r.issue(family+".rule-denial", "conflict", family, "A foreign routing rule denial cannot be assumed preserved")
			}
		}
		if !stock {
			r.issue(family+".foreign-routing", "unknown", family, "Non-stock policy rules require review of preserved destinations and ambient, active and retired paths")
		}
	}
	if e.Rules != nil && localRules != 1 {
		r.issue(family+".local-routing", "conflict", family, "Stock first local lookup is missing or ambiguous")
	}
}
