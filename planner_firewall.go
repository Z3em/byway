package main

import "net/netip"

func object(v any) row { r, _ := v.(map[string]any); return r }

// Only report preservation for output filter chains composed entirely of
// invariant predicates and terminal drops. Everything else needs coverage.
func (r *planReport) firewall(mark uint32, nft []row) {
	if nft == nil {
		r.issue("nft-unavailable", "unknown", "", "Native nftables ruleset could not be collected")
		return
	}
	type chainID struct{ family, table, name string }
	type chainState struct {
		output, simple, denied bool
		policy                 string
	}
	chains := map[chainID]*chainState{}
	unsupported := false
	writers := make(map[chainID][]uint32)
	firstRule := make(map[chainID]bool)
	for _, entry := range nft {
		if len(entry) != 1 {
			unsupported = true
			continue
		}
		switch {
		case entry["metainfo"] != nil, entry["table"] != nil:
		case entry["chain"] != nil:
			c := object(entry["chain"])
			id := chainID{text(c, "family"), text(c, "table"), text(c, "name")}
			fam := id.family == "ip" || id.family == "ip6" || id.family == "inet"
			chains[id] = &chainState{output: fam && text(c, "hook") == "output",
				simple: fam && text(c, "hook") == "output" && text(c, "type") == "filter" &&
					hasOnly(c, "family table name handle type hook prio policy comment"),
				policy: text(c, "policy")}
		case entry["rule"] != nil:
		default:
			unsupported = true
		}
	}
	// Any unsupported chain can rewrite dependencies before output. In that case
	// do not claim a denial proof from an otherwise simple chain.
	for _, c := range chains {
		if !c.simple && !c.output || c.policy != "accept" && c.policy != "drop" {
			unsupported = true
		}
	}
	for _, entry := range nft {
		if entry["rule"] == nil {
			continue
		}
		rule := object(entry["rule"])
		id := chainID{text(rule, "family"), text(rule, "table"), text(rule, "chain")}
		c := chains[id]
		exprs, ok := rule["expr"].([]any)
		if !ok || c == nil {
			unsupported = true
			continue
		}
		if firstMarkDenial(c.output && !firstRule[id], exprs, mark) {
			r.issue("packet-mark-denial", "conflict", "", "An output drop predicate distinguishes the declared mark from zero")
		}
		simple, drop, unconditional := len(exprs) > 0, false, !firstRule[id] && c.output
		firstRule[id] = true
		for j, v := range exprs {
			x := object(v)
			if len(x) != 1 {
				simple, unconditional = false, false
				continue
			}
			switch {
			case x["match"] != nil:
				simple = simple && invariantMatch(object(x["match"]))
				unconditional = false
			case hasKey(x, "counter"):
			case hasKey(x, "drop"):
				drop = j == len(exprs)-1 && x["drop"] == nil
				unconditional = false
			case x["mangle"] != nil:
				m := object(x["mangle"])
				k := object(m["key"])
				if text(object(k["meta"]), "key") == "mark" {
					n, ok := number(m["value"])
					if ok && unconditional {
						writers[id] = append(writers[id], n)
					} else {
						r.issue("packet-writer", "unknown", "", "Conditional or computed nftables packet-mark write")
					}
				}
				simple, unconditional = false, false
			default:
				simple, unconditional = false, false
			}
		}
		c.simple = c.simple && simple && drop
		c.denied = c.denied || drop
	}
	denied := false
	for _, c := range chains {
		if !c.simple {
			unsupported = true
		}
		denied = denied || c.simple && (c.denied || c.policy == "drop")
	}
	if unsupported {
		r.issue("nft-unsupported", "unknown", "", "Native nftables includes behavior outside invariant output-filter denials")
	} else if denied {
		r.issue("nft-preserved-denial", "preserved", "", "Simple output filter denial remains authoritative for its supported predicates")
	}
	for _, values := range writers {
		for _, value := range values {
			if value != mark {
				r.issue("packet-writer-overlap", "conflict", "", "First unconditional output rule overwrites the declared packet mark when reached")
			} else {
				r.issue("packet-writer-claims-mark", "conflict", "", "First unconditional output rule assigns the declared mark to other traffic when reached")
			}
		}
	}
}

func hasKey(r row, k string) bool { _, ok := r[k]; return ok }

func invariantMatch(m row) bool {
	if !hasOnly(m, "op left right") || (text(m, "op") != "==" && text(m, "op") != "!=") {
		return false
	}
	l := object(m["left"])
	if len(l) != 1 {
		return false
	}
	if meta := object(l["meta"]); len(meta) == 1 {
		value := text(m, "right")
		switch text(meta, "key") {
		case "l4proto":
			return value == "tcp" || value == "udp" || value == "icmp" || value == "ipv6-icmp"
		case "nfproto":
			return value == "ipv4" || value == "ipv6"
		}
	}
	if p := object(l["payload"]); p != nil && hasOnly(p, "protocol field") {
		switch text(p, "protocol") {
		case "ip", "ip6":
			if text(p, "field") != "daddr" {
				return false
			}
			if s, ok := m["right"].(string); ok {
				_, err := netip.ParseAddr(s)
				return err == nil
			}
		case "tcp", "udp":
			n, ok := number(m["right"])
			return text(p, "field") == "dport" && ok && n <= 65535
		}
	}
	return false
}

func firstMarkDenial(first bool, exprs []any, mark uint32) bool {
	if !first || len(exprs) < 2 {
		return false
	}
	tail := object(exprs[len(exprs)-1])
	if len(tail) != 1 || !hasKey(tail, "drop") || tail["drop"] != nil {
		return false
	}
	firstExpr := object(exprs[0])
	m := object(firstExpr["match"])
	n, ok := number(m["right"])
	if len(firstExpr) != 1 || !ok || !hasOnly(m, "left right op") ||
		(text(m, "op") != "==" && text(m, "op") != "!=") {
		return false
	}
	for _, v := range exprs[1 : len(exprs)-1] {
		x := object(v)
		if len(x) != 1 || !hasKey(x, "counter") {
			return false
		}
	}
	l := object(m["left"])
	if len(l) != 1 {
		return false
	}
	mask := ^uint32(0)
	if bits, ok := l["&"].([]any); ok && len(bits) == 2 {
		l = object(bits[0])
		mask, ok = number(bits[1])
		if !ok || len(l) != 1 {
			return false
		}
	}
	meta := object(l["meta"])
	return len(meta) == 1 && text(meta, "key") == "mark" && ((n == 0) != (n == mark&mask))
}
