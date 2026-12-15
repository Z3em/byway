package routing

import (
	"net/netip"
	"slices"

	"github.com/dkartachov/byway/internal/config"
)

// Only the bounded owner interaction IDs get a dynamic domain. Other
// unknowns, including opaque nft expressions, keep the full v1 evidence.
func dynamicEvidence(p config.DirectPolicy, e Inventory, id string, compatible bool) (Inventory, bool) {
	switch id {
	case "socket-writers", "other-packet-hooks", "ipv4.foreign-routing", "ipv6.foreign-routing":
	default:
		return e, false
	}
	if !compatible {
		return e, false
	}
	l, reason := findUplink(e.Links, p.Interface)
	if reason != "" || l != nil && !dynamicLink(l) {
		return e, false
	}
	e.Links = slices.DeleteFunc(slices.Clone(e.Links), func(l row) bool { return text(l, "ifname") == p.Interface })
	if e.Addresses == nil {
		return e, false
	}
	var addresses []row
	selected := 0
	for _, a := range e.Addresses {
		if text(a, "ifname") != p.Interface {
			continue
		}
		selected++
		idx, ok := number(a["ifindex"])
		info, aok := a["addr_info"].([]any)
		if !ok || !aok || l == nil || idx != uplinkIndex(l) {
			return e, false
		}
		for _, v := range info {
			ar := object(v)
			ip, err := netip.ParseAddr(text(ar, "local"))
			bits, ok := number(ar["prefixlen"])
			if err != nil || !ok || bits > uint32(ip.BitLen()) || ip.Is4In6() || ip.Zone() != "" ||
				ip.Is4() && text(ar, "family") != "inet" || ip.Is6() && text(ar, "family") != "inet6" {
				return e, false
			}
			addresses = append(addresses, ar)
		}
	}
	if l != nil && selected != 1 {
		return e, false
	}
	e.Addresses = slices.DeleteFunc(slices.Clone(e.Addresses), func(l row) bool {
		return text(l, "ifname") == p.Interface
	})
	for i := range e.Families {
		e.Families[i].Routes = slices.DeleteFunc(slices.Clone(e.Families[i].Routes), func(r row) bool {
			if text(r, "dev") != p.Interface {
				return false
			}
			t, ok := routeTable(r)
			if !ok {
				return false
			}
			if t == 254 && defaultRoute(r, i) {
				return plainRoute(r)
			}
			if text(r, "protocol") != "kernel" || r["gateway"] != nil ||
				!hasOnly(r, "dst dev table type protocol scope prefsrc metric flags pref expires") {
				return false
			}
			flags, _ := r["flags"].([]any)
			if r["flags"] != nil && (flags == nil || len(flags) != 0) ||
				r["expires"] != nil || r["pref"] != nil && text(r, "pref") != "medium" {
				return false
			}
			// A replacement device gets a new kernel multicast entry at
			// the end of the local table. Keep foreign entry order intact.
			if i == 1 && t == 255 && routeKind(r) == "multicast" && text(r, "dst") == "ff00::/8" {
				metric, ok := number(r["metric"])
				return ok && metric == 256 && r["prefsrc"] == nil && r["scope"] == nil
			}
			prefix, ok := routePrefix(r, i)
			if !ok {
				return false
			}
			for _, a := range addresses {
				local, err := netip.ParseAddr(text(a, "local"))
				n, known := number(a["prefixlen"])
				if err != nil || !familyAddr(local, i) || !known || n > uint32(local.BitLen()) {
					continue
				}
				subnet := netip.PrefixFrom(local, int(n)).Masked()
				if r["prefsrc"] != nil && text(r, "prefsrc") != local.String() {
					continue
				}
				if t == 254 && connected(r, i) && prefix == subnet ||
					t == 255 && prefix.Bits() == local.BitLen() &&
						(routeKind(r) == "local" && prefix.Addr() == local ||
							routeKind(r) == "broadcast" && local.Is4() && (prefix.Addr() == broadcast4(subnet) ||
								prefix.Addr() == subnet.Addr())) &&
						(r["scope"] == nil || text(r, "scope") == "host" || text(r, "scope") == "link") {
					return true
				}
			}
			return false
		})
	}
	return e, true
}

func dynamicLink(r row) bool {
	if uplinkIndex(r) == 0 || r["master"] != nil || r["master_index"] != nil || r["link_netnsid"] != nil &&
		text(object(r["linkinfo"]), "info_kind") != "veth" {
		return false
	}
	switch text(object(r["linkinfo"]), "info_kind") {
	case "", "veth":
		return true
	}
	return false
}

func broadcast4(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(b)
}

// Separately bind each generation to the actual selected link/address and
// all normalized forwarding evidence, even where an acceptance excludes it.
func (e Inventory) Generation() string { return safeJSON(e) }
