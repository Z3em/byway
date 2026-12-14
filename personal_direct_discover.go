package main

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// directSourceLabelSuffix is the documented IFA_LABEL marker an administrator
// applies to the dedicated direct source at provisioning time. The full label
// is "<interface>:byway" (for example "wlan0:byway"). Merely observing an
// IPv4 address or an arbitrary /32 is not a designation; the marker is the
// explicit designation that makes the address discoverable.
//
// Linux stores IFA_LABEL in an IFNAMSIZ field and the ip tool requires it to
// begin with the interface name, so the usable length is IFNAMSIZ-1 (15)
// bytes. Interfaces whose name leaves no room for the suffix fail closed at
// validation instead of silently changing the marker shape.
const directSourceLabelSuffix = "byway"

func directSourceLabel(ifname string) string { return ifname + ":" + directSourceLabelSuffix }

func directSourceLabelOK(ifname string) error {
	if len(directSourceLabel(ifname)) > unix.IFNAMSIZ-1 {
		return fmt.Errorf("direct profile v2 interface %q is too long for the %q IFA_LABEL marker (Linux limit %d bytes)",
			ifname, directSourceLabelSuffix, unix.IFNAMSIZ-1)
	}
	return nil
}

// directDiscoverSource returns the single explicitly designated dedicated
// source on dev. The designation is the IFA_LABEL marker "<interface>:byway";
// an address without that marker is never selected, so the ordinary primary
// and any arbitrary /32 are refused. Zero or multiple designated addresses, a
// designation on another device, or a designated address that is not a usable
// global-unicast IPv4 address fails closed.
func directDiscoverSource(addrs []netlink.Addr, dev int, ifname string) (netip.Addr, error) {
	label := directSourceLabel(ifname)
	var found netip.Addr
	count := 0
	for _, a := range addrs {
		if a.LinkIndex != dev || a.Label != label || a.IPNet == nil {
			continue
		}
		ip := m1IP(a.IP)
		if !ip.Is4() || !ip.IsGlobalUnicast() {
			return netip.Addr{}, fmt.Errorf("designated direct source %s is not a usable global-unicast IPv4 address", label)
		}
		found, count = ip, count+1
	}
	switch count {
	case 0:
		return netip.Addr{}, fmt.Errorf("direct profile requires exactly one designated source with label %q on %s (none found)", label, ifname)
	case 1:
		return found, nil
	default:
		return netip.Addr{}, fmt.Errorf("direct profile requires exactly one designated source with label %q on %s (found %d)", label, ifname, count)
	}
}

// directDiscoverOrdinarySource returns the single unambiguous ordinary primary
// IPv4 address on dev. The shared-IP profile (v3) uses the ordinary primary as
// the direct source, so there is no IFA_LABEL designation and no dedicated /32.
// Zero or multiple eligible ordinary primaries fail closed: a secondary,
// tentative, dad-failed, deprecated, non-unicast, or non-global address is
// never eligible.
func directDiscoverOrdinarySource(addrs []netlink.Addr, dev int) (netip.Addr, error) {
	const bad = unix.IFA_F_TENTATIVE | unix.IFA_F_DADFAILED | unix.IFA_F_DEPRECATED
	var found netip.Addr
	count := 0
	for _, a := range addrs {
		if a.LinkIndex != dev || a.IPNet == nil || a.Scope != unix.RT_SCOPE_UNIVERSE ||
			a.Flags&(unix.IFA_F_SECONDARY|bad) != 0 {
			continue
		}
		ip := m1IP(a.IP)
		if !ip.Is4() || !ip.IsGlobalUnicast() {
			return netip.Addr{}, fmt.Errorf("ordinary direct source %s is not a usable global-unicast IPv4 address", ip)
		}
		found, count = ip, count+1
	}
	switch count {
	case 0:
		return netip.Addr{}, errors.New("direct profile v3 requires exactly one ordinary primary IPv4 address on the uplink (none found)")
	case 1:
		return found, nil
	default:
		return netip.Addr{}, errors.New("direct profile v3 requires exactly one ordinary primary IPv4 address on the uplink (multiple found)")
	}
}

// directDiscoverGateway returns the single proven on-link gateway for the
// uplink. Only main-table default routes on dev can nominate a gateway:
// a next hop that serves one specific subnet need not offer internet
// transit. All eligible default routes must agree on one on-link IPv4
// gateway. Discovery never scans for a free address or requests a lease.
func directDiscoverGateway(routes []netlink.Route, dev int, source netip.Addr) (netip.Addr, error) {
	gwSet := make(map[netip.Addr]struct{})
	for i := range routes {
		r := &routes[i]
		if r.Table != unix.RT_TABLE_MAIN || (r.Dst != nil && m1Prefix(r.Dst).Bits() != 0) {
			continue
		}
		for _, hop := range r.MultiPath {
			if hop != nil && hop.LinkIndex == dev {
				return netip.Addr{}, errors.New("multipath default route on the direct uplink")
			}
		}
		if r.LinkIndex != dev {
			continue
		}
		if r.Type != unix.RTN_UNICAST || r.Flags != 0 || r.Encap != nil || r.Via != nil ||
			r.Tos != 0 || len(r.MultiPath) != 0 || r.NewDst != nil || r.Gw == nil {
			return netip.Addr{}, errors.New("unbounded next-hop route on the direct uplink")
		}
		gw := m1IP(r.Gw)
		if !gw.Is4() || !gw.IsGlobalUnicast() {
			return netip.Addr{}, fmt.Errorf("direct uplink next hop %s is not a global-unicast IPv4 address", gw)
		}
		if gw == source {
			return netip.Addr{}, fmt.Errorf("direct uplink next hop %s is the designated direct source", gw)
		}
		if !directGatewayOnLink(routes, dev, gw) {
			return netip.Addr{}, fmt.Errorf("direct gateway %s is not covered by a live on-link route on the uplink", gw)
		}
		gwSet[gw] = struct{}{}
	}
	switch len(gwSet) {
	case 0:
		return netip.Addr{}, errors.New("direct profile requires exactly one proven on-link gateway on the uplink (none found)")
	case 1:
		for gw := range gwSet {
			return gw, nil
		}
	}
	return netip.Addr{}, errors.New("direct profile requires exactly one proven on-link gateway on the uplink (multiple distinct next hops)")
}

// directGatewayOnLink reports whether a live on-link main-table route on dev
// directly covers gw, so the kernel can reach it without an intermediate hop.
func directGatewayOnLink(routes []netlink.Route, dev int, gw netip.Addr) bool {
	for i := range routes {
		r := &routes[i]
		if r.Table == unix.RT_TABLE_MAIN && r.LinkIndex == dev && r.Scope == netlink.SCOPE_LINK &&
			r.Type == unix.RTN_UNICAST && r.Gw == nil && r.Flags == 0 && len(r.MultiPath) == 0 &&
			r.Encap == nil && r.Via == nil && r.NewDst == nil && m1Prefix(r.Dst).Contains(gw) {
			return true
		}
	}
	return false
}

// directDiscoveryPinned reports whether a freshly discovered source and
// gateway still match a resolved profile's pinned values. Any drift fails
// closed; the caller never re-pins.
func directDiscoveryPinned(profile PersonalDirectConfig, source, gateway netip.Addr) error {
	if want, ok := directIPv4(profile.DedicatedSource); !ok || want != source {
		return errors.New("designated direct source changed after discovery")
	}
	if want, ok := directIPv4(profile.Gateway); !ok || want != gateway {
		return errors.New("on-link direct gateway changed after discovery")
	}
	return nil
}

// directPinProfile applies optional v2 pins and produces the resolved, pinned
// profile. A pin is an exact assertion, never an override: a pin that does not
// match the discovered value fails closed rather than re-pinning.
func directPinProfile(profile PersonalDirectConfig, source, gateway netip.Addr) (PersonalDirectConfig, error) {
	if profile.DedicatedSource != "" {
		want, ok := directIPv4(profile.DedicatedSource)
		if !ok || want != source {
			return profile, fmt.Errorf("direct profile v2 dedicated_source pin %q does not match the designated source %s", profile.DedicatedSource, source)
		}
	}
	if profile.Gateway != "" {
		want, ok := directIPv4(profile.Gateway)
		if !ok || want != gateway {
			return profile, fmt.Errorf("direct profile v2 gateway pin %q does not match the discovered on-link gateway %s", profile.Gateway, gateway)
		}
	}
	profile.DedicatedSource = source.String()
	profile.Gateway = gateway.String()
	return profile, nil
}

// resolvePersonalDirect turns a validated profile into a concrete, pinned
// profile before any direct state is touched. v1 is returned unchanged. v2
// discovers the on-link gateway and the designated dedicated source from
// verified current routing and address state, applies any optional pins, and
// fails closed on absent or ambiguous candidates. v3 discovers the single
// ordinary primary and its on-link default gateway (shared-IP). The resolved
// profile is used by every downstream check; discovery is never re-run to
// re-pin.
func resolvePersonalDirect(h *netlink.Handle, profile PersonalDirectConfig) (PersonalDirectConfig, error) {
	if profile.Version == 1 {
		return profile, nil
	}
	link, err := h.LinkByName(profile.Interface)
	if err != nil {
		return profile, fmt.Errorf("direct profile uplink: %w", err)
	}
	index := link.Attrs().Index
	addrs, err := h.AddrList(nil, unix.AF_INET)
	if err != nil {
		return profile, fmt.Errorf("direct profile address readback: %w", err)
	}
	var source netip.Addr
	if directSharedIP(profile.Version) {
		source, err = directDiscoverOrdinarySource(addrs, index)
	} else {
		source, err = directDiscoverSource(addrs, index, profile.Interface)
	}
	if err != nil {
		return profile, err
	}
	routes, err := h.RouteListFiltered(unix.AF_INET, &netlink.Route{}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return profile, fmt.Errorf("direct profile route readback: %w", err)
	}
	gateway, err := directDiscoverGateway(routes, index, source)
	if err != nil {
		return profile, err
	}
	return directPinProfile(profile, source, gateway)
}
