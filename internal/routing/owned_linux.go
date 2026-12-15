package routing

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/dkartachov/byway/internal/config"
)

type RouteObject struct {
	Family                         int
	Kind                           string
	Table, Priority, Mark, IfIndex uint32
	Device, Destination, Gateway   string
	Seen                           row    `json:",omitempty"`
	Lease                          string `json:",omitempty"`
	HopLimit                       uint32 `json:",omitempty"`
}

func routeMetric(kind string) uint32 {
	if kind == "unreachable" {
		return 2
	}
	return 1
}

func scopedPrefixes(family int) []string {
	if family == 0 {
		return []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"}
	}
	return []string{"::/127", "fe80::/10", "ff00::/8"}
}

// GuardObjects is the persistent protective set for a blocking policy. Both
// families keep their selectors, main exceptions, scoped throws and a
// device-independent higher-metric unreachable default. Forwarding defaults
// are added separately as leased metric-1 routes.
func GuardObjects(p config.DirectPolicy) (out []RouteObject) {
	if !p.BlockUnavailable {
		return nil
	}
	for i := 0; i < 2; i++ {
		for _, prefix := range scopedPrefixes(i) {
			out = append(out, RouteObject{Family: i, Kind: "throw", Table: p.Table, Destination: prefix})
		}
		out = append(out, RouteObject{Family: i, Kind: "unreachable", Table: p.Table, Destination: "default"})
		out = append(out, RouteObject{Family: i, Kind: "exception", Table: 254, Priority: p.Priorities[0], Mark: p.Mark})
	}
	for i := 0; i < 2; i++ {
		out = append(out, RouteObject{Family: i, Kind: "selector", Table: p.Table, Priority: p.Priorities[1], Mark: p.Mark})
	}
	return out
}

func DesiredObjects(p config.DirectPolicy, report Report) (out []RouteObject) {
	if p.BlockUnavailable {
		out = append(out, GuardObjects(p)...)
	}
	for i, fp := range report.Families {
		if fp.Effective != "direct" {
			continue
		}
		out = append(out, RouteObject{Family: i, Kind: "route", Table: p.Table,
			IfIndex: report.IfIndex, Device: p.Interface, Gateway: fp.Gateway, HopLimit: fp.HopLimit})
		if p.BlockUnavailable {
			continue
		}
		for _, prefix := range scopedPrefixes(i) {
			out = append(out, RouteObject{Family: i, Kind: "throw", Table: p.Table, Destination: prefix})
		}
		out = append(out, RouteObject{Family: i, Kind: "exception", Table: 254, Priority: p.Priorities[0], Mark: p.Mark},
			RouteObject{Family: i, Kind: "selector", Table: p.Table, Priority: p.Priorities[1], Mark: p.Mark})
	}
	return
}

func (r RouteObject) rule() bool { return r.Kind == "exception" || r.Kind == "selector" }

func appendRTAttr(b []byte, typ uint16, val []byte) []byte {
	l := 4 + len(val)
	align := (l + 3) &^ 3
	b = binary.NativeEndian.AppendUint16(b, uint16(l))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = append(b, val...)
	return append(b, make([]byte, align-l)...)
}

func (r RouteObject) message(add bool) []byte {
	return r.routeMessage(add, -1)
}

func (r RouteObject) routeMessage(add bool, progFD int) []byte {
	family := []byte{unix.AF_INET, unix.AF_INET6}[r.Family]
	body := make([]byte, 12)
	body[0] = family
	typ := uint16(unix.RTM_NEWROUTE)
	if !add {
		typ = unix.RTM_DELROUTE
	}
	attr := func(typ uint16, value uint32) {
		body = appendRTAttr(body, typ, binary.NativeEndian.AppendUint32(nil, value))
	}
	if r.Table <= 255 {
		body[4] = byte(r.Table)
	}
	if r.rule() {
		typ = unix.RTM_NEWRULE
		if !add {
			typ = unix.RTM_DELRULE
		}
		body[7] = unix.FR_ACT_TO_TBL
		attr(unix.FRA_TABLE, r.Table)
		attr(unix.FRA_PRIORITY, r.Priority)
		attr(unix.FRA_FWMARK, r.Mark)
		attr(unix.FRA_FWMASK, ^uint32(0))
		if r.Kind == "exception" {
			attr(unix.FRA_SUPPRESS_PREFIXLEN, 0)
		}
	} else {
		body[5], body[7] = unix.RTPROT_STATIC, unix.RTN_UNICAST
		attr(unix.RTA_TABLE, r.Table)
		attr(unix.RTA_PRIORITY, routeMetric(r.Kind))
		switch r.Kind {
		case "throw":
			body[7] = unix.RTN_THROW
			p := netip.MustParsePrefix(r.Destination)
			body[1] = byte(p.Bits())
			body = appendRTAttr(body, unix.RTA_DST, p.Addr().AsSlice())
		case "unreachable":
			body[7] = unix.RTN_UNREACHABLE
		default:
			attr(unix.RTA_OIF, r.IfIndex)
			body = appendRTAttr(body, unix.RTA_GATEWAY, netip.MustParseAddr(r.Gateway).AsSlice())
			if add && r.HopLimit != 0 {
				body = appendRTAttr(body, unix.RTA_METRICS, appendRTAttr(nil, unix.RTAX_HOPLIMIT,
					binary.NativeEndian.AppendUint32(nil, r.HopLimit)))
			}
			if add && r.Lease != "" {
				prog := appendRTAttr(nil, 1, binary.NativeEndian.AppendUint32(nil, uint32(progFD)))
				prog = appendRTAttr(prog, 2, append([]byte(r.Lease), 0))
				body = appendRTAttr(body, unix.RTA_ENCAP_TYPE, binary.NativeEndian.AppendUint16(nil, 6))
				body = appendRTAttr(body, unix.RTA_ENCAP|unix.NLA_F_NESTED, appendRTAttr(nil, 2|unix.NLA_F_NESTED, prog))
			}
		}
	}
	flags := uint16(unix.NLM_F_REQUEST | unix.NLM_F_ACK)
	if add {
		flags |= unix.NLM_F_CREATE | unix.NLM_F_EXCL
	}
	b := binary.NativeEndian.AppendUint32(nil, uint32(16+len(body)))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = binary.NativeEndian.AppendUint16(b, flags)
	b = binary.NativeEndian.AppendUint32(b, 1)
	b = binary.NativeEndian.AppendUint32(b, 0)
	return append(b, body...)
}

func (r RouteObject) Mutate(add bool) error {
	return r.MutateProgram(add, -1)
}

// RouteRejection is a verified kernel rejection, not a missing or malformed
// acknowledgement. Only the former permits cancelling a witnessed intent.
type RouteRejection struct{ Err unix.Errno }

func (e RouteRejection) Error() string { return e.Err.Error() }
func (e RouteRejection) Unwrap() error { return e.Err }

func (r RouteObject) MutateProgram(add bool, progFD int) error {
	if add && r.Lease != "" && progFD < 0 {
		return fmt.Errorf("missing verified route program")
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}); err != nil {
		return err
	}
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	if err = unix.Sendto(fd, r.routeMessage(add, progFD), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	b := make([]byte, 4096)
	n, from, err := unix.Recvfrom(fd, b, 0)
	if err != nil {
		return err
	}
	src, ok := from.(*unix.SockaddrNetlink)
	if !ok || src.Pid != 0 || n < 20 || binary.NativeEndian.Uint32(b) < 20 || binary.NativeEndian.Uint32(b) > uint32(n) ||
		binary.NativeEndian.Uint16(b[4:]) != unix.NLMSG_ERROR || binary.NativeEndian.Uint32(b[8:]) != 1 {
		return fmt.Errorf("unverified routing acknowledgement")
	}
	if code := int32(binary.NativeEndian.Uint32(b[16:])); code > 0 || code < -4095 {
		return fmt.Errorf("invalid routing acknowledgement errno")
	} else if code != 0 {
		return RouteRejection{unix.Errno(-code)}
	}
	return nil
}

func markMatch(r row) (uint32, uint32, bool) {
	m, ok := number(r["fwmark"])
	if r["fwmask"] == nil {
		if left, right, yes := strings.Cut(text(r, "fwmark"), "/"); yes {
			a, aa := number(left)
			b, bb := number(right)
			return a, b, aa && bb
		}
		return m, ^uint32(0), ok
	}
	mask, mok := number(r["fwmask"])
	return m, mask, ok && mok
}

func (r RouteObject) matches(got row) bool {
	if r.Seen != nil {
		return safeJSON(r.Seen) == safeJSON(got)
	}
	if r.rule() {
		t, tok := tableID(got["table"])
		p, pok := number(got["priority"])
		m, mask, mok := markMatch(got)
		if !tok || t != r.Table || !pok || p != r.Priority || !mok || m != r.Mark || mask != ^uint32(0) ||
			text(got, "src") != "all" || !hasOnly(got, "priority src table fwmark fwmask suppress_prefixlength") {
			return false
		}
		if r.Kind == "exception" {
			n, ok := number(got["suppress_prefixlength"])
			return ok && n == 0
		}
		return got["suppress_prefixlength"] == nil
	}
	t, tok := routeTable(got)
	m, mok := number(got["metric"])
	flags, _ := got["flags"].([]any)
	if !tok || t != r.Table || !mok || m != routeMetric(r.Kind) || text(got, "protocol") != "static" ||
		!hasOnly(got, "type dst table protocol metric scope flags pref gateway dev encap metrics") ||
		got["flags"] != nil && (flags == nil || len(flags) != 0) ||
		got["scope"] != nil && text(got, "scope") != "global" ||
		got["pref"] != nil && (r.Family != 1 || text(got, "pref") != "medium") {
		return false
	}
	if r.HopLimit == 0 {
		if got["metrics"] != nil {
			return false
		}
	} else {
		a, ok := got["metrics"].([]any)
		if !ok || len(a) != 1 || len(object(a[0])) != 1 {
			return false
		}
		h, ok := number(object(a[0])["hoplimit"])
		if !ok || h != r.HopLimit {
			return false
		}
	}
	if r.Lease == "" {
		if got["encap"] != nil {
			return false
		}
	} else if v := object(got["encap"]); len(v) != 2 || text(v, "encap_type") != "bpf" || text(v, "out") != r.Lease {
		return false
	}
	switch r.Kind {
	case "throw":
		p, ok := routePrefix(got, r.Family)
		return ok && p.String() == r.Destination && routeKind(got) == "throw" && got["gateway"] == nil &&
			(got["dev"] == nil || r.Family == 1 && got["dev"] == "lo")
	case "unreachable":
		return routeKind(got) == "unreachable" && defaultRoute(got, r.Family) && got["gateway"] == nil &&
			(got["dev"] == nil || r.Family == 1 && got["dev"] == "lo")
	default:
		return routeKind(got) == "unicast" && defaultRoute(got, r.Family) && text(got, "dev") == r.Device &&
			text(got, "gateway") == r.Gateway
	}
}

// Each journaled object must be present exactly once. No object is deducted
// merely because it occupies a reserved slot or shares a mark.
func SubtractOwned(e Inventory, rs []RouteObject) (Inventory, []RouteObject, error) {
	return SubtractLive(e, rs, [2]bool{})
}

func SubtractLive(e Inventory, rs []RouteObject, deleted [2]bool) (Inventory, []RouteObject, error) {
	return subtractLive(e, rs, func(r RouteObject) bool { return deleted[r.Family] })
}

// SubtractSlots matches the complete owned inventory in one pass. Deletion
// evidence for a device or family in one slot never excuses loss in the other.
func SubtractSlots(e Inventory, rs []RouteObject, deleted map[uint32][2]bool) (Inventory, []RouteObject, error) {
	return subtractLive(e, rs, func(r RouteObject) bool { return deleted[r.Table][r.Family] })
}

func subtractLive(e Inventory, rs []RouteObject, deleted func(RouteObject) bool) (Inventory, []RouteObject, error) {
	if !e.Stable {
		return e, nil, fmt.Errorf("unstable routing inventory")
	}
	for i := range e.Families {
		if e.Families[i].Routes == nil || e.Families[i].Rules == nil {
			return e, nil, fmt.Errorf("missing routing inventory")
		}
		e.Families[i].Routes = slices.Clone(e.Families[i].Routes)
		e.Families[i].Rules = slices.Clone(e.Families[i].Rules)
	}
	out := make([]RouteObject, 0, len(rs))
	for _, r := range rs {
		rows := &e.Families[r.Family].Routes
		if r.rule() {
			rows = &e.Families[r.Family].Rules
		}
		found := -1
		for j, row := range *rows {
			if r.matches(row) {
				if found >= 0 {
					return e, nil, fmt.Errorf("ambiguous %s inventory", r.Kind)
				}
				found = j
			}
		}
		if found < 0 {
			// A deleted route is not adopted or mutated. The caller must
			// independently verify the vacated reservation and reject any
			// subsequent foreign addition, even one with the same name.
			if r.Lease != "" && deleted(r) {
				continue
			}
			return e, nil, fmt.Errorf("missing or changed owned %s (family %d)", r.Kind, r.Family)
		}
		if r.Lease != "" && deleted(r) {
			return e, nil, fmt.Errorf("owned lease route appeared after witnessed deletion")
		}
		r.Seen = (*rows)[found]
		out = append(out, r)
		*rows = slices.Delete(*rows, found, found+1)
	}
	return e, out, nil
}

// The owner does not interpret general policy routing. Bound forwarding shapes
// more narrowly than the read-only planner: stock, the late WireGuard/AmneziaWG
// default-only rule pair, and the exact desktop forwarding shape proven by the
// shared strict proof. No other forwarding table may hide specifics.
func CheckForeign(p config.DirectPolicy, e Inventory) error {
	return CheckForeignScoped(p, e, ForeignScope{})
}

func CheckForeignScoped(p config.DirectPolicy, e Inventory, scope ForeignScope) error {
	proof, err := proveForeignRules(p, e, scope)
	if err != nil {
		return err
	}
	return proof.checkTables(e)
}

func (proof foreignProof) checkTables(e Inventory) error {
	for i, f := range e.Families {
		tunnel := proof.tunnelTable[i]
		selectTunnel := 0
		if tunnel != 0 {
			selectTunnel = 1
		}
		count := 0
		for _, r := range f.Routes {
			t, ok := routeTable(r)
			if !ok {
				return fmt.Errorf("invalid routing table evidence")
			}
			if t == 254 {
				continue
			}
			if t == 255 {
				continue
			}
			if t != tunnel || tunnel == 0 || !defaultRoute(r, i) || !plainRoute(r) || r["gateway"] != nil {
				return fmt.Errorf("unsupported foreign forwarding table")
			}
			link, _ := findUplink(e.Links, text(r, "dev"))
			index, ok := number(link["ifindex"])
			kind := text(object(link["linkinfo"]), "info_kind")
			if text(r, "dev") == "" || !ok || index == 0 || index > 1<<31-1 || (kind != "wireguard" && kind != "amneziawg") {
				return fmt.Errorf("foreign default lacks a verified WireGuard or AmneziaWG identity")
			}
			for _, candidate := range e.Links {
				if other, ok := number(candidate["ifindex"]); ok && other == index &&
					text(candidate, "ifname") != text(r, "dev") {
					return fmt.Errorf("ambiguous foreign tunnel index")
				}
			}
			count++
		}
		if selectTunnel != count {
			return fmt.Errorf("foreign tunnel default is missing or ambiguous")
		}
	}
	return nil
}

// ResourcesVacant checks that the foreign inventory does not occupy a reserved
// rule priority, routing table or exact mark.
func ResourcesVacant(p config.DirectPolicy, e Inventory) bool {
	res := Report{Resources: resourcePlan{State: "vacant"}}
	for i, f := range e.Families {
		res.routing(p, f, [2]string{"ipv4", "ipv6"}[i])
	}
	return res.Resources.State == "vacant"
}

func ObjectError(action string, r RouteObject, err error) error {
	if errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("%s %s collided; refusing adoption: %w", action, r.Kind, err)
	}
	return fmt.Errorf("%s %s (family %d): %w", action, r.Kind, r.Family, err)
}
