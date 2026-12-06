//go:build linux && amd64 && byway_ipv6_evidence_fixture

package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var evOrder = binary.NativeEndian

// Deliberately fixture-only. Each request uses a fresh unicast netlink socket.
// A separate multicast socket can veto the result; these sequential dumps
// are not atomic and this is not a production observer.
type evQuery struct {
	get, reply uint16
	family     byte
	size       int
}

var evQueries = [...]evQuery{
	{unix.RTM_GETLINK, unix.RTM_NEWLINK, unix.AF_UNSPEC, 16},
	{unix.RTM_GETADDR, unix.RTM_NEWADDR, unix.AF_INET6, 8},
	{unix.RTM_GETROUTE, unix.RTM_NEWROUTE, unix.AF_INET6, 12},
	{unix.RTM_GETROUTE, unix.RTM_NEWROUTE, unix.AF_INET, 12},
	{unix.RTM_GETRULE, unix.RTM_NEWRULE, unix.AF_INET, 12},
	{unix.RTM_GETRULE, unix.RTM_NEWRULE, unix.AF_INET6, 12},
}

const (
	evMaxPackets = 64
	evMaxPacket  = 64 << 10
	evMaxAge     = 3 * time.Second
)

type evPacket struct {
	data  []byte
	flags int
}

type evDump struct {
	query   evQuery
	start   time.Time
	port    uint32
	packets []evPacket
}

type evTrace struct {
	dumps []evDump
	end   time.Time
}

func evAlign(n int) int { return (n + 3) &^ 3 }

type evFrame struct {
	done    bool
	records [][]byte
}

func (f *evFrame) add(q evQuery, port uint32, p evPacket) error {
	if p.flags != 0 || len(p.data) == 0 || len(p.data) > evMaxPacket {
		return fmt.Errorf("truncated or invalid datagram")
	}
	for b := p.data; len(b) != 0; {
		if f.done || len(b) < 16 {
			return fmt.Errorf("message after DONE or short header")
		}
		n := int(evOrder.Uint32(b))
		if n < 16 || n > len(b) || evAlign(n) > len(b) {
			return fmt.Errorf("invalid message length")
		}
		kind, flags := evOrder.Uint16(b[4:]), evOrder.Uint16(b[6:])
		// In particular reject DUMP_INTR, DUMP_FILTERED, OVERRUN,
		// unsolicited messages, and all error replies (including ACKs).
		if flags != unix.NLM_F_MULTI || evOrder.Uint32(b[8:]) != 1 || evOrder.Uint32(b[12:]) != port {
			return fmt.Errorf("unexpected dump flags/sequence/port: %#x", flags)
		}
		body := b[16:n]
		switch kind {
		case unix.NLMSG_DONE:
			if len(body) != 4 || evOrder.Uint32(body) != 0 {
				return fmt.Errorf("unsuccessful dump terminator")
			}
			f.done = true
		case q.reply:
			if len(body) < q.size || body[0] != q.family {
				return fmt.Errorf("unexpected record size/family")
			}
			f.records = append(f.records, body)
		default:
			return fmt.Errorf("unexpected message type %d", kind)
		}
		b = b[evAlign(n):]
	}
	return nil
}

func evReadDump(q evQuery) (evDump, error) {
	d := evDump{query: q, start: time.Now()}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return d, err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return d, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return d, err
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return d, err
	}
	d.port = sa.(*unix.SockaddrNetlink).Pid
	b := make([]byte, 16+q.size)
	evOrder.PutUint32(b, uint32(len(b)))
	evOrder.PutUint16(b[4:], q.get)
	evOrder.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	evOrder.PutUint32(b[8:], 1)
	evOrder.PutUint32(b[12:], d.port)
	b[16] = q.family
	if err := unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return d, err
	}
	var frame evFrame
	buf := make([]byte, evMaxPacket)
	for len(d.packets) < evMaxPackets && time.Since(d.start) < evMaxAge {
		n, _, flags, src, err := unix.Recvmsg(fd, buf, nil, 0)
		if err != nil {
			return d, err
		} // includes ENOBUFS and timeout
		if a, ok := src.(*unix.SockaddrNetlink); !ok || a.Pid != 0 || a.Groups != 0 || n > len(buf) {
			return d, fmt.Errorf("non-kernel sender or oversized packet")
		}
		p := evPacket{append([]byte(nil), buf[:n]...), flags}
		if err := frame.add(q, d.port, p); err != nil {
			return d, err
		}
		d.packets = append(d.packets, p)
		if frame.done {
			return d, nil
		}
	}
	return d, fmt.Errorf("dump exceeded budget")
}

func evCollect(req ipv6Request, link string) (ipv6Snapshot, error) {
	return evCollectWatched(req, link, nil, evRecvWatch)
}

// Each attempt starts with a new subscription. Never drain it before the
// final check or reuse a socket/snapshot after change or loss.
func evCollectWatched(req ipv6Request, link string, afterDump func(int, int), recv evWatchRecv) (ipv6Snapshot, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return ipv6Snapshot{}, fmt.Errorf("watch socket: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return ipv6Snapshot{}, fmt.Errorf("watch bind: %w", err)
	}
	for _, group := range []int{unix.RTNLGRP_LINK, unix.RTNLGRP_IPV6_IFADDR,
		unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE, unix.RTNLGRP_IPV4_RULE, unix.RTNLGRP_IPV6_RULE} {
		if err := unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, group); err != nil {
			return ipv6Snapshot{}, fmt.Errorf("watch subscribe %d: %w", group, err)
		}
	}
	var tr evTrace
	for i, q := range evQueries {
		d, err := evReadDump(q)
		if err != nil {
			return ipv6Snapshot{}, fmt.Errorf("GET %d/%d: %w", q.get, q.family, err)
		}
		tr.dumps = append(tr.dumps, d)
		if afterDump != nil {
			afterDump(i, fd)
		}
		if time.Since(tr.dumps[0].start) >= evMaxAge {
			return ipv6Snapshot{}, fmt.Errorf("capture exceeded budget")
		}
	}
	tr.end = time.Now()
	s, decodeErr := evDecode(req, link, tr)
	if err := evCheckWatch(fd, recv); err != nil {
		return ipv6Snapshot{}, err
	}
	if time.Since(tr.dumps[0].start) >= evMaxAge {
		return ipv6Snapshot{}, fmt.Errorf("capture exceeded budget")
	}
	return s, decodeErr
}

type evWatchRecv func(int, []byte) (int, int, unix.Sockaddr, error)

func evRecvWatch(fd int, buf []byte) (int, int, unix.Sockaddr, error) {
	n, _, flags, src, err := unix.Recvmsg(fd, buf, nil, 0)
	return n, flags, src, err
}

type evWatchChange uint16

func (e evWatchChange) Error() string { return fmt.Sprintf("watch notification RTM type %d", e) }

// Only an empty queue allows the attempt to proceed. No notification
// payload is trusted or interpreted as routing facts. One datagram is enough
// to veto; close the socket to discard the rest rather than drain endlessly.
// EAGAIN is not a cross-socket barrier, and later events can be missed.
func evCheckWatch(fd int, recv evWatchRecv) error {
	buf := make([]byte, evMaxPacket)
	n, flags, src, err := recv(fd, buf)
	if err == unix.EAGAIN {
		return nil
	}
	if err != nil {
		return fmt.Errorf("watch receive: %w", err) // includes ENOBUFS
	}
	a, ok := src.(*unix.SockaddrNetlink)
	if !ok || a.Pid != 0 || a.Groups == 0 || flags != 0 || n < 16 || n > len(buf) {
		return fmt.Errorf("watch malformed datagram")
	}
	first := evWatchChange(evOrder.Uint16(buf[4:]))
	for b := buf[:n]; len(b) != 0; {
		if len(b) < 16 {
			return fmt.Errorf("watch short header")
		}
		size := int(evOrder.Uint32(b))
		if size < 16 || size > len(b) || evAlign(size) > len(b) {
			return fmt.Errorf("watch invalid message length")
		}
		switch evOrder.Uint16(b[4:]) {
		case unix.RTM_NEWLINK, unix.RTM_DELLINK, unix.RTM_NEWADDR, unix.RTM_DELADDR,
			unix.RTM_NEWROUTE, unix.RTM_DELROUTE, unix.RTM_NEWRULE, unix.RTM_DELRULE:
		default:
			return fmt.Errorf("watch unexpected message type %d", evOrder.Uint16(b[4:]))
		}
		b = b[evAlign(size):]
	}
	return first
}

type evAttrs map[uint16][]byte

func evAttributes(b []byte) (evAttrs, error) {
	a := make(evAttrs)
	seen := make(map[uint16]bool)
	for len(b) != 0 {
		if len(b) < 4 {
			return nil, fmt.Errorf("short attribute")
		}
		n, k := int(evOrder.Uint16(b)), evOrder.Uint16(b[2:])
		if n < 4 || n > len(b) || evAlign(n) > len(b) {
			return nil, fmt.Errorf("invalid attribute length")
		}
		if seen[k&0x3fff] {
			return nil, fmt.Errorf("duplicate attribute %d", k&0x3fff)
		}
		seen[k&0x3fff] = true
		if k == 0 {
			return nil, fmt.Errorf("unsupported attribute type/flags %#x", k)
		}
		a[k] = b[4:n]
		b = b[evAlign(n):]
	}
	return a, nil
}

func (a evAttrs) widths(allowed map[uint16]int) error {
	var keys []uint16
	for k := range a {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		n, ok := allowed[k]
		if !ok && k&0xc000 != 0 {
			return fmt.Errorf("unsupported attribute type/flags %#x (length %d)", k, len(a[k]))
		}
		if !ok || n >= 0 && len(a[k]) != n {
			return fmt.Errorf("unsupported attribute %d (length %d)", k, len(a[k]))
		}
	}
	return nil
}

func (a evAttrs) u32(k uint16) uint32 {
	if b := a[k]; len(b) == 4 {
		return evOrder.Uint32(b)
	}
	return 0
}

func evTable(h byte, a evAttrs, key uint16) (uint32, error) {
	t := uint32(h)
	if _, ok := a[key]; ok {
		t = a.u32(key)
		// Kernels use either UNSPEC or the compat marker for extended IDs.
		if h != 0 && uint32(h) != t && !(h == 252 && t > 255) {
			return 0, fmt.Errorf("contradictory table IDs")
		}
	}
	if t == 0 {
		return 0, fmt.Errorf("missing table")
	}
	return t, nil
}

func evAddr(b []byte) netip.Addr {
	if len(b) != 16 {
		return netip.Addr{}
	}
	return netip.AddrFrom16([16]byte(b))
}

func evLifetime(start time.Time, num uint32, unit time.Duration) ipv6Lifetime {
	// Used for unsigned address seconds. Subtract a full reporting quantum,
	// and anchor at request start rather than receive or decode time.
	if num == ^uint32(0) {
		return ipv6Lifetime{Kind: ipv6Permanent}
	}
	return ipv6Lifetime{Kind: ipv6Finite, Until: start.Add((time.Duration(num) - 1) * unit)}
}

func evAddress(b []byte, a evAttrs, start time.Time) (ipv6Address, error) {
	const ifaProto = 11 // IFA_PROTO, origin metadata
	if err := a.widths(map[uint16]int{unix.IFA_ADDRESS: 16, unix.IFA_LOCAL: 16, unix.IFA_CACHEINFO: 16, unix.IFA_FLAGS: 4, ifaProto: 1}); err != nil {
		return ipv6Address{}, err
	}
	ip := evAddr(a[unix.IFA_ADDRESS])
	if b[1] > 128 || !ip.IsValid() || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() ||
		(a[unix.IFA_LOCAL] != nil && evAddr(a[unix.IFA_LOCAL]) != ip) {
		return ipv6Address{}, fmt.Errorf("unsupported IPv6 address")
	}
	scope := byte(unix.RT_SCOPE_UNIVERSE)
	if ip.IsLinkLocalUnicast() {
		scope = unix.RT_SCOPE_LINK
	}
	if ip.IsLoopback() {
		scope = unix.RT_SCOPE_HOST
	}
	if b[3] != scope {
		return ipv6Address{}, fmt.Errorf("unsupported IPv6 address scope")
	}
	flags := uint32(b[2])
	if a[unix.IFA_FLAGS] != nil {
		flags = a.u32(unix.IFA_FLAGS)
		if byte(flags) != b[2] {
			return ipv6Address{}, fmt.Errorf("inconsistent address flags")
		}
	}
	const unusable = unix.IFA_F_TENTATIVE | unix.IFA_F_DEPRECATED | unix.IFA_F_DADFAILED | unix.IFA_F_OPTIMISTIC
	const allowed = unusable | unix.IFA_F_PERMANENT | unix.IFA_F_NODAD | unix.IFA_F_SECONDARY | unix.IFA_F_MANAGETEMPADDR | unix.IFA_F_NOPREFIXROUTE | unix.IFA_F_STABLE_PRIVACY
	ci := a[unix.IFA_CACHEINFO]
	if flags&^allowed != 0 || len(ci) != 16 {
		return ipv6Address{}, fmt.Errorf("unsupported address flags or missing lifetime")
	}
	p, v := evOrder.Uint32(ci), evOrder.Uint32(ci[4:])
	if p > v {
		return ipv6Address{}, fmt.Errorf("preferred exceeds valid lifetime")
	}
	state := ipv6Yes
	if flags&unusable != 0 || p == 0 {
		state = ipv6No
	}
	return ipv6Address{IP: ip, Preferred: state, Preference: evLifetime(start, p, time.Second), Valid: evLifetime(start, v, time.Second)}, nil
}

func evRule(b []byte, a evAttrs) (ipv6RuleFact, error) {
	if err := a.widths(map[uint16]int{unix.FRA_PRIORITY: 4, unix.FRA_TABLE: 4, unix.FRA_FWMARK: 4, unix.FRA_FWMASK: 4, unix.FRA_SUPPRESS_PREFIXLEN: 4, unix.FRA_SUPPRESS_IFGROUP: 4, unix.FRA_PROTOCOL: 1}); err != nil {
		return ipv6RuleFact{}, err
	}
	flags := evOrder.Uint32(b[8:])
	// PERMANENT only prevents deletion; it does not affect rule matching.
	if b[1]|b[2]|b[3]|b[5]|b[6] != 0 || b[7] != unix.FR_ACT_TO_TBL || flags&^uint32(unix.FIB_RULE_PERMANENT|unix.FIB_RULE_INVERT) != 0 {
		return ipv6RuleFact{}, fmt.Errorf("unsupported rule header/control flow")
	}
	table, err := evTable(b[4], a, unix.FRA_TABLE)
	if err != nil {
		return ipv6RuleFact{}, err
	}
	r := ipv6RuleFact{Kind: ipv6Lookup, Table: table, Priority: a.u32(unix.FRA_PRIORITY)}
	if a[unix.FRA_PRIORITY] == nil && table != ipv6LocalTable {
		return ipv6RuleFact{}, fmt.Errorf("missing nonlocal rule priority")
	}
	if a[unix.FRA_SUPPRESS_IFGROUP] != nil && a.u32(unix.FRA_SUPPRESS_IFGROUP) != ipv6FullMask {
		return ipv6RuleFact{}, fmt.Errorf("interface-group suppression")
	}
	if a[unix.FRA_SUPPRESS_PREFIXLEN] != nil {
		switch a.u32(unix.FRA_SUPPRESS_PREFIXLEN) {
		case ipv6FullMask: // disabled sentinel
		case 0:
			r.SuppressDefault = true
		default:
			return ipv6RuleFact{}, fmt.Errorf("unsupported prefix suppression")
		}
	}
	if a[unix.FRA_FWMARK] != nil || a[unix.FRA_FWMASK] != nil {
		r.Mark, r.Mask = a.u32(unix.FRA_FWMARK), a.u32(unix.FRA_FWMASK)
		if a[unix.FRA_FWMASK] == nil && r.Mark != 0 {
			r.Mask = ipv6FullMask
		} // Linux default
		if r.Mask == 0 || r.Mark&^r.Mask != 0 {
			return ipv6RuleFact{}, fmt.Errorf("invalid mark selector")
		}
		r.Kind = ipv6MarkLookup
	}
	if flags&unix.FIB_RULE_INVERT != 0 {
		if r.Kind != ipv6MarkLookup || r.Mask != ipv6FullMask {
			return ipv6RuleFact{}, fmt.Errorf("unsupported inversion")
		}
		r.Kind = ipv6InvertedExactLookup
	}
	return r, nil
}

func evRoute6(b []byte, a evAttrs, start time.Time) (r ipv6RouteFact, multicast bool, err error) {
	if err := a.widths(map[uint16]int{unix.RTA_DST: 16, unix.RTA_OIF: 4, unix.RTA_GATEWAY: 16, unix.RTA_PREFSRC: 16, unix.RTA_PRIORITY: 4, unix.RTA_CACHEINFO: 32, unix.RTA_TABLE: 4, unix.RTA_PREF: 1, unix.RTA_PAD: 0}); err != nil {
		return r, false, err
	}
	flags := evOrder.Uint32(b[8:])
	if b[1] > 128 || b[2]|b[3] != 0 || flags != 0 || (a[unix.RTA_PREF] != nil && a[unix.RTA_PREF][0] != 0) {
		return r, false, fmt.Errorf("unsupported IPv6 route header or preference (flags=%#x)", flags)
	}
	switch b[5] {
	case unix.RTPROT_KERNEL, unix.RTPROT_BOOT, unix.RTPROT_STATIC, unix.RTPROT_RA:
	default:
		return r, false, fmt.Errorf("unsupported route origin %d", b[5])
	}
	// Linux IPv6 FIB dumps report universe scope. Do not ignore other scopes.
	if b[6] != unix.RT_SCOPE_UNIVERSE {
		return r, false, fmt.Errorf("unsupported IPv6 scope")
	}
	r.Table, err = evTable(b[4], a, unix.RTA_TABLE)
	if err != nil {
		return r, false, err
	}
	dst := evAddr(a[unix.RTA_DST])
	if !dst.IsValid() && b[1] == 0 {
		dst = netip.IPv6Unspecified()
	}
	r.Prefix = netip.PrefixFrom(dst, int(b[1]))
	r.IfIndex, r.Gateway, r.PreferredSource = a.u32(unix.RTA_OIF), evAddr(a[unix.RTA_GATEWAY]), evAddr(a[unix.RTA_PREFSRC])
	ci := a[unix.RTA_CACHEINFO]
	if ci == nil {
		return r, false, fmt.Errorf("missing route cacheinfo")
	}
	for off := 0; off < len(ci); off += 4 {
		if off != 8 && evOrder.Uint32(ci[off:]) != 0 {
			return r, false, fmt.Errorf("unexpected FIB route cacheinfo at offset %d", off)
		}
	}
	// Linux rt6_fill_node passes remaining jiffies to rtnl_put_cacheinfo,
	// which reports signed USER_HZ (100 Hz on amd64) ticks. No exposed
	// RTF_EXPIRES bit distinguishes zero from a rounded near-expiry route.
	// Treat zero as due, even for genuinely permanent routes.
	ticks := int32(evOrder.Uint32(ci[8:]))
	r.Lifetime = ipv6Lifetime{Kind: ipv6Finite, Until: start.Add((time.Duration(ticks) - 1) * 10 * time.Millisecond)}
	switch b[7] {
	case unix.RTN_UNICAST:
		r.Kind = ipv6DeviceRoute
		if r.Gateway.IsValid() {
			r.Kind = ipv6GatewayRoute
		}
	case unix.RTN_LOCAL:
		r.Kind = ipv6LocalRoute
	case unix.RTN_BLACKHOLE, unix.RTN_UNREACHABLE, unix.RTN_PROHIBIT:
		r.Kind = ipv6TerminalRoute
	case unix.RTN_MULTICAST:
		// Kernel per-device local multicast prefix. Cannot match any
		// admitted destination or gateway; never generalize to other
		// multicast routes, tables or prefixes.
		if r.Table == ipv6LocalTable && b[5] == unix.RTPROT_KERNEL && r.Prefix == netip.MustParsePrefix("ff00::/8") &&
			r.IfIndex != 0 && !r.Gateway.IsValid() && !r.PreferredSource.IsValid() && ticks == 0 {
			return r, true, nil
		}
		fallthrough
	default:
		return r, false, fmt.Errorf("unsupported route type %d", b[7])
	}
	if !ipv6UnderstoodRoute(r) {
		return r, false, fmt.Errorf("unsupported IPv6 route shape")
	}
	return r, false, nil
}

func evRoute4(b []byte, a evAttrs) (uint32, error) {
	// Only table occupancy is used. Do not infer reachability or
	// equivalence from IPv4 route contents.
	if err := a.widths(map[uint16]int{unix.RTA_DST: 4, unix.RTA_OIF: 4, unix.RTA_GATEWAY: 4, unix.RTA_PREFSRC: 4, unix.RTA_PRIORITY: 4, unix.RTA_TABLE: 4}); err != nil {
		return 0, err
	}
	if b[1] > 32 || b[2]|b[3] != 0 || evOrder.Uint32(b[8:]) != 0 || (b[1] != 0 && a[unix.RTA_DST] == nil) {
		return 0, fmt.Errorf("unsupported IPv4 route header")
	}
	switch b[7] {
	case unix.RTN_UNICAST, unix.RTN_LOCAL, unix.RTN_BROADCAST, unix.RTN_BLACKHOLE, unix.RTN_UNREACHABLE, unix.RTN_PROHIBIT:
	default:
		return 0, fmt.Errorf("unsupported IPv4 route type %d", b[7])
	}
	return evTable(b[4], a, unix.RTA_TABLE)
}

func evString(b []byte) string {
	if len(b) < 2 || b[len(b)-1] != 0 || strings.IndexByte(string(b[:len(b)-1]), 0) >= 0 {
		return ""
	}
	return string(b[:len(b)-1])
}

func evLink(b []byte, a evAttrs, s *ipv6Snapshot) error {
	// Known link metadata irrelevant to these two observations (admin-up
	// and carrier) is explicitly allowed. In particular AF_SPEC is an
	// opaque protocol-settings envelope, not proof of any sysctl or of
	// standalone topology; stats and linkinfo also confer no trust.
	if err := a.widths(map[uint16]int{
		1: 6, 2: 6, 3: -1, 4: 4, 5: 4, 6: -1, 7: -1, 10: 4, 13: 4, 14: -1,
		16: 1, 17: 1, 18: -1, 20: -1, 23: -1, 26: -1, 27: 4, 30: 4, 31: 4, 32: 4,
		33: 1, 35: 4, 37: 4, 39: 1, 40: 4, 41: 4, 42: 0, 43: -1, 47: 4, 48: 4,
		50: 4, 51: 4, 58: 4, 59: 4, 60: 4, 61: 4, 63: 4, 64: 4,
		66: 4, 67: 1, 68: 2, 69: 2, 70: 4, // pacing horizon, netns immutable, head/tailroom, pacing
		0x803e: 0, // IFLA_DEVLINK_PORT: empty management envelope
		0x8041: 0, // IFLA_DPLL_PIN: empty management envelope
	}); err != nil {
		return err
	}
	if b[1] != 0 || evOrder.Uint16(b[2:]) != unix.ARPHRD_ETHER ||
		evOrder.Uint32(b[4:]) == 0 || len(a[unix.IFLA_CARRIER]) != 1 || a[unix.IFLA_CARRIER][0] > 1 {
		return fmt.Errorf("unsupported link header or missing carrier")
	}
	s.IfIndex = evOrder.Uint32(b[4:])
	s.Up, s.Carrier = ipv6No, ipv6No
	if evOrder.Uint32(b[8:])&unix.IFF_UP != 0 {
		s.Up = ipv6Yes
	}
	if a[unix.IFLA_CARRIER][0] == 1 {
		s.Carrier = ipv6Yes
	}
	return nil
}

func evDecode(req ipv6Request, link string, tr evTrace) (ipv6Snapshot, error) {
	if link == "" || len(tr.dumps) != len(evQueries) || tr.dumps[0].start.IsZero() ||
		tr.end.Before(tr.dumps[0].start) || tr.end.Sub(tr.dumps[0].start) >= evMaxAge {
		return ipv6Snapshot{}, fmt.Errorf("invalid trace envelope")
	}
	s := ipv6Snapshot{For: req, ObservedAt: tr.dumps[0].start}
	last := s.ObservedAt
	for i, d := range tr.dumps {
		if d.query != evQueries[i] || d.port == 0 || d.start.Before(last) || d.start.After(tr.end) || len(d.packets) > evMaxPackets {
			return ipv6Snapshot{}, fmt.Errorf("invalid trace sequence at dump %d", i)
		}
		last = d.start
		var f evFrame
		for _, p := range d.packets {
			if err := f.add(d.query, d.port, p); err != nil {
				return ipv6Snapshot{}, fmt.Errorf("dump %d: %w", i, err)
			}
		}
		if !f.done {
			return ipv6Snapshot{}, fmt.Errorf("dump %d missing DONE", i)
		}
		for _, b := range f.records {
			if err := evRecord(i, b, d.start, link, &s); err != nil {
				return ipv6Snapshot{}, fmt.Errorf("dump %d: %w", i, err)
			}
		}
		if i == 0 && s.IfIndex == 0 {
			return ipv6Snapshot{}, fmt.Errorf("uplink not found")
		}
	}
	slices.Sort(s.OccupiedTables4)
	s.OccupiedTables4 = slices.Compact(s.OccupiedTables4)
	s.Complete = ipv6Yes // supported routing dumps only; no topology/placement/mark assertions
	return s, nil
}

func evRecord(i int, b []byte, start time.Time, link string, s *ipv6Snapshot) error {
	a, err := evAttributes(b[evQueries[i].size:])
	if err != nil {
		return err
	}
	switch i {
	case 0:
		name := evString(a[unix.IFLA_IFNAME])
		if name == "" {
			return fmt.Errorf("invalid link name")
		}
		if name != link {
			return nil
		} // not the requested interface
		if s.IfIndex != 0 {
			return fmt.Errorf("duplicate uplink")
		}
		return evLink(b, a, s)
	case 1:
		if evOrder.Uint32(b[4:]) != s.IfIndex {
			return nil
		}
		addr, err := evAddress(b, a, start)
		if err != nil {
			return err
		}
		s.Addresses = append(s.Addresses, addr)
	case 2:
		r, multicast, err := evRoute6(b, a, start)
		if err != nil {
			return err
		}
		if !multicast {
			s.Routes6 = append(s.Routes6, r)
		}
	case 3:
		t, err := evRoute4(b, a)
		if err != nil {
			return err
		}
		s.OccupiedTables4 = append(s.OccupiedTables4, t)
	case 4, 5:
		r, err := evRule(b, a)
		if err != nil {
			return err
		}
		if i == 4 {
			s.Rules4 = append(s.Rules4, r)
		} else {
			s.Rules6 = append(s.Rules6, r)
		}
	}
	return nil
}
