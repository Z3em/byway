package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"time"

	"golang.org/x/sys/unix"
)

var protectedOrder = binary.NativeEndian

const protectedPacket = 64 << 10

func protectedAlign(n int) int { return (n + 3) &^ 3 }

func protectedAttr(key uint16, value []byte) []byte {
	b := make([]byte, protectedAlign(4+len(value)))
	protectedOrder.PutUint16(b, uint16(4+len(value)))
	protectedOrder.PutUint16(b[2:], key)
	copy(b[4:], value)
	return b
}

// The v3 evidence decoder's bounded framing rules: kernel unicast only,
// exact multipart sequence, successful DONE, no interrupted/truncated dump.
func protectedFrame(b []byte, reply uint16, family byte, minSize int, port uint32) (rows [][]byte, done bool, err error) {
	return protectedMultipart(b, reply, unix.NLM_F_MULTI, family, minSize, port, "rtnetlink")
}

func protectedMultipart(b []byte, reply, recordFlags uint16, family byte, minSize int, port uint32, subsystem string) (rows [][]byte, done bool, err error) {
	for len(b) != 0 {
		if len(b) < 16 || done {
			return nil, false, fmt.Errorf("short or trailing %s message", subsystem)
		}
		n := int(protectedOrder.Uint32(b))
		kind, flags := protectedOrder.Uint16(b[4:]), protectedOrder.Uint16(b[6:])
		seq, pid := protectedOrder.Uint32(b[8:]), protectedOrder.Uint32(b[12:])
		wantFlags := uint16(unix.NLM_F_MULTI)
		if kind == reply {
			wantFlags = recordFlags
		}
		if n < 16 || n > len(b) || protectedAlign(n) > len(b) || flags != wantFlags || seq != 1 || pid != port {
			return nil, false, fmt.Errorf("invalid %s dump framing: type=%#x len=%d remaining=%d flags=%#x want=%#x seq=%d port_match=%t",
				subsystem, kind, n, len(b), flags, wantFlags, seq, pid == port)
		}
		body := b[16:n]
		switch kind {
		case unix.NLMSG_DONE:
			if len(body) != 4 {
				return nil, false, fmt.Errorf("invalid %s dump terminator length %d", subsystem, len(body))
			}
			if status := int32(protectedOrder.Uint32(body)); status != 0 {
				return nil, false, fmt.Errorf("failed %s dump: status=%d", subsystem, status)
			}
			done = true
		case reply:
			if len(body) < minSize || body[0] != family {
				return nil, false, fmt.Errorf("unexpected %s dump record", subsystem)
			}
			rows = append(rows, bytes.Clone(body))
		default:
			return nil, false, fmt.Errorf("unexpected %s dump type %#x", subsystem, kind)
		}
		b = b[protectedAlign(n):]
	}
	return rows, done, nil
}

func protectedExchange(protocol int, kind, flags uint16, body []byte, consume func([]byte, uint32) (bool, error)) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, protocol)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	for _, opt := range []int{unix.SO_RCVTIMEO, unix.SO_SNDTIMEO} {
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, opt, &unix.Timeval{Usec: 250000}); err != nil {
			return err
		}
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return err
	}
	port := sa.(*unix.SockaddrNetlink).Pid
	msg := make([]byte, protectedAlign(16+len(body)))
	protectedOrder.PutUint32(msg, uint32(16+len(body)))
	protectedOrder.PutUint16(msg[4:], kind)
	protectedOrder.PutUint16(msg[6:], unix.NLM_F_REQUEST|flags)
	protectedOrder.PutUint32(msg[8:], 1)
	protectedOrder.PutUint32(msg[12:], port)
	copy(msg[16:], body)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, protectedPacket)
	start := time.Now()
	for i := 0; i < 64 && time.Since(start) < 500*time.Millisecond; i++ {
		n, _, flags, src, err := unix.Recvmsg(fd, buf, nil, 0)
		if err != nil {
			return err
		}
		if a, ok := src.(*unix.SockaddrNetlink); !ok || a.Pid != 0 || a.Groups != 0 || flags != 0 || n < 16 || n > len(buf) {
			return fmt.Errorf("unexpected rtnetlink sender or datagram")
		}
		if consume == nil {
			b := buf[:n]
			if n < 36 || protectedOrder.Uint32(b) != uint32(n) || protectedOrder.Uint16(b[4:]) != unix.NLMSG_ERROR ||
				protectedOrder.Uint32(b[8:]) != 1 || protectedOrder.Uint32(b[12:]) != port || !bytes.Equal(b[20:36], msg[:16]) {
				return fmt.Errorf("unrecognized edit acknowledgement")
			}
			status := int32(protectedOrder.Uint32(b[16:]))
			if status < 0 {
				return unix.Errno(-status)
			}
			if status != 0 || n != 36 || protectedOrder.Uint16(b[6:])&^uint16(unix.NLM_F_CAPPED) != 0 {
				return fmt.Errorf("missing positive edit acknowledgement")
			}
			return nil
		}
		done, err := consume(buf[:n], port)
		if done || err != nil {
			return err
		}
	}
	return fmt.Errorf("rtnetlink exchange exceeded budget")
}

type protectedAttrs map[uint16][]byte

func protectedAttributes(b []byte) (protectedAttrs, error) {
	a := make(protectedAttrs)
	seen := make(map[uint16]bool)
	for len(b) != 0 {
		if len(b) < 4 {
			return nil, fmt.Errorf("short attribute")
		}
		n, k := int(protectedOrder.Uint16(b)), protectedOrder.Uint16(b[2:])
		if n < 4 || n > len(b) || protectedAlign(n) > len(b) || k == 0 || seen[k&0x3fff] {
			return nil, fmt.Errorf("invalid or duplicate rtnetlink attribute %#x", k)
		}
		seen[k&0x3fff] = true
		a[k] = b[4:n]
		b = b[protectedAlign(n):]
	}
	return a, nil
}

const (
	protectedTable6    = 1718
	protectedPriority6 = 218
	protectedMark6     = 0x10000
)

var (
	protectedDest6 = netip.MustParsePrefix("2001:db8:99::1/128")
	protectedGW6   = netip.MustParseAddr("2001:db8:10::1")
	protectedSrc6  = netip.MustParseAddr("2001:db8:10::2")
)

// Fixed v3 documentation-address route and local-output-only RPDB rule.
// The generic archived public-address planner is deliberately not used.
type protectedV6 struct {
	index uint32
}

func (s protectedV6) wire(rule bool) []byte {
	b := make([]byte, 12)
	b[0], b[1] = unix.AF_INET6, 128
	u32 := func(k uint16, v uint32) { b = append(b, protectedAttr(k, m1U32(v))...) }
	addr := func(k uint16, v netip.Addr) { b = append(b, protectedAttr(k, v.AsSlice())...) }
	if rule {
		b[7] = unix.FR_ACT_TO_TBL
		u32(unix.FRA_TABLE, protectedTable6)
		u32(unix.FRA_PRIORITY, protectedPriority6)
		addr(unix.FRA_DST, protectedDest6.Addr())
		u32(unix.FRA_FWMARK, protectedMark6)
		u32(unix.FRA_FWMASK, ^uint32(0))
		return append(b, protectedAttr(unix.FRA_IIFNAME, []byte("lo\x00"))...)
	}
	b[5], b[7] = unix.RTPROT_STATIC, unix.RTN_UNICAST
	protectedOrder.PutUint32(b[8:], unix.RTNH_F_ONLINK)
	u32(unix.RTA_TABLE, protectedTable6)
	addr(unix.RTA_DST, protectedDest6.Addr())
	u32(unix.RTA_OIF, s.index)
	addr(unix.RTA_GATEWAY, protectedGW6)
	addr(unix.RTA_PREFSRC, protectedSrc6)
	return b
}

func (s protectedV6) exact(rule bool, b []byte, a protectedAttrs) error {
	wire := s.wire(rule)
	want, err := protectedAttributes(wire[12:])
	if err != nil {
		return err
	}
	header := wire[:12]
	if rule {
		if b[4] == unix.RT_TABLE_COMPAT {
			header[4] = unix.RT_TABLE_COMPAT
		}
		for _, k := range []uint16{unix.FRA_SUPPRESS_PREFIXLEN, unix.FRA_SUPPRESS_IFGROUP} {
			if _, ok := a[k]; ok {
				want[k] = m1U32(^uint32(0))
			}
		}
		if _, ok := a[unix.FRA_PROTOCOL]; ok {
			want[unix.FRA_PROTOCOL] = []byte{unix.RTPROT_UNSPEC}
		}
	} else {
		header[4] = unix.RT_TABLE_COMPAT
		want[unix.RTA_PRIORITY] = m1U32(1024)
		want[unix.RTA_PREF] = []byte{0}
		want[unix.RTA_CACHEINFO] = make([]byte, 32)
		if _, ok := a[unix.RTA_PAD]; ok {
			want[unix.RTA_PAD] = []byte{}
		}
	}
	if !bytes.Equal(b[:12], header) || !reflect.DeepEqual(a, want) {
		return fmt.Errorf("ambiguous IPv6 reservation readback (rule=%t)", rule)
	}
	return nil
}

func (s protectedV6) check(route, rule bool) error {
	var routes, rules int
	for _, family := range []byte{unix.AF_INET, unix.AF_INET6} {
		for _, isRule := range []bool{false, true} {
			get, reply, tableKey := uint16(unix.RTM_GETROUTE), uint16(unix.RTM_NEWROUTE), uint16(unix.RTA_TABLE)
			if isRule {
				get, reply, tableKey = unix.RTM_GETRULE, unix.RTM_NEWRULE, unix.FRA_TABLE
			}
			body := [12]byte{family}
			err := protectedExchange(unix.NETLINK_ROUTE, get, unix.NLM_F_DUMP, body[:], func(buf []byte, port uint32) (bool, error) {
				rows, done, err := protectedFrame(buf, reply, family, 12, port)
				if err != nil {
					return false, err
				}
				for _, b := range rows {
					a, err := protectedAttributes(b[12:])
					if err != nil {
						return false, err
					}
					keys := []uint16{tableKey}
					if isRule {
						keys = append(keys, unix.FRA_PRIORITY)
					}
					for _, k := range keys {
						for _, flags := range []uint16{0, 0x4000, 0x8000, 0xc000} {
							if v, ok := a[k|flags]; ok && (flags != 0 || len(v) != 4) {
								return false, fmt.Errorf("malformed reservation key %d", k)
							}
						}
					}
					table, priority := uint32(b[4]), uint32(0)
					if v := a[tableKey]; v != nil {
						table = protectedOrder.Uint32(v)
						if b[4] != 0 && uint32(b[4]) != table && !(b[4] == unix.RT_TABLE_COMPAT && table > 255) {
							return false, fmt.Errorf("contradictory table identity")
						}
					}
					if isRule && a[unix.FRA_PRIORITY] != nil {
						priority = protectedOrder.Uint32(a[unix.FRA_PRIORITY])
					}
					if table != protectedTable6 && !(isRule && family == unix.AF_INET6 && priority == protectedPriority6) {
						continue
					}
					if family != unix.AF_INET6 || isRule && !rule || !isRule && !route {
						return false, fmt.Errorf("foreign IPv6 table or priority collision")
					}
					if err := s.exact(isRule, b, a); err != nil {
						return false, err
					}
					if isRule {
						rules++
					} else {
						routes++
					}
				}
				return done, nil
			})
			if err != nil {
				return err
			}
		}
	}
	if (routes == 1) != route || routes > 1 || (rules == 1) != rule || rules > 1 {
		return fmt.Errorf("unexpected IPv6 reservation counts: route=%d rule=%d", routes, rules)
	}
	return nil
}

func (s protectedV6) edit(rule, add bool) error {
	kind, flags := uint16(unix.RTM_DELROUTE), uint16(unix.NLM_F_ACK)
	switch {
	case add && rule:
		kind = unix.RTM_NEWRULE
	case add:
		kind = unix.RTM_NEWROUTE
	case rule:
		kind = unix.RTM_DELRULE
	}
	if add {
		flags |= unix.NLM_F_CREATE | unix.NLM_F_EXCL
	}
	return protectedExchange(unix.NETLINK_ROUTE, kind, flags, s.wire(rule), nil)
}

func protectedWatch() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err == nil {
		for _, grp := range []int{unix.RTNLGRP_LINK, unix.RTNLGRP_IPV4_IFADDR, unix.RTNLGRP_IPV6_IFADDR,
			unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE, unix.RTNLGRP_IPV4_RULE, unix.RTNLGRP_IPV6_RULE} {
			err = unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, grp)
			if err != nil {
				break
			}
		}
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

var errProtectedTopologyNotice = errors.New("topology-change notification")

func protectedWatchQuiet(fd int) error {
	var buf [16]byte
	_, _, _, _, err := unix.Recvmsg(fd, buf[:], nil, unix.MSG_PEEK)
	if err == unix.EAGAIN {
		return nil
	}
	if err != nil {
		return fmt.Errorf("topology observer fault: %w", err)
	}
	// Any notification, malformed datagram, or loss closes the scope.
	// The contents never grant readiness.
	return errProtectedTopologyNotice
}
