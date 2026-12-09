//go:build byway_dualstack_fixture && byway_ipv6_evidence_fixture

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	nl "github.com/mdlayher/netlink"
	ct "github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

type dsV8Tuple struct{ src, dst netip.AddrPort }

func (t dsV8Tuple) reverse() dsV8Tuple { return dsV8Tuple{t.dst, t.src} }

const dsV8CTSubsystem = unix.NFNL_SUBSYS_CTNETLINK << 8
const dsV8CTTupleZone = 3 // CTA_TUPLE_ZONE from linux/netfilter/nfnetlink_conntrack.h

func dsV8CTEncode(a *nl.AttributeEncoder, t dsV8Tuple) {
	a.Nested(ct.CTA_TUPLE_IP|unix.NLA_F_NESTED, func(ip *nl.AttributeEncoder) error {
		src, dst := t.src.Addr().As4(), t.dst.Addr().As4()
		ip.Bytes(ct.CTA_IP_V4_SRC, src[:])
		ip.Bytes(ct.CTA_IP_V4_DST, dst[:])
		return nil
	})
	a.Nested(ct.CTA_TUPLE_PROTO|unix.NLA_F_NESTED, func(p *nl.AttributeEncoder) error {
		p.ByteOrder = binary.BigEndian
		p.Uint8(ct.CTA_PROTO_NUM, unix.IPPROTO_TCP)
		p.Uint16(ct.CTA_PROTO_SRC_PORT, t.src.Port())
		p.Uint16(ct.CTA_PROTO_DST_PORT, t.dst.Port())
		return nil
	})
}

func dsV8CTRequest(t dsV8Tuple) (nl.Message, error) {
	a := nl.NewAttributeEncoder()
	a.ByteOrder = binary.BigEndian
	a.Nested(ct.CTA_TUPLE_ORIG|unix.NLA_F_NESTED, func(n *nl.AttributeEncoder) error {
		dsV8CTEncode(n, t)
		return nil
	})
	a.Uint16(ct.CTA_ZONE, 0)
	data, err := a.Encode()
	return nl.Message{Header: nl.Header{
		Type: dsV8CTSubsystem | ct.IPCTNL_MSG_CT_GET, Flags: nl.Request,
	}, Data: append([]byte{unix.AF_INET, 0, 0, 0}, data...)}, err
}

// Kernel releases use both flagged and legacy unflagged nests. Reject
// duplicate, unknown or incorrectly sized fields inside the tuple.
func dsV8Attrs(b []byte, sizes map[uint16]int, extras bool) (map[uint16][]byte, error) {
	if len(b)%4 != 0 {
		return nil, errors.New("misaligned v8 conntrack attributes")
	}
	a, err := nl.NewAttributeDecoder(b)
	if err != nil {
		return nil, err
	}
	m := map[uint16][]byte{}
	for a.Next() {
		k := a.Type()
		size, ok := sizes[k]
		if !ok && extras {
			continue
		}
		v := a.Bytes()
		flags := a.TypeFlags()
		want := uint16(unix.NLA_F_NET_BYTEORDER)
		if size < 0 {
			want = unix.NLA_F_NESTED
		}
		if !ok || m[k] != nil || len(v) == 0 || (size >= 0 && len(v) != size) || flags&^want != 0 {
			return nil, errors.New("malformed or duplicate v8 conntrack attribute")
		}
		m[k] = v
	}
	return m, a.Err()
}

func dsV8CTTuple(b []byte) (dsV8Tuple, error) {
	bad := errors.New("invalid v8 IPv4/TCP conntrack tuple")
	t, err := dsV8Attrs(b, map[uint16]int{ct.CTA_TUPLE_IP: -1, ct.CTA_TUPLE_PROTO: -1, dsV8CTTupleZone: 2}, false)
	if z := t[dsV8CTTupleZone]; err != nil || (z != nil && binary.BigEndian.Uint16(z) != 0) {
		return dsV8Tuple{}, bad
	}
	ip, e1 := dsV8Attrs(t[ct.CTA_TUPLE_IP], map[uint16]int{ct.CTA_IP_V4_SRC: 4, ct.CTA_IP_V4_DST: 4}, false)
	p, e2 := dsV8Attrs(t[ct.CTA_TUPLE_PROTO], map[uint16]int{ct.CTA_PROTO_NUM: 1, ct.CTA_PROTO_SRC_PORT: 2, ct.CTA_PROTO_DST_PORT: 2}, false)
	if e1 != nil || e2 != nil || len(ip) != 2 || len(p) != 3 || p[ct.CTA_PROTO_NUM][0] != unix.IPPROTO_TCP {
		return dsV8Tuple{}, bad
	}
	src := netip.AddrFrom4([4]byte(ip[ct.CTA_IP_V4_SRC]))
	dst := netip.AddrFrom4([4]byte(ip[ct.CTA_IP_V4_DST]))
	sp, dp := binary.BigEndian.Uint16(p[ct.CTA_PROTO_SRC_PORT]), binary.BigEndian.Uint16(p[ct.CTA_PROTO_DST_PORT])
	if sp == 0 || dp == 0 {
		return dsV8Tuple{}, bad
	}
	return dsV8Tuple{netip.AddrPortFrom(src, sp), netip.AddrPortFrom(dst, dp)}, nil
}

func dsV8CTVerify(messages []nl.Message, original, wire dsV8Tuple) error {
	if len(messages) != 1 {
		return errors.New("v8 conntrack GET did not return exactly one flow")
	}
	m := messages[0]
	if m.Header.Type != dsV8CTSubsystem|ct.IPCTNL_MSG_CT_NEW || m.Header.Flags != nl.Multi ||
		len(m.Data) < 4 || string(m.Data[:4]) != "\x02\x00\x00\x00" {
		return errors.New("unexpected v8 conntrack GET envelope")
	}
	a, err := dsV8Attrs(m.Data[4:], map[uint16]int{ct.CTA_TUPLE_ORIG: -1, ct.CTA_TUPLE_REPLY: -1, ct.CTA_ZONE: 2}, true)
	// Linux omits CTA_ZONE for the default zone; an explicit value must be zero.
	if err != nil || (a[ct.CTA_ZONE] != nil && binary.BigEndian.Uint16(a[ct.CTA_ZONE]) != 0) {
		return errors.New("malformed v8 conntrack reply or unexpected zone")
	}
	got, e1 := dsV8CTTuple(a[ct.CTA_TUPLE_ORIG])
	reply, e2 := dsV8CTTuple(a[ct.CTA_TUPLE_REPLY])
	if e1 != nil || e2 != nil || got != original || reply.reverse() != wire {
		return errors.New("v8 conntrack original/reply tuple mismatch")
	}
	return nil
}

// ctnetlink_fill_info sets MULTI for a nonzero recipient port, even on the
// non-dump GET path, which unicasts one CT_NEW and never sends DONE.
func dsV8CTDatagram(b []byte, sender unix.Sockaddr, flags int, request nl.Message) (nl.Message, error) {
	addr, ok := sender.(*unix.SockaddrNetlink)
	if !ok || addr == nil || addr.Family != unix.AF_NETLINK || addr.Pid != 0 || addr.Groups != 0 || flags != 0 {
		return nl.Message{}, errors.New("v8 conntrack reply not intact kernel unicast")
	}
	var m nl.Message
	if m.UnmarshalBinary(b) != nil { // requires aligned datagram length == nlmsg_len
		return m, errors.New("v8 expected exactly one complete netlink message")
	}
	if request.Header.Sequence == 0 || request.Header.PID == 0 ||
		m.Header.Sequence != request.Header.Sequence || m.Header.PID != request.Header.PID {
		return m, errors.New("v8 conntrack reply sequence or recipient port mismatch")
	}
	if m.Header.Type == nl.Error {
		if m.Header.Flags == 0 && len(m.Data) >= 4+unix.NLMSG_HDRLEN {
			errno := int32(binary.NativeEndian.Uint32(m.Data))
			if errno < 0 && errno >= -4095 {
				return m, unix.Errno(-errno)
			}
		}
		return m, errors.New("unexpected v8 conntrack ACK or malformed errno")
	}
	if m.Header.Type != dsV8CTSubsystem|ct.IPCTNL_MSG_CT_NEW || m.Header.Flags != nl.Multi {
		return m, errors.New("unexpected v8 conntrack response type or flags")
	}
	return m, nil
}

func dsV8CTRead(raw syscall.RawConn) ([]byte, unix.Sockaddr, int, error) {
	b := make([]byte, 8192)
	var n, flags int
	var sender unix.Sockaddr
	var recvErr error
	// RawConn.Read observes the existing poll deadline. EAGAIN only waits for
	// readability; once recvmsg consumes a datagram there is no second read.
	err := raw.Read(func(fd uintptr) bool {
		n, _, flags, sender, recvErr = unix.Recvmsg(int(fd), b, nil, unix.MSG_DONTWAIT)
		return recvErr != unix.EAGAIN
	})
	if err != nil {
		return nil, nil, 0, err
	}
	if recvErr != nil {
		return nil, nil, 0, recvErr
	}
	return b[:n], sender, flags, nil
}

func dsV8Conntrack(ctx context.Context, ns *os.File, original, wire dsV8Tuple) error {
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil {
		return errors.New("v8 conntrack audit deadline unavailable")
	}
	request, err := dsV8CTRequest(original)
	if err != nil {
		return err
	}
	c, err := nl.Dial(unix.NETLINK_NETFILTER, &nl.Config{NetNS: int(ns.Fd())})
	if err != nil {
		return fmt.Errorf("v8 fixture conntrack socket: %w", err)
	}
	defer c.Close()
	if err := c.SetDeadline(deadline); err != nil {
		return err
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	request, err = c.Send(request)
	if err != nil {
		return fmt.Errorf("v8 exact conntrack GET send: %w", err)
	}
	b, sender, flags, err := dsV8CTRead(raw)
	if err != nil {
		return fmt.Errorf("v8 exact conntrack GET receive: %w", err)
	}
	m, err := dsV8CTDatagram(b, sender, flags, request)
	if err != nil {
		return fmt.Errorf("v8 exact conntrack GET reply: %w", err)
	}
	return dsV8CTVerify([]nl.Message{m}, original, wire)
}

func TestDualStackV8ExactConntrack(t *testing.T) {
	dst := netip.MustParseAddrPort("192.0.2.99:39666")
	original := dsV8Tuple{netip.MustParseAddrPort("198.51.100.2:40000"), dst}
	wire := dsV8Tuple{netip.MustParseAddrPort("203.0.113.2:40001"), dst}
	request, err := dsV8CTRequest(original)
	if err != nil || request.Header.Flags != nl.Request || request.Header.Type != dsV8CTSubsystem|ct.IPCTNL_MSG_CT_GET {
		t.Fatal("not a single non-dump GET", err)
	}
	a, err := dsV8Attrs(request.Data[4:], map[uint16]int{ct.CTA_TUPLE_ORIG: -1, ct.CTA_ZONE: 2}, false)
	got, e2 := dsV8CTTuple(a[ct.CTA_TUPLE_ORIG])
	if err != nil || e2 != nil || got != original || string(a[ct.CTA_ZONE]) != "\x00\x00" {
		t.Fatal("wrong exact lookup key")
	}
	response := func(orig, reply dsV8Tuple, zone uint16) nl.Message {
		a := nl.NewAttributeEncoder()
		a.ByteOrder = binary.BigEndian
		for i, tuple := range []dsV8Tuple{orig, reply} {
			a.Nested(uint16(i+1), func(n *nl.AttributeEncoder) error { dsV8CTEncode(n, tuple); return nil })
		}
		a.Uint16(ct.CTA_ZONE, zone)
		b, err := a.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return nl.Message{Header: nl.Header{Type: dsV8CTSubsystem | ct.IPCTNL_MSG_CT_NEW, Flags: nl.Multi}, Data: append([]byte{2, 0, 0, 0}, b...)}
	}
	good := response(original, wire.reverse(), 0)
	if err := dsV8CTVerify([]nl.Message{good}, original, wire); err != nil {
		t.Fatal(err)
	}
	request.Header.Sequence, request.Header.PID = 123, 456
	good.Header.Sequence, good.Header.PID = request.Header.Sequence, request.Header.PID
	marshal := func(m nl.Message) []byte {
		t.Helper()
		m.Header.Length = uint32(unix.NLMSG_HDRLEN + len(m.Data))
		b, err := m.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	packet := marshal(good)
	// One actual local datagram, no DONE. Synthetic netlink sender metadata
	// below exercises its validation without opening a host conntrack socket.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	r := os.NewFile(uintptr(fds[1]), "one-datagram-test")
	defer r.Close()
	if err := r.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := unix.Send(fds[0], packet, 0); err != nil {
		t.Fatal(err)
	}
	raw, err := r.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	b, _, flags, err := dsV8CTRead(raw)
	if err != nil || string(b) != string(packet) || flags != 0 {
		t.Fatal("one-datagram read did not return intact MULTI record", err)
	}
	kernel := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	parsed, err := dsV8CTDatagram(b, kernel, flags, request)
	if err != nil || dsV8CTVerify([]nl.Message{parsed}, original, wire) != nil {
		t.Fatal("one kernel CT_NEW with MULTI and no DONE was not accepted", err)
	}
	wrongSeq, wrongPID, wrongFlags, done := good, good, good, good
	wrongSeq.Header.Sequence++
	wrongPID.Header.PID++
	wrongFlags.Header.Flags |= nl.Acknowledge
	done.Header.Type, done.Data = nl.Done, nil
	for i, bad := range [][]byte{packet[:len(packet)-1], append(append([]byte(nil), packet...), packet...),
		marshal(wrongSeq), marshal(wrongPID), marshal(wrongFlags), marshal(done)} {
		if _, err := dsV8CTDatagram(bad, kernel, 0, request); err == nil {
			t.Fatalf("accepted invalid netlink datagram %d", i)
		}
	}
	for _, bad := range []unix.Sockaddr{nil, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Pid: 456},
		&unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1}} {
		if _, err := dsV8CTDatagram(packet, bad, 0, request); err == nil {
			t.Fatal("accepted non-kernel-unicast sender")
		}
	}
	if _, err := dsV8CTDatagram(packet, kernel, unix.MSG_TRUNC, request); err == nil {
		t.Fatal("accepted truncated receive")
	}
	kerr := good
	kerr.Header.Type, kerr.Header.Flags = nl.Error, 0
	kerr.Data = make([]byte, 4+unix.NLMSG_HDRLEN)
	errno := -int32(unix.ENOENT)
	binary.NativeEndian.PutUint32(kerr.Data, uint32(errno))
	if _, err := dsV8CTDatagram(marshal(kerr), kernel, 0, request); !errors.Is(err, unix.ENOENT) {
		t.Fatal("kernel errno not preserved", err)
	}
	binary.NativeEndian.PutUint32(kerr.Data, 0)
	if _, err := dsV8CTDatagram(marshal(kerr), kernel, 0, request); err == nil {
		t.Fatal("accepted ACK as flow evidence")
	}
	defaultZone := good
	defaultZone.Data = defaultZone.Data[:len(defaultZone.Data)-8]
	if err := dsV8CTVerify([]nl.Message{defaultZone}, original, wire); err != nil {
		t.Fatal("omitted default zone", err)
	}
	truncated := good
	truncated.Data = truncated.Data[:len(truncated.Data)-2]
	duplicatedZone := good
	duplicatedZone.Data = append(append([]byte(nil), good.Data...), good.Data[len(good.Data)-8:]...)
	badFlags := good
	badFlags.Header.Flags = nl.Multi | nl.Acknowledge
	badSport := dsV8Tuple{netip.AddrPortFrom(wire.src.Addr(), original.src.Port()), wire.dst}
	badDport := dsV8Tuple{wire.src, netip.AddrPortFrom(wire.dst.Addr(), wire.dst.Port()+1)}
	for i, bad := range [][]nl.Message{nil, {good, good}, {truncated}, {duplicatedZone}, {badFlags},
		{response(original, wire.reverse(), 1)}, {response(wire, wire.reverse(), 0)}, {response(original, wire, 0)},
		{response(original, badSport.reverse(), 0)}, {response(original, badDport.reverse(), 0)}} {
		if dsV8CTVerify(bad, original, wire) == nil {
			t.Fatalf("accepted incorrect conntrack evidence %d", i)
		}
	}
}
