package routing

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

func attributes(b []byte) (map[uint16][]byte, bool) {
	a := make(map[uint16][]byte)
	for len(b) != 0 {
		if len(b) < 4 {
			return nil, false
		}
		n := int(binary.NativeEndian.Uint16(b))
		t := binary.NativeEndian.Uint16(b[2:]) &^ unix.NLA_F_NESTED
		aligned := (n + 3) &^ 3
		if n < 4 || aligned > len(b) || a[t] != nil {
			return nil, false
		}
		a[t] = b[4:n]
		b = b[aligned:]
	}
	return a, true
}

func attr32(a []byte) uint32 {
	if len(a) == 4 {
		return binary.NativeEndian.Uint32(a)
	}
	return 0
}

// The dump names the installed LWT program, but does not expose its ID.
// The caller must additionally establish exclusive installation provenance,
// pin identity, and continuity of routing notifications. Owned forwarding
// defaults and unreachable guards are both verified against the raw dump so
// an iproute2 rendering cannot hide extra attributes.
func VerifyLeaseRoutes(routes []RouteObject) error {
	want := make(map[[2]uint32][]RouteObject)
	count := 0
	for _, r := range routes {
		if r.Kind != "route" && r.Kind != "unreachable" {
			continue
		}
		if r.Kind == "route" && r.Lease == "" {
			return fmt.Errorf("owned forwarding route lacks a lease")
		}
		key := [2]uint32{uint32([]byte{unix.AF_INET, unix.AF_INET6}[r.Family]), r.Table}
		want[key] = append(want[key], r)
		count++
	}
	if count == 0 {
		return nil
	}
	ms, err := rawRoutes()
	if err != nil {
		return err
	}
	seen := make(map[[2]uint32][]bool)
	for _, m := range ms {
		if m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return fmt.Errorf("interrupted raw route dump")
		}
		if m.Header.Type != unix.RTM_NEWROUTE {
			continue
		}
		d := m.Data
		if len(d) < 12 {
			return fmt.Errorf("short raw route")
		}
		a, ok := attributes(d[12:])
		if !ok {
			return fmt.Errorf("malformed raw route attributes")
		}
		t := uint32(d[4])
		if a[unix.RTA_TABLE] != nil {
			t = attr32(a[unix.RTA_TABLE])
		}
		key := [2]uint32{uint32(d[0]), t}
		expected, needed := want[key]
		if !needed || d[7] == unix.RTN_THROW {
			continue
		}
		matched := make([]bool, len(expected))
		if seen[key] != nil {
			matched = seen[key]
		}
		found := false
		for i, r := range expected {
			if matched[i] {
				continue
			}
			if r.Kind == "route" && matchRawLease(d, a, r) || r.Kind == "unreachable" && matchRawGuard(d, a, r) {
				matched[i], found = true, true
				break
			}
		}
		if !found {
			return fmt.Errorf("raw lease or guard route mismatch")
		}
		seen[key] = matched
	}
	for key, expected := range want {
		matched := seen[key]
		if len(matched) != len(expected) {
			return fmt.Errorf("raw lease or guard route missing")
		}
		for _, ok := range matched {
			if !ok {
				return fmt.Errorf("raw lease or guard route missing")
			}
		}
	}
	return nil
}

func matchRawGuard(d []byte, a map[uint16][]byte, r RouteObject) bool {
	if d[1] != 0 || d[2] != 0 || d[3] != 0 || d[5] != unix.RTPROT_STATIC ||
		d[6] != 0 || d[7] != unix.RTN_UNREACHABLE || attr32(d[8:12]) != 0 ||
		attr32(a[unix.RTA_PRIORITY]) != 2 || a[unix.RTA_DST] != nil {
		return false
	}
	for k, v := range a {
		switch k {
		case unix.RTA_TABLE, unix.RTA_PRIORITY:
		case unix.RTA_OIF:
			if r.Family != 1 || attr32(v) != 1 {
				return false
			}
		case unix.RTA_PREF:
			if r.Family != 1 || !bytes.Equal(v, []byte{0}) {
				return false
			}
		case unix.RTA_CACHEINFO:
			if r.Family != 1 || len(v) != 32 || attr32(v[8:12]) != 0 {
				return false
			}
		default:
			return false
		}
	}
	if r.Family == 1 && a[unix.RTA_OIF] == nil {
		return false
	}
	return true
}

func rawRoutes() ([]syscall.NetlinkMessage, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 200000}); err != nil {
		return nil, err
	}
	kernel := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err = unix.Bind(fd, kernel); err != nil {
		return nil, err
	}
	req := binary.NativeEndian.AppendUint32(nil, 28)
	req = binary.NativeEndian.AppendUint16(req, unix.RTM_GETROUTE)
	req = binary.NativeEndian.AppendUint16(req, unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	req = binary.NativeEndian.AppendUint32(req, 1)
	req = append(req, make([]byte, 16)...)
	if err = unix.Sendto(fd, req, 0, kernel); err != nil {
		return nil, err
	}
	var routes []syscall.NetlinkMessage
	limit := bootNow() + 200_000_000
	var size int
	for bootNow() < limit && size < dumpLimit {
		buf := make([]byte, 65536)
		n, _, flags, src, err := unix.Recvmsg(fd, buf, nil, 0)
		sa, ok := src.(*unix.SockaddrNetlink)
		if err != nil || !ok || sa.Pid != 0 || flags&unix.MSG_TRUNC != 0 {
			return nil, fmt.Errorf("unverified raw route dump: %v", err)
		}
		size += n
		ms, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		for i, m := range ms {
			if m.Header.Seq != 1 || m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return nil, fmt.Errorf("interrupted or inconsistent raw route dump")
			}
			switch m.Header.Type {
			case unix.NLMSG_DONE:
				if len(m.Data) != 4 || attr32(m.Data) != 0 || i != len(ms)-1 {
					return nil, fmt.Errorf("raw route dump failed")
				}
				return routes, nil
			case unix.RTM_NEWROUTE:
				routes = append(routes, m)
			default:
				return nil, fmt.Errorf("unexpected raw route message")
			}
		}
	}
	return nil, fmt.Errorf("raw route dump exceeds budget")
}

func matchRawLease(d []byte, a map[uint16][]byte, r RouteObject) bool {
	if d[1] != 0 || d[2] != 0 || d[3] != 0 || d[5] != unix.RTPROT_STATIC ||
		d[6] != 0 || d[7] != unix.RTN_UNICAST || attr32(d[8:12]) != 0 ||
		attr32(a[unix.RTA_OIF]) != r.IfIndex || attr32(a[unix.RTA_PRIORITY]) != 1 ||
		!bytes.Equal(a[unix.RTA_GATEWAY], netip.MustParseAddr(r.Gateway).AsSlice()) ||
		!bytes.Equal(a[unix.RTA_ENCAP_TYPE], binary.NativeEndian.AppendUint16(nil, 6)) {
		return false
	}
	if r.HopLimit == 0 {
		if a[unix.RTA_METRICS] != nil {
			return false
		}
	} else {
		metrics, ok := attributes(a[unix.RTA_METRICS])
		if !ok || len(metrics) != 1 || attr32(metrics[unix.RTAX_HOPLIMIT]) != r.HopLimit {
			return false
		}
	}
	for k, v := range a {
		switch k {
		case unix.RTA_TABLE, unix.RTA_OIF, unix.RTA_PRIORITY, unix.RTA_GATEWAY, unix.RTA_ENCAP_TYPE, unix.RTA_ENCAP, unix.RTA_METRICS:
		case unix.RTA_PREF:
			if r.Family != 1 || !bytes.Equal(v, []byte{0}) {
				return false
			}
		case unix.RTA_CACHEINFO:
			if r.Family != 1 || len(v) != 32 || attr32(v[8:12]) != 0 {
				return false
			}
		default:
			return false
		}
	}
	encap, ok := attributes(a[unix.RTA_ENCAP])
	if !ok || len(encap) != 1 {
		return false
	}
	out, ok := attributes(encap[2])
	return ok && len(out) == 1 && bytes.Equal(out[2], append([]byte(r.Lease), 0))
}
