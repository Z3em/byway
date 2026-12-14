package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"unsafe"

	rtnlattrs "github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

func directGroupHooks(group *os.File, create uint32) error {
	if group == nil {
		return errors.New("direct cgroup unavailable")
	}
	if err := protectedHookCheck(group, create); err != nil {
		return err
	}
	for _, attach := range []uint32{unix.BPF_CGROUP_INET_INGRESS, unix.BPF_CGROUP_INET_EGRESS, unix.BPF_CGROUP_SOCK_OPS,
		unix.BPF_CGROUP_INET4_BIND, unix.BPF_CGROUP_INET6_BIND, unix.BPF_CGROUP_INET4_POST_BIND, unix.BPF_CGROUP_INET6_POST_BIND,
		unix.BPF_CGROUP_INET4_CONNECT, unix.BPF_CGROUP_INET6_CONNECT, unix.BPF_CGROUP_UDP4_SENDMSG, unix.BPF_CGROUP_UDP6_SENDMSG,
		unix.BPF_CGROUP_SETSOCKOPT} {
		if err := protectedCgroupHookCheck(group, attach, 0); err != nil {
			return err
		}
	}
	return nil
}

func directDeviceHooks(index int) error {
	fd, err := unix.Open("/proc/self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	for _, target := range []struct{ id, attach int }{
		{index, unix.BPF_TCX_INGRESS}, {index, unix.BPF_TCX_EGRESS}, {fd, unix.BPF_SK_LOOKUP},
	} {
		// Query counts only, without BPF_F_QUERY_EFFECTIVE: TCX targets
		// an ifindex, SK_LOOKUP targets the current netns fd.
		var attr [152]byte
		protectedOrder.PutUint32(attr[0:], uint32(target.id))
		protectedOrder.PutUint32(attr[4:], uint32(target.attach))
		if _, err := protectedBPF(unix.BPF_PROG_QUERY, unsafe.Pointer(&attr[0]), uintptr(len(attr))); err != nil {
			return fmt.Errorf("cannot verify direct device/netns BPF hook %d: %w", target.attach, err)
		}
		if protectedOrder.Uint32(attr[24:]) != 0 {
			return fmt.Errorf("foreign direct device/netns BPF hook %d", target.attach)
		}
	}
	return nil
}

func (d *personalDirect) checkOldOwnership() error {
	source := net.ParseIP(d.profile.DedicatedSource)
	if err := directConntrack(source); err != nil {
		return fmt.Errorf("direct conntrack readback: %w", err)
	}
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6", "udplite", "udplite6", "raw", "raw6"} {
		f, err := os.Open("/proc/net/" + proto)
		if os.IsNotExist(err) && (strings.HasPrefix(proto, "udplite") || strings.HasSuffix(proto, "6")) {
			continue // optional kernel protocol
		}
		if err != nil {
			return fmt.Errorf("direct socket ownership readback (%s): %w", proto, err)
		}
		err = directSocketOwners(f, source)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("direct socket ownership (%s): %w", proto, err)
		}
	}
	return nil
}

func directConntrack(source net.IP) error {
	for _, spec := range []struct {
		system, get, reply uint16
	}{
		{unix.NFNL_SUBSYS_CTNETLINK, rtnlattrs.IPCTNL_MSG_CT_GET, rtnlattrs.IPCTNL_MSG_CT_NEW},
		{unix.NFNL_SUBSYS_CTNETLINK_EXP, 1, 0}, // IPCTNL_MSG_EXP_GET / EXP_NEW
	} {
		err := protectedExchange(unix.NETLINK_NETFILTER, spec.system<<8|spec.get, unix.NLM_F_DUMP,
			[]byte{unix.AF_INET, unix.NFNETLINK_V0, 0, 0}, func(b []byte, port uint32) (bool, error) {
				rows, done, err := protectedMultipart(b, spec.system<<8|spec.reply, unix.NLM_F_MULTI, unix.AF_INET, 4, port, "IPv4 conntrack")
				if err != nil {
					return false, err
				}
				for _, row := range rows {
					if spec.system == unix.NFNL_SUBSYS_CTNETLINK_EXP {
						return false, errors.New("foreign IPv4 conntrack expectation")
					}
					if err := directConntrackRow(row, source); err != nil {
						return false, err
					}
				}
				return done, nil
			})
		if err != nil {
			return err
		}
	}
	return nil
}

func directConntrackRow(row []byte, source net.IP) error {
	if len(row) < 4 || row[0] != unix.AF_INET || row[1] != unix.NFNETLINK_V0 {
		return errors.New("unverified IPv4 conntrack record header")
	}
	top, err := protectedAttributes(row[4:])
	if err != nil {
		return err
	}
	nested := func(a protectedAttrs, key uint16) []byte {
		if b := a[key|unix.NLA_F_NESTED]; b != nil {
			return b
		}
		return a[key]
	}
	for _, key := range []uint16{rtnlattrs.CTA_TUPLE_ORIG, rtnlattrs.CTA_TUPLE_REPLY} {
		tuple, err := protectedAttributes(nested(top, key))
		if err != nil {
			return err
		}
		ip, err := protectedAttributes(nested(tuple, rtnlattrs.CTA_TUPLE_IP))
		if err != nil {
			return err
		}
		for _, k := range []uint16{rtnlattrs.CTA_IP_V4_SRC, rtnlattrs.CTA_IP_V4_DST} {
			if len(ip[k]) != net.IPv4len {
				return errors.New("missing or malformed conntrack IPv4 tuple address")
			}
			if net.IP(ip[k]).Equal(source) {
				return errors.New("ambient conntrack already claims the dedicated source")
			}
		}
	}
	return nil
}

func directSocketOwners(r io.Reader, source net.IP) error {
	scanner := bufio.NewScanner(r)
	if !scanner.Scan() || !strings.Contains(scanner.Text(), "local_address") {
		return errors.New("unverified local socket table header")
	}
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			return errors.New("malformed local socket row")
		}
		address, port, ok := strings.Cut(fields[1], ":")
		if !ok || len(port) != 4 || (len(address) != 8 && len(address) != 32) {
			return errors.New("malformed local socket address")
		}
		raw, err := hex.DecodeString(address)
		if err != nil {
			return err
		}
		// proc prints each native-endian u32 as hexadecimal.
		for i := 0; i < len(raw); i += 4 {
			protectedOrder.PutUint32(raw[i:], uint32(raw[i])<<24|uint32(raw[i+1])<<16|uint32(raw[i+2])<<8|uint32(raw[i+3]))
		}
		if net.IP(raw).Equal(source) {
			return errors.New("pre-existing local socket bound to dedicated source")
		}
	}
	return scanner.Err()
}
