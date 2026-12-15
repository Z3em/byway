package routing

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

func Watch() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	fail := func(err error) (int, error) { unix.Close(fd); return -1, err }
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fail(err)
	}
	for _, g := range []int{unix.RTNLGRP_LINK, unix.RTNLGRP_IPV4_IFADDR, unix.RTNLGRP_IPV6_IFADDR,
		unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE, unix.RTNLGRP_IPV4_RULE,
		unix.RTNLGRP_IPV6_RULE, unix.RTNLGRP_NEXTHOP} {
		if err = unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, g); err != nil {
			return fail(err)
		}
	}
	return fd, nil
}

func DrainWatch(fd int, visit func(syscall.NetlinkMessage) error) error {
	b := make([]byte, 65536)
	for range 256 {
		n, _, flags, src, err := unix.Recvmsg(fd, b, nil, unix.MSG_DONTWAIT)
		if err == unix.EAGAIN {
			return nil
		}
		if err == unix.EINTR {
			continue
		}
		from, ok := src.(*unix.SockaddrNetlink)
		if err != nil || !ok || from.Pid != 0 || flags&unix.MSG_TRUNC != 0 {
			return fmt.Errorf("routing notification continuity lost: %v", err)
		}
		ms, err := syscall.ParseNetlinkMessage(b[:n])
		if err != nil || len(ms) == 0 {
			return fmt.Errorf("invalid routing notification: %v", err)
		}
		for _, m := range ms {
			if m.Header.Type < unix.NLMSG_MIN_TYPE {
				return fmt.Errorf("unexpected routing notification type %d", m.Header.Type)
			}
			if visit != nil {
				if err := visit(m); err != nil {
					return err
				}
			}
		}
	}
	return fmt.Errorf("routing notification drain limit exceeded")
}

type RouteEvent struct {
	Add, Rule, Default bool
	Table, Priority    uint32
	Family             int
}

func ProtectedEvent(m syscall.NetlinkMessage) (RouteEvent, bool, error) {
	var e RouteEvent
	switch m.Header.Type {
	case unix.RTM_NEWRULE, unix.RTM_DELRULE:
		e.Rule = true
		e.Add = m.Header.Type == unix.RTM_NEWRULE
	case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
		e.Add = m.Header.Type == unix.RTM_NEWROUTE
	default:
		return e, false, nil
	}
	if len(m.Data) < 12 {
		return e, false, fmt.Errorf("short route notification")
	}
	switch m.Data[0] {
	case unix.AF_INET:
	case unix.AF_INET6:
		e.Family = 1
	default:
		return e, false, nil
	}
	a, ok := attributes(m.Data[12:])
	if !ok {
		return e, false, fmt.Errorf("malformed route notification")
	}
	e.Table = uint32(m.Data[4])
	table, prio := uint16(unix.RTA_TABLE), uint16(unix.RTA_PRIORITY)
	if e.Rule {
		table, prio = unix.FRA_TABLE, unix.FRA_PRIORITY
	}
	if a[table] != nil {
		e.Table = attr32(a[table])
	}
	e.Default = !e.Rule && m.Data[1] == 0
	e.Priority = attr32(a[prio])
	return e, true, nil
}

func (r RouteObject) Event(add bool) RouteEvent {
	p := r.Priority
	if !r.rule() {
		p = routeMetric(r.Kind)
	}
	return RouteEvent{add, r.rule(), r.Kind == "route" || r.Kind == "unreachable", r.Table, p, r.Family}
}

// Tie generation continuity to selected-device inputs, including changes
// which revert before a pair of inventory dumps could observe them.
func UplinkEvent(m syscall.NetlinkMessage, index uint32) bool {
	if index == 0 {
		return false
	}
	d := m.Data
	switch m.Header.Type {
	case unix.RTM_NEWLINK, unix.RTM_DELLINK:
		return len(d) >= 16 && attr32(d[4:8]) == index
	case unix.RTM_NEWADDR, unix.RTM_DELADDR:
		return len(d) >= 8 && attr32(d[4:8]) == index
	case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
		if len(d) < 12 {
			return false
		}
		a, ok := attributes(d[12:])
		t := uint32(d[4])
		if a[unix.RTA_TABLE] != nil {
			t = attr32(a[unix.RTA_TABLE])
		}
		return ok && (t == 254 || t == 255) && attr32(a[unix.RTA_OIF]) == index
	}
	return false
}
