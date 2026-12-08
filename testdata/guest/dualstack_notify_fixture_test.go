//go:build linux && amd64 && byway_dualstack_fixture && byway_ipv6_evidence_fixture

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

var dsNotifySource = netip.MustParseAddr("2001:db8:10::2")
var dsNotifyPreferenceMismatch = errors.New("fresh dump disagrees with expected source preference")
var dsNotifyObservationGap = errors.New("IPv6 notification receive gap: MSG_TRUNC")

func dsStopAwaitWitness(work string, observerFD int) error {
	for until := time.Now().Add(4 * time.Second); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
		if err := dsStopLive(observerFD); err != nil {
			return err
		}
		var ready dsLossReady
		if err := dsLossRead(work, "witness", &ready); !errors.Is(err, os.ErrNotExist) {
			if err != nil {
				return err
			}
			if ready.Controller.PID != os.Getpid() {
				return errors.New("initial notify witness belongs to another controller")
			}
			return nil
		}
	}
	return errors.New("initial notify witness timed out")
}

func dsNotifyOpen() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err == nil {
		err = unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, unix.RTNLGRP_IPV6_IFADDR)
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func dsNotifyRecord(b []byte, index uint32, start time.Time) (bool, bool, error) {
	if len(b) < 8 || b[0] != unix.AF_INET6 {
		return false, false, errors.New("invalid IPv6 ifaddr header")
	}
	a, err := evAttributes(b[8:])
	if err != nil {
		return false, false, err
	}
	if evOrder.Uint32(b[4:]) != index || evAddr(a[unix.IFA_ADDRESS]) != dsNotifySource {
		return false, false, nil
	}
	fact, err := evAddress(b, a, start)
	if err != nil {
		return false, false, err
	}
	p := evOrder.Uint32(a[unix.IFA_CACHEINFO])
	flags := uint32(b[2]) | a.u32(unix.IFA_FLAGS)
	if b[1] != 64 || fact.Valid.Kind != ipv6Permanent ||
		flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED|unix.IFA_F_OPTIMISTIC) != 0 ||
		(p != 0 && p != ^uint32(0)) || (fact.Preferred == ipv6Yes) != (p != 0) {
		return false, false, errors.New("unexpected fixture source lifetime, prefix or flags")
	}
	return true, p != 0, nil
}

func dsNotifyReadPreference(index uint32, want bool) error {
	q := evQueries[1]
	d, err := evReadDump(q)
	if err != nil {
		return err
	}
	var f evFrame
	for _, packet := range d.packets {
		if err := f.add(q, d.port, packet); err != nil {
			return err
		}
	}
	matches := 0
	var actual bool
	for _, b := range f.records {
		match, preferred, err := dsNotifyRecord(b, index, d.start)
		if err != nil {
			return err
		}
		if match {
			matches++
			actual = preferred
		}
	}
	if matches != 1 || time.Since(d.start) >= dsRoamAge {
		return errors.New("IPv6 preference dump ambiguous or expired")
	}
	if actual != want {
		return dsNotifyPreferenceMismatch
	}
	return nil
}

// Multicast is only a wakeup. Copy/parse this one datagram; no payload is
// passed to policy or reused as evidence in a later transition.
func dsNotifyReceive(fd int, index uint32, want, induceGap bool, wait time.Duration) (bool, error) {
	size := evMaxPacket
	if induceGap {
		size = 1
	}
	wake, err := dsNotifyReceiveSized(fd, index, want, size, wait)
	if induceGap && errors.Is(err, dsNotifyObservationGap) {
		return true, nil
	}
	return wake, err
}

// The foreground runtime and the protected-launch observer both classify
// the actual recvmsg result here. Only the guest fault fixture uses size 1.
func dsNotifyReceiveSized(fd int, index uint32, want bool, size int, wait time.Duration) (bool, error) {
	deadline := time.Now().Add(wait)
	for ms := time.Until(deadline); ms > 0; ms = time.Until(deadline) {
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, int((ms+time.Millisecond-1)/time.Millisecond))
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return false, err
		}
		if poll[0].Revents != unix.POLLIN {
			return false, fmt.Errorf("IPv6 notification poll flags %#x", poll[0].Revents)
		}
		buf := make([]byte, size)
		n, flags, src, err := evRecvWatch(fd, buf)
		if err != nil {
			return false, fmt.Errorf("IPv6 notification receive: %w", err)
		}
		sa, ok := src.(*unix.SockaddrNetlink)
		if !ok || sa.Pid != 0 || sa.Groups != 1<<(unix.RTNLGRP_IPV6_IFADDR-1) || n > size {
			return false, fmt.Errorf("unexpected IPv6 notification sender: %+v", src)
		}
		if flags&unix.MSG_TRUNC != 0 {
			return false, fmt.Errorf("%w: n=%d flags=%#x", dsNotifyObservationGap, n, flags)
		}
		if flags != 0 || n < 16 {
			return false, fmt.Errorf("unexpected notification size/flags: %d %#x", n, flags)
		}
		matches := 0
		for b := buf[:n]; len(b) != 0; {
			if len(b) < 16 {
				return false, errors.New("short IPv6 notification")
			}
			length := int(evOrder.Uint32(b))
			kind := evOrder.Uint16(b[4:])
			if length < 24 || evAlign(length) > len(b) || evOrder.Uint16(b[6:]) != 0 ||
				evOrder.Uint32(b[8:]) != 0 || evOrder.Uint32(b[12:]) != 0 ||
				(kind != unix.RTM_NEWADDR && kind != unix.RTM_DELADDR) {
				return false, fmt.Errorf("unexpected IPv6 notification framing type=%d len=%d header=%x", kind, length, b[:16])
			}
			match, preferred, err := dsNotifyRecord(b[16:length], index, time.Now())
			if err != nil {
				return false, err
			}
			if match {
				if kind != unix.RTM_NEWADDR || preferred != want {
					return false, errors.New("unexpected exact-source IPv6 address notification")
				}
				matches++
			}
			b = b[evAlign(length):]
		}
		if matches > 1 {
			return false, errors.New("duplicate exact-source records in notification datagram")
		}
		if matches == 1 {
			return true, nil
		}
	}
	return false, nil
}

func TestDualStackNotifyMechanical(t *testing.T) {
	dsMechanicalGuard(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	link, err := netlink.LinkByName("direct")
	must(err)
	index := uint32(link.Attrs().Index)
	fd, err := dsNotifyOpen()
	must(err)
	defer unix.Close(fd)
	stage := evStage{plan: dsIPv6Plan(index)}
	defer func() { must(stage.rollback(nil)) }()
	must(stage.install(nil))
	if got, err := dsNotifyReceive(fd, index, true, false, 25*time.Millisecond); got || err != nil {
		t.Fatalf("own route/rule publication reached address subscription: %t %v", got, err)
	}
	change := func(lifetime string, preferred, gap bool) {
		raw, err := exec.Command("/usr/sbin/ip", "-6", "addr", "change", "2001:db8:10::2/64",
			"dev", "direct", "nodad", "valid_lft", "forever", "preferred_lft", lifetime).CombinedOutput()
		if err != nil {
			t.Fatalf("change: %s (%v)", raw, err)
		}
		got, err := dsNotifyReceive(fd, index, preferred, gap, time.Second)
		must(err)
		if !got {
			t.Fatal("no real notification")
		}
		must(dsNotifyReadPreference(index, preferred))
	}
	change("0", false, false)
	must(stage.rollback(nil)) // exact route must survive deprecation unchanged
	change("forever", true, false)
	stage.plan = dsIPv6Plan(index)
	must(stage.install(nil))
	change("forever", true, true) // same preferred state, real refresh notification
}
