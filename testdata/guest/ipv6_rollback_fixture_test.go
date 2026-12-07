//go:build linux && amd64 && byway_ipv6_evidence_fixture

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Only used by TestIPv6EvidenceRollback after its own pristine namespace
// guard. The namespace has one controller and no other writers.
type evStage struct {
	plan                             ipv6Plan
	routeOwned, ruleOwned, uncertain bool
}

func evOwnedWire(p ipv6Plan, rule bool) []byte {
	b := make([]byte, 12)
	b[0], b[1] = unix.AF_INET6, 128
	if rule {
		b[7] = unix.FR_ACT_TO_TBL
		b = append(b, evAttr(unix.FRA_TABLE, evU32(p.Rule.Table))...)
		b = append(b, evAttr(unix.FRA_PRIORITY, evU32(p.Rule.Priority))...)
		b = append(b, evAttr(unix.FRA_DST, p.Rule.Destination.Addr().AsSlice())...)
		b = append(b, evAttr(unix.FRA_FWMARK, evU32(p.Rule.Mark))...)
		b = append(b, evAttr(unix.FRA_FWMASK, evU32(p.Rule.Mask))...)
		return append(b, evAttr(unix.FRA_IIFNAME, []byte("lo\x00"))...)
	}
	b[5], b[7] = unix.RTPROT_STATIC, unix.RTN_UNICAST
	if p.Route.OnLink {
		evOrder.PutUint32(b[8:], unix.RTNH_F_ONLINK)
	}
	b = append(b, evAttr(unix.RTA_TABLE, evU32(p.Route.Table))...)
	b = append(b, evAttr(unix.RTA_DST, p.Route.Prefix.Addr().AsSlice())...)
	b = append(b, evAttr(unix.RTA_OIF, evU32(p.Route.IfIndex))...)
	b = append(b, evAttr(unix.RTA_GATEWAY, p.Route.Gateway.AsSlice())...)
	return append(b, evAttr(unix.RTA_PREFSRC, p.Route.Source.AsSlice())...)
}

func evEdit(body []byte, kind, flags uint16) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return err
	}
	port := sa.(*unix.SockaddrNetlink).Pid
	msg := evMsg(kind, unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags, body)
	evOrder.PutUint32(msg[12:], port)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	reply := make([]byte, evMaxPacket)
	n, _, recvFlags, sender, err := unix.Recvmsg(fd, reply, nil, 0)
	if err != nil {
		return err
	}
	kernel, ok := sender.(*unix.SockaddrNetlink)
	if !ok || kernel.Pid != 0 || kernel.Groups != 0 || recvFlags != 0 || n < 36 || n > len(reply) ||
		evOrder.Uint32(reply) != uint32(n) || evOrder.Uint16(reply[4:]) != unix.NLMSG_ERROR ||
		evOrder.Uint32(reply[8:]) != 1 || evOrder.Uint32(reply[12:]) != port || !bytes.Equal(reply[20:36], msg[:16]) {
		return fmt.Errorf("unrecognized edit acknowledgement")
	}
	status := int32(evOrder.Uint32(reply[16:]))
	if status < 0 {
		return unix.Errno(-status)
	}
	if status != 0 || n != 36 || evOrder.Uint16(reply[6:])&^uint16(unix.NLM_F_CAPPED) != 0 {
		return fmt.Errorf("missing positive edit acknowledgement")
	}
	return nil
}

// Match the entire header and attribute set, not the admission decoder's
// routing projection. Account only for listed kernel dump encodings.
func evExactOwned(p ipv6Plan, rule bool, b []byte, a evAttrs) error {
	wire := evOwnedWire(p, rule)
	want, err := evAttributes(wire[12:])
	if err != nil {
		return err
	}
	header := wire[:12]
	if rule {
		// Extended table IDs may use the compat marker or UNSPEC.
		if b[4] == unix.RT_TABLE_COMPAT {
			header[4] = unix.RT_TABLE_COMPAT
		}
		// Allow only disabled
		// suppressors, and the unspecified origin for this request.
		for _, k := range []uint16{unix.FRA_SUPPRESS_PREFIXLEN, unix.FRA_SUPPRESS_IFGROUP} {
			if _, ok := a[k]; ok {
				want[k] = evU32(ipv6FullMask)
			}
		}
		if _, ok := a[unix.FRA_PROTOCOL]; ok {
			want[unix.FRA_PROTOCOL] = []byte{unix.RTPROT_UNSPEC}
		}
	} else {
		header[4] = unix.RT_TABLE_COMPAT
		want[unix.RTA_PRIORITY] = evU32(1024)
		want[unix.RTA_PREF] = []byte{0}
		want[unix.RTA_CACHEINFO] = make([]byte, 32)
		if _, ok := a[unix.RTA_PAD]; ok {
			want[unix.RTA_PAD] = []byte{}
		}
	}
	if !bytes.Equal(b[:12], header) || !reflect.DeepEqual(a, want) {
		return fmt.Errorf("ambiguous %s readback: header=%x attrs=%x; want header=%x attrs=%x",
			map[bool]string{true: "rule", false: "route"}[rule], b[:12], a, header, want)
	}
	return nil
}

// Inspect the whole reservation across both families. Reject unknown or
// duplicate attributes on a candidate; do not hide malformed table/priority
// keys or treat a matching tuple as ownership.
func (s *evStage) check(route, rule bool) error {
	var routes, rules int
	for i := 2; i < len(evQueries); i++ {
		q := evQueries[i]
		d, err := evReadDump(q)
		if err != nil {
			return err
		}
		var f evFrame
		for _, pkt := range d.packets {
			if err := f.add(q, d.port, pkt); err != nil {
				return err
			}
		}
		isRule := q.get == unix.RTM_GETRULE
		key := uint16(unix.RTA_TABLE)
		if isRule {
			key = unix.FRA_TABLE
		}
		for _, b := range f.records {
			a, err := evAttributes(b[12:])
			if err != nil {
				return err
			}
			for _, k := range []uint16{key, unix.FRA_PRIORITY} {
				if k != key && !isRule {
					continue
				}
				for _, mask := range []uint16{0, 0x4000, 0x8000, 0xc000} {
					if v, ok := a[k|mask]; ok && (mask != 0 || len(v) != 4) {
						return fmt.Errorf("malformed reservation key %d", k)
					}
				}
			}
			tbl := uint32(b[4])
			if a[key] != nil {
				tbl = a.u32(key)
				if b[4] != 0 && uint32(b[4]) != tbl && !(b[4] == unix.RT_TABLE_COMPAT && tbl > 255) {
					return fmt.Errorf("contradictory table identity")
				}
			}
			v6 := q.family == unix.AF_INET6
			if tbl != s.plan.Route.Table && !(isRule && v6 && a.u32(unix.FRA_PRIORITY) == s.plan.Rule.Priority) {
				continue
			}
			if !v6 || isRule && !rule || !isRule && !route {
				return fmt.Errorf("foreign table or priority collision")
			}
			if err := evExactOwned(s.plan, isRule, b, a); err != nil {
				return err
			}
			if isRule {
				rules++
			} else {
				routes++
			}
		}
	}
	if (routes == 1) != route || routes > 1 || (rules == 1) != rule || rules > 1 {
		return fmt.Errorf("unexpected reservation counts: route=%d rule=%d", routes, rules)
	}
	return nil
}

var evFailBeforeRule = errors.New("injected stop before sending rule")
var evLostRuleACK = errors.New("injected lost rule ACK after real create")

func (s *evStage) install(inject error) error {
	if err := s.check(false, false); err != nil {
		return err
	}
	if !time.Now().Before(s.plan.UseBefore) {
		return fmt.Errorf("expired plan")
	}
	const exclusive = unix.NLM_F_CREATE | unix.NLM_F_EXCL
	if err := evEdit(evOwnedWire(s.plan, false), unix.RTM_NEWROUTE, exclusive); err != nil {
		s.uncertain = true
		return err
	}
	if err := s.check(true, false); err != nil {
		s.uncertain = true
		return err
	}
	s.routeOwned = true
	if inject == evFailBeforeRule {
		return inject
	}
	if !time.Now().Before(s.plan.UseBefore) {
		return fmt.Errorf("expired plan before rule")
	}
	if err := evEdit(evOwnedWire(s.plan, true), unix.RTM_NEWRULE, exclusive); err != nil {
		s.uncertain = true
		return err
	}
	if inject == evLostRuleACK {
		// Deliberately discard the positive ACK at the ownership boundary.
		s.uncertain = true
		return inject
	}
	if err := s.check(true, true); err != nil {
		s.uncertain = true
		return err
	}
	s.ruleOwned = true
	return nil
}

func (s *evStage) rollback(afterRule func()) error {
	if s.uncertain {
		return fmt.Errorf("uncertain ownership; leave residue to namespace teardown")
	}
	if err := s.check(s.routeOwned, s.ruleOwned); err != nil {
		s.uncertain = true
		return err
	}
	if s.ruleOwned {
		if err := evEdit(evOwnedWire(s.plan, true), unix.RTM_DELRULE, 0); err != nil {
			s.uncertain = true
			return err
		}
		s.ruleOwned = false
		if err := s.check(true, false); err != nil {
			s.uncertain = true
			return err
		}
		if afterRule != nil {
			afterRule()
		}
	}
	if s.routeOwned {
		if err := evEdit(evOwnedWire(s.plan, false), unix.RTM_DELROUTE, 0); err != nil {
			s.uncertain = true
			return err
		}
		s.routeOwned = false
	}
	return s.check(false, false)
}

func TestIPv6EvidenceRollback(t *testing.T) {
	evGuard(t, "BYWAY_EVIDENCE_ROLLBACK_NAMESPACE")
	req, ip := evFixture(t)
	ip(t, "link", "set", "lo", "up")
	collect := func(t *testing.T) ipv6Snapshot {
		t.Helper()
		s, err := evCollect(req, "uplink")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	fresh := func(t *testing.T) evStage {
		t.Helper()
		s := evFixtureAssertions(collect(t), req)
		now := time.Now()
		evRequirePlan(t, req, s, now, ipv6Admitted)
		p, _ := planIPv6(req, s, now, evMaxAge, 100*time.Millisecond)
		return evStage{plan: p}
	}
	require := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	lookup := func(t *testing.T, dst netip.Addr, mark uint32, wantTable string, extra ...string) {
		t.Helper()
		args := []string{"-6", "-N", "route", "get", dst.String(), "mark", fmt.Sprintf("%#x", mark)}
		out := ip(t, append(args, extra...)...)
		if !strings.Contains(out, " via fe80::1 dev uplink") ||
			strings.Contains(out, fmt.Sprintf(" table %d ", req.Table)) != (wantTable == "candidate") ||
			len(extra) == 0 && !strings.Contains(out, " src 2400::2 ") {
			t.Fatalf("lookup %v expected %s: %s", args, wantTable, out)
		}
		t.Logf("%s lookup: %s", wantTable, strings.TrimSpace(out))
	}
	t.Run("exact_readback_and_ordered_rollback", func(t *testing.T) {
		before := collect(t)
		s := fresh(t)
		require(t, s.install(nil))
		lookup(t, req.Destination, req.Bit, "candidate")
		lookup(t, req.Destination, 0, "host")
		lookup(t, req.Destination.Next(), req.Bit, "host")
		lookup(t, req.Destination, req.Bit|0xca6c, "host")
		lookup(t, req.Destination, req.Bit, "host", "from", "2400::3", "iif", "uplink")
		require(t, s.rollback(func() {
			lookup(t, req.Destination, req.Bit, "host")
		}))
		evRequireRestored(t, before, collect(t))
	})
	t.Run("partial_create", func(t *testing.T) {
		before := collect(t)
		s := fresh(t)
		if err := s.install(evFailBeforeRule); err != evFailBeforeRule {
			t.Fatalf("unexpected stage outcome: %v", err)
		}
		require(t, s.check(true, false))
		lookup(t, req.Destination, req.Bit, "host")
		require(t, s.rollback(nil))
		evRequireRestored(t, before, collect(t))
	})
	for _, priority := range []bool{false, true} {
		name := "foreign_ipv4_table"
		if priority {
			name = "foreign_ipv6_priority"
		}
		t.Run(name, func(t *testing.T) {
			s := fresh(t)
			args := []string{"-4", "route", "add", "blackhole", "198.51.100.0/24", "table", fmt.Sprint(req.Table)}
			show := []string{"-4", "route", "show", "table", fmt.Sprint(req.Table)}
			if priority {
				args = []string{"-6", "rule", "add", "pref", fmt.Sprint(req.Priority), "table", "main"}
				show = []string{"-6", "rule", "show"}
			}
			ip(t, args...)
			before := ip(t, show...)
			want := "blackhole 198.51.100.0/24"
			if priority {
				want = fmt.Sprintf("%d:", req.Priority)
			}
			if !strings.Contains(before, want) {
				t.Fatalf("seeded foreign object missing: %s", before)
			}
			if err := s.install(nil); err == nil || !strings.Contains(err.Error(), "collision") {
				t.Fatalf("install did not refuse collision: %v", err)
			}
			if err := s.rollback(nil); err == nil || before != ip(t, show...) {
				t.Fatalf("collision was not preserved: %v", err)
			}
			args[2] = "del" // remove only the explicitly seeded foreign object
			ip(t, args...)
			require(t, s.check(false, false))
		})
	}
	// Must be last: genuine kernel objects remain after this simulation.
	t.Run("simulated_lost_ack", func(t *testing.T) {
		s := fresh(t)
		if err := s.install(evLostRuleACK); err != evLostRuleACK {
			t.Fatalf("unexpected injected outcome: %v", err)
		}
		require(t, s.check(true, true))
		if err := s.rollback(nil); err == nil || s.ruleOwned {
			t.Fatalf("ambiguous rule accepted as owned: %v", err)
		}
		require(t, s.check(true, true))
		t.Log("matching rule and route left intact for namespace teardown (injected ACK loss)")
	})
}
