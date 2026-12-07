//go:build linux && amd64 && byway_dualstack_fixture && byway_ipv6_evidence_fixture

package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func dsRuntimeWitness(work, cg, action string, procs []byte, ready dsLossReady,
	same func(dsLossProcess) error, healthy func() error) error {
	if action != "initial" && action != "deprecated" && action != "restored" {
		return errors.New("invalid runtime witness action")
	}
	preferred := action != "deprecated"
	holder := ready.Holder
	if action == "restored" {
		var recovery dsLossReady
		if err := dsLossRead(work, "recovery", &recovery); err != nil {
			return err
		}
		if recovery.Controller != ready.Controller || recovery.Child != ready.Child ||
			recovery.Observer != ready.Observer || recovery.Table != ready.Table ||
			recovery.Holder.Parent != ready.Controller.PID || recovery.Holder.PID == holder.PID {
			return errors.New("runtime recovery identity changed")
		}
		holder = recovery.Holder
	}
	if preferred {
		if err := same(holder); err != nil {
			return err
		}
	} else if _, err := os.Stat(fmt.Sprintf("/proc/%d", holder.PID)); !errors.Is(err, os.ErrNotExist) {
		return errors.New("runtime deprecated holder was not reaped")
	}
	if err := errors.Join(same(ready.Child), dsLossArgs(ready.Child.PID, "/usr/bin/python3", "-I", "-S",
		"/mnt/tcp.py", "send", "runtime")); err != nil {
		return err
	}
	if string(procs) != strconv.Itoa(ready.Child.PID)+"\n" {
		return errors.New("runtime witness lost direct placement")
	}
	link, err := netlink.LinkByName("direct")
	if err != nil {
		return err
	}
	if err := dsNotifyReadPreference(uint32(link.Attrs().Index), preferred); err != nil {
		return err
	}
	if err := dsFixturePolicy(cg, ready.Table, preferred, true); err != nil {
		return err
	}
	if err := errors.Join(same(ready.Controller), healthy()); err != nil {
		return err
	}
	now, err := dsRuntimeClock()
	if err != nil {
		return err
	}
	fmt.Printf("DUALSTACK event=runtime_stable stage=%s time=%d controller=%d observer=%d child=%d m1=%s ipv6_direct=%t\n",
		action, now, ready.Controller.PID, ready.Observer.PID, ready.Child.PID, ready.Table, preferred)
	return dsLossWrite(work, "stable_time", now)
}

func dsRuntimeClock() (int64, error) {
	var ts unix.Timespec
	err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return ts.Nano(), err
}

// One serial dispatch turn. The capture callback may reconcile a matching
// wakeup, but must return fresh verified state before admit can issue a permit.
// Fault and normal stop use the same once-only containment callback.
type dsRuntimeDispatch struct {
	gate    *dsRoamGate
	contain func() error
	sealed  bool
}

func (d *dsRuntimeDispatch) close(cause error, latched func()) error {
	d.gate.closed = true
	if d.sealed {
		return cause
	}
	d.sealed = true
	latched()
	return errors.Join(cause, d.contain())
}

func (d *dsRuntimeDispatch) turn(stop bool, capture func() (time.Time, bool, error),
	issue func(bool) error, latched func()) (bool, error) {
	if d.sealed {
		return true, errors.New("runtime dispatcher is terminal")
	}
	if stop {
		return true, d.close(nil, latched)
	}
	observed, v6, err := capture()
	if err != nil {
		return true, d.close(err, latched)
	}
	state := [2]dsFamily{dsDirect, dsDisabled}
	if v6 {
		state[1] = dsDirect
	}
	if err := d.gate.admit(true, observed, time.Now(), state, func() error { return issue(v6) }); err != nil {
		return true, d.close(err, latched)
	}
	return false, nil
}

func dsRuntimeMarker(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Size() != 0 {
		return false, errors.New("invalid protected stop marker")
	}
	return true, nil
}

func dsRuntimeAttempt(c *dsChild, id int) (string, error) {
	// At most one outstanding command, and at most one reader. A timeout is
	// a controller fault, not a fabricated transport timeout from the child.
	reply := make(chan string, 1)
	if _, err := fmt.Fprintf(c.in, "attempt %d\n", id); err != nil {
		return "", err
	}
	go func() {
		if c.out.Scan() {
			reply <- c.out.Text()
		} else {
			reply <- ""
		}
	}()
	select {
	case line := <-reply:
		for _, result := range []string{"complete", "timeout"} {
			if line == strconv.Itoa(id)+" "+result {
				return result, nil
			}
		}
		return "", fmt.Errorf("invalid runtime attempt %d result: %q", id, line)
	case <-time.After(1400 * time.Millisecond):
		return "", errors.New("runtime child did not account for its attempt")
	}
}

func TestDualStackRuntimeDispatchSeam(t *testing.T) {
	t.Run("serial-ready-deprecated-restored", func(t *testing.T) {
		var gate dsRoamGate
		drains := 0
		d := dsRuntimeDispatch{gate: &gate, contain: func() error { drains++; return nil }}
		permits := 0
		for _, want := range []bool{true, false, true} {
			done, err := d.turn(false, func() (time.Time, bool, error) {
				return time.Now(), want, nil
			}, func(got bool) error {
				if got != want {
					t.Fatal("permit did not use this turn's verified family state")
				}
				permits++
				return nil
			}, func() { t.Fatal("stable turn latched") })
			if done || err != nil {
				t.Fatalf("stable turn failed: %t %v", done, err)
			}
		}
		if permits != 3 || drains != 0 {
			t.Fatalf("wrong serial permit count: %d drains: %d", permits, drains)
		}
	})
	for _, mode := range []string{"stop", "receive-loss", "stale", "ownership", "child-loss", "attempt-error"} {
		t.Run(mode, func(t *testing.T) {
			var gate dsRoamGate
			latches, drains, permits := 0, 0, 0
			d := dsRuntimeDispatch{gate: &gate, contain: func() error {
				if !gate.closed || latches != 1 {
					t.Fatal("containment preceded the latch")
				}
				drains++
				return nil
			}}
			latch := func() { latches++ }
			capture := func() (time.Time, bool, error) {
				switch mode {
				case "receive-loss", "ownership", "child-loss":
					return time.Time{}, false, errors.New(mode)
				case "stale":
					return time.Now().Add(-2 * dsRoamAge), true, nil
				default:
					return time.Now(), true, nil
				}
			}
			permit := func(bool) error {
				permits++
				return errors.New("injected attempt error")
			}
			done, err := d.turn(mode == "stop", capture, permit, latch)
			if !done || (err == nil) != (mode == "stop") || drains != 1 || latches != 1 ||
				(permits != 0) != (mode == "attempt-error") {
				t.Fatalf("seam result done=%t err=%v drains=%d latch=%d permits=%d", done, err, drains, latches, permits)
			}
			if err := dsLossChallenge(&gate); err != nil {
				t.Fatal(err)
			}
			if _, err := d.turn(false, func() (time.Time, bool, error) {
				t.Fatal("closed loop recaptured")
				return time.Time{}, false, nil
			}, permit, latch); err == nil || drains != 1 {
				t.Fatal("terminal dispatcher rearmed")
			}
		})
	}
}
