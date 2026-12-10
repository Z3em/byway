package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func v11Pair(t *testing.T) [2]int {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(pair[0]); _ = unix.Close(pair[1]) })
	return pair
}

func TestV11ReadOneFixedRecord(t *testing.T) {
	p := v11Pair(t)
	if ok, err := v11Record(p[0], v11Request); ok || err != nil {
		t.Fatalf("idle socket was not quiet: %t %v", ok, err)
	}
	for _, wire := range []string{"", "v11 wrong", v11Request + "\n", strings.Repeat("x", 65)} {
		if err := v11Send(p[1], wire); err != nil {
			t.Fatal(err)
		}
		if ok, err := v11Record(p[0], v11Request); ok || err == nil {
			t.Fatalf("accepted malformed record %q", wire)
		}
	}
	if _, err := unix.SendmsgN(p[1], []byte(v11Request), unix.UnixRights(p[1]), nil, 0); err != nil {
		t.Fatal(err)
	}
	if ok, err := v11Record(p[0], v11Request); ok || err == nil {
		t.Fatal("accepted ancillary descriptor")
	}
	for i := 0; i < 2; i++ {
		if err := v11Send(p[1], v11Request); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := v11Record(p[0], v11Request); !ok || err != nil {
		t.Fatalf("fixed record not recognized: %v", err)
	}
	if err := v10QuietFD(p[0]); err == nil {
		t.Fatal("extra queued record did not veto")
	}
}

func TestV11CommitRequiresCurrentProofAndFinalVeto(t *testing.T) {
	fault := errors.New("watch veto")
	for _, mode := range []string{"ok", "wrong-attempt", "stale-readback", "expired", "stop", "watch", "backend"} {
		t.Run(mode, func(t *testing.T) {
			gate := v11Pair(t)
			now, err := v10Clock()
			if err != nil {
				t.Fatal(err)
			}
			ticket := &v11Ticket{deadline: now + int64(time.Second)}
			proof := v11Proof{ticket: ticket, at: now}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "wrong-attempt":
				proof.ticket = &v11Ticket{deadline: ticket.deadline}
			case "stale-readback":
				proof.at -= int64(protectedAge)
			case "expired":
				ticket.deadline = now - 1
			case "stop":
				cancel()
			case "backend":
				proof.fault = fault
			}
			err = v11Commit(ctx, gate[0], ticket, proof, func() error {
				if mode == "watch" {
					return fault
				}
				return nil
			})
			got, recv := v11Record(gate[1], "C")
			if got != (mode == "ok") || (err == nil) != (mode == "ok") || recv != nil {
				t.Fatalf("commit=%v C=%t recv=%v", err, got, recv)
			}
		})
	}
}

func TestV11IdleClientDoesNotBlockWatch(t *testing.T) {
	conn := v11Pair(t)
	now, err := v10Clock()
	if err != nil {
		t.Fatal(err)
	}
	fault := errors.New("new notification during slow receive")
	checks := 0
	err = v11WaitRecord(context.Background(), now+int64(time.Second), func() error {
		checks++
		if checks == 2 {
			return fault
		}
		return nil
	}, func() (bool, error) { return v11Record(conn[0], v11Request) })
	if !errors.Is(err, fault) {
		t.Fatalf("watch could not veto idle client: %v", err)
	}
}

func TestV11SlowPostPlacementProofCannotReleaseAfterWatchFault(t *testing.T) {
	gate := v11Pair(t)
	now, err := v10Clock()
	if err != nil {
		t.Fatal(err)
	}
	ticket := &v11Ticket{deadline: now + int64(time.Second)}
	worker := make(chan v11Proof, 1)
	watchFault := errors.New("watch fault while verification outstanding")
	checks := 0
	veto := func() error {
		checks++
		if checks > 1 {
			return watchFault
		}
		return nil
	}
	proof, err := v10Await(context.Background(), ticket.deadline, veto, worker)
	if !errors.Is(err, watchFault) || proof.ticket != nil {
		t.Fatalf("watch could not revoke an outstanding proof: %+v %v", proof, err)
	}
	// A subsequently delivered result has no controller or retry to receive it.
	worker <- v11Proof{ticket: ticket, at: now}
	if ok, err := v11Record(gate[1], "C"); ok || err != nil {
		t.Fatalf("late result reached gate: %t %v", ok, err)
	}
}

func TestV11EndpointCleanupRefusesUnknownBoundEntry(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, v11Dir)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	p, err := unix.Open(root, unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	d, err := unix.Openat(p, v11Dir, unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		unix.Close(p)
		t.Fatal(err)
	}
	s := &v11Endpoint{root: p, dir: d, fd: -1, made: true, knownDir: true, bound: true}
	if err := unix.Fstat(d, &s.dirID); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(path, "launch")
	if err := os.WriteFile(entry, []byte("unverified"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err == nil || !strings.Contains(err.Error(), "discard overlay") {
		t.Fatalf("unknown endpoint was not classified uncertain: %v", err)
	}
	if got, err := os.ReadFile(entry); err != nil || string(got) != "unverified" {
		t.Fatalf("unknown endpoint was modified: %q %v", got, err)
	}
}
