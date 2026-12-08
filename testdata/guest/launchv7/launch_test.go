package launchv7

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func pair(t *testing.T) [2]int {
	t.Helper()
	p, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(p[0]); unix.Close(p[1]) })
	return p
}

func TestBoundedRecord(t *testing.T) {
	for _, row := range []struct {
		name, body string
		rights     bool
		ok         bool
	}{
		{"complete", RequestRecord, false, true},
		{"reject-empty", "", false, false},
		{"reject-oversize", strings.Repeat("x", 65), false, false},
		{"reject-ancillary", RequestRecord, true, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			p := pair(t)
			var oob []byte
			if row.rights {
				oob = unix.UnixRights(p[0])
			}
			before, err := os.ReadDir("/proc/self/fd")
			if err != nil {
				t.Fatal(err)
			}
			if err := unix.Sendmsg(p[0], []byte(row.body), oob, nil, 0); err != nil {
				t.Fatal(err)
			}
			msg, err := receive(p[1], 64)
			if (err == nil) != row.ok || row.ok && msg != RequestRecord {
				t.Fatalf("%q %v", msg, err)
			}
			after, err := os.ReadDir("/proc/self/fd")
			if err != nil || len(after) != len(before) {
				t.Fatalf("descriptor accounting: %v %d %d", err, len(before), len(after))
			}
		})
	}
	t.Run("reply preserved", func(t *testing.T) {
		p := pair(t)
		if err := send(p[0], "permit"); err != nil {
			t.Fatal(err)
		}
		if err := unix.Shutdown(p[0], unix.SHUT_RDWR); err != nil {
			t.Fatal(err)
		}
		if msg, err := receive(p[1], 512); msg != "permit" || err != nil {
			t.Fatalf("%q %v", msg, err)
		}
	})
}

func TestAuthorized(t *testing.T) {
	for _, r := range []struct {
		u, g uint32
		ok   bool
	}{
		{1000, 1000, true}, {0, 1000, false}, {1000, 0, false}, {1001, 1000, false},
	} {
		if authorized(&unix.Ucred{Uid: r.u, Gid: r.g}) != r.ok {
			t.Fatal(r)
		}
	}
	if authorized(nil) {
		t.Fatal("missing account accepted")
	}
}

func TestOpenerHelper(t *testing.T) {
	n := len(os.Args)
	if n < 3 || os.Args[n-2] != "v7-opener" {
		return
	}
	fd, err := socket()
	if err == nil {
		err = unix.Connect(fd, &unix.SockaddrUnix{Name: os.Args[n-1]})
	}
	if err == nil {
		err = send(fd, RequestRecord)
	}
	if err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	_, _ = os.Stdin.Read(b[:]) // Keep the original opener alive until instructed to exit.
}

func TestExactConnectingPeer(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp/opencode", "v7-peer.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "admission")
	s, err := socket()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(s)
	if err = unix.Bind(s, &unix.SockaddrUnix{Name: path}); err != nil {
		t.Fatal(err)
	}
	if err = unix.Listen(s, 1); err != nil {
		t.Fatal(err)
	}
	c := exec.Command(os.Args[0], "-test.run=^TestOpenerHelper$", "--", "v7-opener", path)
	in, err := c.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Start(); err != nil {
		t.Fatal(err)
	}
	reaped := false
	defer func() {
		_ = in.Close()
		if !reaped {
			_ = c.Wait()
		}
	}()
	now, err := monotonic()
	if err != nil {
		t.Fatal(err)
	}
	if err = wait(context.Background(), []unix.PollFd{watch(s)}, now+int64(time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, _, err := unix.Accept4(s, unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(conn)
	fd, reason := peer(conn)
	if fd < 0 {
		if reason != "exact-peer-unavailable" {
			t.Fatal(reason)
		}
		t.Skip("host lacks usable SO_PEERPIDFD; refusal path checked")
	}
	defer unix.Close(fd)
	expected := "account"
	if os.Geteuid() == 1000 && os.Getegid() == 1000 {
		expected = ""
	}
	if reason != expected {
		t.Fatalf("reason %q, want %q", reason, expected)
	}
	if ready, err := unix.Poll([]unix.PollFd{watch(fd)}, 0); err != nil || ready != 0 {
		t.Fatalf("opener not live: %d %v", ready, err)
	}
	_ = in.Close()
	err = c.Wait()
	reaped = true
	if err != nil {
		t.Fatal(err)
	}
	if ready, err := unix.Poll([]unix.PollFd{watch(fd)}, 0); err != nil || ready != 1 {
		t.Fatalf("original peer exit not observable: %d %v", ready, err)
	}
}

func TestFinalPrerequisites(t *testing.T) {
	for _, r := range []struct {
		name, want                     string
		v4, v6, expired, stop, backend bool
		badFD                          int
	}{
		{"ready", "", true, true, false, false, false, -1},
		{"v4", "families-unready", false, true, false, false, false, -1},
		{"v6", "families-unready", true, false, false, false, false, -1},
		{"authority", "backend", true, true, false, false, true, -1},
		{"deadline", "deadline", true, true, true, false, false, -1},
		{"stop during verify", "stopped", true, true, false, true, false, -1},
		{"extra record", "connection-ended-or-extra-record", true, true, false, false, false, 0},
		{"original exit", "peer-exit", true, true, false, false, false, 1},
		{"child exit", "child-exit", true, true, false, false, false, 2},
	} {
		t.Run(r.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			x, y, z := pair(t), pair(t), pair(t)
			ends := [][2]int{x, y, z}
			deadline, err := monotonic()
			if err != nil {
				t.Fatal(err)
			}
			if !r.expired {
				deadline += int64(time.Second)
			}
			got := final(ctx, []unix.PollFd{watch(x[0]), watch(y[0]), watch(z[0])}, deadline, func() (bool, bool, error) {
				if r.stop {
					cancel()
				}
				if r.badFD == 0 {
					if err := send(ends[0][1], "extra"); err != nil {
						t.Fatal(err)
					}
				} else if r.badFD > 0 {
					if err := unix.Shutdown(ends[r.badFD][1], unix.SHUT_RDWR); err != nil {
						t.Fatal(err)
					}
				}
				if r.backend {
					return false, false, errors.New("invalidated")
				}
				return r.v4, r.v6, nil
			})
			if got != r.want {
				t.Fatalf("got %q want %q", got, r.want)
			}
		})
	}
}
