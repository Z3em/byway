//go:build byway_v10_witness

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestV10EndpointCleanupIdentity(t *testing.T) {
	for _, mode := range []string{"owned", "before-bind", "unknown-directory", "unknown-socket", "replaced-directory", "replaced-socket"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			p, err := unix.Open(root, unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(p)
			dir := filepath.Join(root, "d")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			d, err := unix.Openat(p, "d", unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(d)
			e := v10Endpoint{parent: p, dir: d, name: "d", anchored: mode != "unknown-directory"}
			if err := unix.Fstat(d, &e.dirID); err != nil {
				t.Fatal(err)
			}
			if mode != "before-bind" {
				s, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				if err := unix.Bind(s, &unix.SockaddrUnix{Name: fmt.Sprintf("/proc/self/fd/%d/peer", d)}); err != nil {
					unix.Close(s)
					t.Fatal(err)
				}
				unix.Close(s)
				e.bound, e.socketKnown = true, mode != "unknown-socket"
				if err := unix.Fstatat(d, "peer", &e.socketID, unix.AT_SYMLINK_NOFOLLOW); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "replaced-directory":
				if err := os.Rename(dir, dir+"-old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			case "replaced-socket":
				if err := os.Rename(filepath.Join(dir, "peer"), filepath.Join(dir, "old")); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "peer"), []byte("foreign"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err = e.cleanup()
			if mode == "owned" || mode == "before-bind" {
				if _, stat := os.Lstat(dir); err != nil || !os.IsNotExist(stat) {
					t.Fatalf("owned cleanup: %v, stat=%v", err, stat)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "discard overlay") {
				t.Fatalf("ambiguous cleanup was not classified: %v", err)
			}
			protected := filepath.Join(dir, "peer")
			if mode == "replaced-directory" {
				protected = filepath.Join(dir+"-old", "peer")
				if _, err := os.Lstat(dir); err != nil {
					t.Fatalf("removed replacement directory: %v", err)
				}
			}
			if _, err := os.Lstat(protected); err != nil {
				t.Fatalf("removed an unverified endpoint: %v", err)
			}
		})
	}
}

func TestV10WitnessRecordBoundaries(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	if _, err := v10WitnessRecv(pair[0]); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("idle receive did not return immediately: %v", err)
	}
	if err := v10WitnessSend(pair[1], "holder-only"); err != nil {
		t.Fatal(err)
	}
	if rec, err := v10WitnessRecv(pair[0]); err != nil || rec != "holder-only" {
		t.Fatalf("fixed record refused: %q %v", rec, err)
	}
	if err := unix.Send(pair[1], bytes.Repeat([]byte{'x'}, 129), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := v10WitnessRecv(pair[0]); err == nil {
		t.Fatal("accepted oversized record")
	}
	// Ancillary transport is reserved for the private harness channel.
	if _, err := unix.SendmsgN(pair[1], []byte("holder-only"), unix.UnixRights(pair[1]), nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := v10WitnessRecv(pair[0]); err == nil {
		t.Fatal("accepted ancillary input on witness endpoint")
	}
}

func TestV10ExactPeerDoesNotAuthorizeWrongAccount(t *testing.T) {
	if os.Geteuid() == 1000 && os.Getegid() == 1000 {
		t.Skip("test process already is the trusted fixture account")
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	if fd, _, err := v10ExactPeer(pair[0]); err == nil || fd >= 0 {
		_ = unix.Close(fd)
		t.Fatalf("wrong account obtained an authorized handle: %v", err)
	}
}
