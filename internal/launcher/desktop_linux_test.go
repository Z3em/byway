package launcher

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/dkartachov/byway/internal/config"
	"golang.org/x/sys/unix"
)

func TestDesktopEnvironment(t *testing.T) {
	session := []string{"HOME=/home/fixture", "USER=fixture", "LOGNAME=fixture", "DISPLAY=:0",
		"XAUTHORITY=/home/fixture/.Xauthority", "WAYLAND_DISPLAY=wayland-0", "XDG_RUNTIME_DIR=/run/user/1234",
		"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1234/bus", "LANG=C.UTF-8", "LC_CTYPE=en_US.UTF-8"}
	b, err := encodeDesktop(append(slices.Clone(session), "PATH=/elsewhere", "LD_PRELOAD=x", "PYTHONPATH=x",
		"BASH_ENV=x", "GOMAXPROCS=x", "QT_PLUGIN_PATH=x", "LC_CUSTOM=x", "LANGUAGE=x"), 1234)
	if err != nil {
		t.Fatal(err)
	}
	if env, err := decodeDesktop(b, 1234); err != nil || !slices.Equal(env, append([]string{"PATH=/usr/bin:/bin"}, session...)) {
		t.Fatalf("unexpected desktop environment: %v, %v", env, err)
	}
	for _, bad := range [][]string{
		{"HOME=relative"}, {"HOME=/home/../fixture"}, {"HOME=/home/\nfixture"}, {"HOME=/\xff"}, {"DISPLAY=remote:0"},
		{"WAYLAND_DISPLAY=/tmp/wayland-0"}, {"XDG_RUNTIME_DIR=/run/user/999"},
		{"DBUS_SESSION_BUS_ADDRESS=tcp:host=localhost"}, {"DBUS_SESSION_BUS_ADDRESS=unix:abstract=bus"},
		{"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1234/bus;unix:path=/tmp/bus"},
		{"LC_ALL=/tmp/locale"}, {"LANG=C", "LANG=C.UTF-8"}, {"LANG"}, {"LANG="}, {"USER=in valid"},
		{"HOME=/" + strings.Repeat("x", desktopValueLimit)},
		{"HOME=/" + strings.Repeat("x", 4095), "XAUTHORITY=/" + strings.Repeat("x", 4095),
			"LANG=" + strings.Repeat("x", 4096), "LC_ALL=" + strings.Repeat("x", 4096)},
	} {
		if _, err := encodeDesktop(bad, 1234); err == nil {
			t.Fatal("accepted invalid desktop environment")
		}
	}
	for _, bad := range []string{"", "\x02", "\x01DISPLAY=:0", "\x01\x00", "\x01LD_PRELOAD=x\x00",
		"\x01LANG=C\x00LANG=C\x00"} {
		if _, err := decodeDesktop([]byte(bad), 1234); err == nil {
			t.Fatal("accepted malformed desktop wire payload")
		}
	}
}

func TestDesktopSeqpacket(t *testing.T) {
	for _, name := range []string{"valid", "rights", "truncated", "disconnect"} {
		t.Run(name, func(t *testing.T) {
			pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			fd := pair[0]
			defer func() { _ = unix.Close(fd) }()
			b := []byte("\x01DISPLAY=:0\x00")
			var oob []byte
			switch name {
			case "rights":
				oob = unix.UnixRights(fd)
			case "truncated":
				b = append(b, make([]byte, desktopLimit)...)
			}
			if name == "disconnect" {
				_ = unix.Close(fd)
				fd = -1
			} else if err := unix.Sendmsg(fd, b, oob, nil, unix.MSG_NOSIGNAL); err != nil {
				t.Fatal(err)
			}
			env, err := receiveDesktop(pair[1], 1234)
			if name == "valid" {
				if err != nil || !slices.Equal(env, []string{"PATH=/usr/bin:/bin", "DISPLAY=:0"}) {
					t.Fatalf("valid desktop receive: %v %v", env, err)
				}
			} else if err == nil {
				t.Fatal("accepted malformed seqpacket")
			}
		})
	}
}

func TestSupplementaryGroupEvidence(t *testing.T) {
	for _, good := range []struct {
		line string
		want []uint32
	}{
		{"Groups:\t", nil},
		{"Groups:\t ", nil},
		{"Groups:\t1234 1234 64321 65534 ", []uint32{1234, 1234, 64321, 65534}},
		{"Groups:\t" + strings.Repeat("1 ", maxGroups), slices.Repeat([]uint32{1}, maxGroups)},
	} {
		if g, ok := statusGroups(good.line + "\n"); !ok || !slices.Equal(g, good.want) {
			t.Fatalf("unexpected group vector: %v (%v)", g, ok)
		}
	}
	for _, bad := range []string{"", "Groups:", "Groups:\t0 ", "Groups:\t4294967295 ", "Groups:\t4294967296 ",
		"Groups:\t4294967294", "Groups:\t1234 1233 ", "Groups:\t123a ", "Groups:\t01 ",
		"Groups:\t1 \nGroups:\t1 ", "Groups:\t" + strings.Repeat("1 ", maxGroups+1)} {
		if _, ok := statusGroups(bad + "\n"); ok {
			t.Fatal("accepted invalid group evidence")
		}
	}
}

func TestDesktopSnapshotBinding(t *testing.T) {
	g := switchProfile()
	legacy := struct {
		UID, GID   uint32
		Policy     config.DirectPolicy
		Initial    string
		Selections []config.Selection
	}{g.UID, g.GID, g.Policy, g.Initial, g.Selections}
	accept := []map[string]string{g.Selections[0].Policy.Accept, g.Selections[1].Policy.Accept}
	if got, want := guestSnapshot(g), fmt.Sprintf("%x", sha256.Sum256([]byte(marshalReport([]any{legacy, accept})))); got != want {
		t.Fatal("legacy snapshot serialization changed")
	}
	seen := map[string]bool{guestSnapshot(g): true}
	for _, flags := range [][2]bool{{false, false}, {true, false}, {false, true}, {true, true}} {
		g.V3, g.PreserveGroups, g.Desktop = true, flags[0], flags[1]
		snapshot := guestSnapshot(g)
		if seen[snapshot] {
			t.Fatal("snapshot does not distinguish launch authority")
		}
		seen[snapshot] = true
	}
	first := launchAuthority(g)
	g.GID++
	if launchAuthority(g) == first {
		t.Fatal("launch authority did not bind configured GID")
	}
}
