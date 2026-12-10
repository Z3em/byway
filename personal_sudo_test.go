package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPersonalSudoAlternatives(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"usr/bin", "etc/alternatives", "usr/lib/cargo/bin"} {
		if err := os.MkdirAll(filepath.Join(dir, path), 0755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(from, target string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(dir, from)); err != nil {
			t.Fatal(err)
		}
	}
	file := func(path string, mode os.FileMode) {
		t.Helper()
		name := filepath.Join(dir, path)
		if err := os.WriteFile(name, []byte("not executed"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(name, mode); err != nil {
			t.Fatal(err)
		}
	}
	const target = "/usr/lib/cargo/bin/sudo"
	file(target, os.ModeSetuid|0755)
	link("usr/bin/sudo", "/etc/alternatives/sudo")
	link("etc/alternatives/sudo", "../../usr/lib/cargo/bin/sudo")
	link("usr/bin/dangling", "/no-target")
	link("usr/bin/ambiguous", "/usr//lib/cargo/bin/sudo")
	link("usr/bin/escape", "../../../usr/lib/cargo/bin/sudo")
	link("usr/bin/backtrack", "/unsafe/../usr/lib/cargo/bin/sudo")
	link("usr/bin/loop-a", "loop-b")
	link("usr/bin/loop-b", "loop-a")
	for i := range 17 {
		next := fmt.Sprintf("hop-%d", i+1)
		if i == 16 {
			next = target
		}
		link(fmt.Sprintf("usr/bin/hop-%d", i), next)
	}
	if err := os.Mkdir(filepath.Join(dir, "unsafe"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "unsafe"), 0777); err != nil {
		t.Fatal(err)
	}
	file("usr/bin/writable", 0775)
	file("usr/bin/nonexec", 0644)
	root, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(root)
	owner := uint32(os.Geteuid())
	for _, from := range []string{personalSudo, target} {
		resolved, st, err := walkPersonalSudo(root, from, owner)
		if err != nil || resolved != target || st.Mode&unix.S_ISUID == 0 {
			t.Errorf("%s resolved to %q, mode %#o, err=%v", from, resolved, st.Mode, err)
		}
	}
	for _, path := range []string{"usr/bin/sudo", "/usr/bin/dangling", "/usr/bin/loop-a", "/usr/bin/ambiguous",
		"/usr/bin/escape", "/usr/bin/backtrack", "/usr/bin/hop-0", "/usr/bin/writable", "/usr/bin/nonexec", "/usr/bin"} {
		if resolved, _, err := walkPersonalSudo(root, path, owner); err == nil {
			t.Errorf("unsafe path %q resolved to %q", path, resolved)
		}
	}
}

func TestPersonalSudoRootTrustPolicy(t *testing.T) {
	for _, tc := range []struct {
		mode uint32
		uid  uint32
		last bool
		ok   bool
	}{
		{unix.S_IFLNK | 0777, 0, true, true},
		{unix.S_IFLNK | 0777, 1000, true, false},
		{unix.S_IFDIR | 0755, 0, false, true},
		{unix.S_IFDIR | 0757, 0, false, false},
		{unix.S_IFDIR | 0755, 1000, false, false},
		{unix.S_IFREG | 04755, 0, true, true},
		{unix.S_IFREG | 04755, 1000, true, false},
		{unix.S_IFREG | 04775, 0, true, false},
		{unix.S_IFREG | 0644, 0, true, false},
		{unix.S_IFREG | 0755, 0, false, false},
	} {
		err := checkPersonalSudoComponent(unix.Stat_t{Mode: tc.mode, Uid: tc.uid}, 0, tc.last)
		if (err == nil) != tc.ok {
			t.Errorf("mode=%#o uid=%d final=%v: %v", tc.mode, tc.uid, tc.last, err)
		}
	}
}
