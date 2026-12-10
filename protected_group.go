package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const protectedGroupPrefix = "byway-v9."

type protectedGroup struct {
	parent, direct *os.File
	uncertain      bool
}

func protectedGroupAvailable() error {
	var root unix.Stat_t
	if err := unix.Lstat(cgroupRoot, &root); err != nil || root.Uid != 0 || root.Gid != 0 ||
		root.Mode&unix.S_IFMT != unix.S_IFDIR || root.Mode&0022 != 0 {
		return fmt.Errorf("unprotected cgroup root: %v", err)
	}
	list, err := os.ReadDir(cgroupRoot)
	if err != nil {
		return err
	}
	for _, e := range list {
		n := e.Name()
		if n == "byway" || strings.HasPrefix(n, m1NFTPrefix) || strings.HasPrefix(n, protectedGroupPrefix) ||
			strings.HasPrefix(n, "byway-dualstack.") {
			return fmt.Errorf("existing Byway cgroup %q; no adoption", n)
		}
	}
	return nil
}

func protectedMkdir(path string) (*os.File, bool, error) {
	if err := os.Mkdir(path, 0755); err != nil {
		return nil, false, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, true, fmt.Errorf("created group identity unavailable; leave residue: %w", err)
	}
	return os.NewFile(uintptr(fd), path), false, nil
}

func (g *protectedGroup) create(nonce string) (err error) {
	g.parent, g.uncertain, err = protectedMkdir(filepath.Join(cgroupRoot, protectedGroupPrefix+nonce))
	if err != nil {
		return err
	}
	g.direct, g.uncertain, err = protectedMkdir(filepath.Join(g.parent.Name(), "direct"))
	if err != nil {
		return err
	}
	return g.verify()
}

func protectedOwnedGroup(f *os.File) (uint64, error) {
	want, err := f.Stat()
	if err != nil {
		return 0, err
	}
	got, err := os.Lstat(f.Name())
	if err != nil {
		return 0, err
	}
	st := got.Sys().(*syscall.Stat_t)
	if !os.SameFile(want, got) || !got.IsDir() || st.Uid != 0 || st.Gid != 0 || got.Mode().Perm()&0022 != 0 {
		return 0, fmt.Errorf("cgroup identity or authority changed: %s", f.Name())
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return 0, fmt.Errorf("invalid cgroup filesystem identity: %v", err)
	}
	return st.Ino, nil
}

func protectedEmptyGroup(f *os.File) error {
	return protectedGroupMembers(f, "")
}

func protectedGroupProcs(f *os.File) (int, error) {
	if _, err := protectedOwnedGroup(f); err != nil {
		return -1, err
	}
	fd, err := unix.Openat(int(f.Fd()), "cgroup.procs", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Uid != 0 || st.Gid != 0 || st.Mode != unix.S_IFREG|0644 {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("cgroup.procs authority unavailable: %v", err)
	}
	return fd, nil
}

func protectedGroupMembers(f *os.File, expected string) error {
	fd, err := protectedGroupProcs(f)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var b [64]byte
	if n, err := unix.Read(fd, b[:]); err != nil || string(b[:n]) != expected {
		return fmt.Errorf("owned cgroup membership differs from expected: %v", err)
	}
	if n, err := unix.Read(fd, b[:1]); err != nil || n != 0 {
		return fmt.Errorf("owned cgroup membership not complete: %v", err)
	}
	return nil
}

func (g protectedGroup) verify() error {
	return errors.Join(protectedEmptyGroup(g.parent), protectedEmptyGroup(g.direct))
}

func (g protectedGroup) stop(remove bool) (err error) {
	if g.uncertain {
		remove = false
		err = fmt.Errorf("cgroup identity uncertain; leave residue")
	}
	for _, f := range []*os.File{g.direct, g.parent} {
		if f == nil {
			continue
		}
		if remove {
			e := protectedEmptyGroup(f)
			if e == nil {
				e = unix.Rmdir(f.Name()) // kernel also refuses live members or children
			}
			err = errors.Join(err, e)
		}
		err = errors.Join(err, f.Close())
	}
	return err
}
