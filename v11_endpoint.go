package main

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

const v11Dir = "byway-v11"
const v11Socket = "/run/" + v11Dir + "/launch"

type v11Endpoint struct {
	root, dir, fd                    int
	made, knownDir, bound, knownSock bool
	dirID, sockID                    unix.Stat_t
}

func v11ID(a, b unix.Stat_t) bool {
	return a.Ino == b.Ino && a.Dev == b.Dev && a.Uid == b.Uid && a.Gid == b.Gid &&
		a.Mode&unix.S_IFMT == b.Mode&unix.S_IFMT && b.Mode&0022 == 0
}

func (s *v11Endpoint) closeAdmission() error {
	if s.fd < 0 {
		return nil
	}
	fd := s.fd
	s.fd = -1
	return unix.Close(fd)
}

func (s *v11Endpoint) close() (err error) {
	err = s.closeAdmission()
	defer func() {
		for _, fd := range []int{s.dir, s.root} {
			if fd >= 0 {
				err = errors.Join(err, unix.Close(fd))
			}
		}
	}()
	if !s.made {
		return err
	}
	var st unix.Stat_t
	uncertain := func(e error) error {
		return errors.Join(err, fmt.Errorf("launch endpoint cleanup uncertain; discard overlay: %w", e))
	}
	if !s.knownDir || unix.Fstatat(s.root, v11Dir, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !v11ID(s.dirID, st) {
		return uncertain(errors.New("directory identity changed"))
	}
	if s.bound {
		if !s.knownSock || unix.Fstatat(s.dir, "launch", &st, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			st.Dev != s.sockID.Dev || st.Ino != s.sockID.Ino || st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != 0 || st.Gid != 0 {
			return uncertain(errors.New("socket identity changed"))
		}
		if e := unix.Unlinkat(s.dir, "launch", 0); e != nil {
			return uncertain(e)
		}
	}
	if e := unix.Unlinkat(s.root, v11Dir, unix.AT_REMOVEDIR); e != nil {
		return uncertain(e)
	}
	return err
}

func v11EndpointAvailable() error {
	for _, path := range []string{"/run/byway-v7", "/run/byway-v10", "/run/" + v11Dir} {
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			return fmt.Errorf("conflicting admission state at %s", path)
		}
	}
	return nil
}

func openV11Endpoint(beforePublish func() error) (_ *v11Endpoint, err error) {
	s := &v11Endpoint{root: -1, dir: -1, fd: -1}
	defer func() {
		if err != nil {
			err = errors.Join(err, s.close())
		}
	}()
	s.root, err = unix.Open("/run", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var root unix.Stat_t
	if unix.Fstat(s.root, &root) != nil || root.Uid != 0 || root.Gid != 0 || root.Mode&0022 != 0 {
		return nil, errors.New("unprotected launch directory parent")
	}
	if err := v11EndpointAvailable(); err != nil {
		return nil, err
	}
	if err := unix.Mkdirat(s.root, v11Dir, 0700); err != nil {
		return nil, err
	}
	s.made = true
	s.dir, err = unix.Openat(s.root, v11Dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if unix.Fstat(s.dir, &s.dirID) != nil || s.dirID.Mode != unix.S_IFDIR|0700 || s.dirID.Uid != 0 || s.dirID.Gid != 0 {
		return nil, errors.New("unprotected new launch directory")
	}
	s.knownDir = true
	s.fd, err = unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(s.fd, &unix.SockaddrUnix{Name: v11Socket}); err != nil {
		return nil, err
	}
	s.bound = true
	if unix.Fstatat(s.dir, "launch", &s.sockID, unix.AT_SYMLINK_NOFOLLOW) != nil || s.sockID.Mode&unix.S_IFMT != unix.S_IFSOCK ||
		s.sockID.Uid != 0 || s.sockID.Gid != 0 {
		return nil, errors.New("unverified launch socket")
	}
	s.knownSock = true
	if err := unix.Fchmodat(s.dir, "launch", 0666, 0); err != nil {
		return nil, err
	}
	if err := unix.Listen(s.fd, 1); err != nil {
		return nil, err
	}
	if err := beforePublish(); err != nil {
		return nil, err
	}
	if err := unix.Fchmod(s.dir, 0711); err != nil {
		return nil, err
	}
	return s, nil
}
