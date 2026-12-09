//go:build byway_v10_witness

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

const v10WitnessFD = 4 // private root fixture socketpair, not admission

func v10WitnessSend(fd int, text string) error {
	return unix.Send(fd, []byte(text), unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
}

func v10WitnessRecv(fd int) (string, error) {
	var b [128]byte
	n, _, flags, _, err := unix.Recvmsg(fd, b[:], nil, unix.MSG_DONTWAIT|unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return "", err
	}
	if n == 0 || flags&^unix.MSG_CMSG_CLOEXEC != 0 {
		return "", fmt.Errorf("incomplete or ancillary witness record")
	}
	return string(b[:n]), nil
}

func v10WitnessPoll(fd int, budget time.Duration) error {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLRDHUP}}
	_, err := unix.Poll(fds, int(budget/time.Millisecond))
	if err != nil {
		return err
	}
	if fds[0].Revents != unix.POLLIN {
		return fmt.Errorf("unexpected witness poll events %#x", fds[0].Revents)
	}
	return nil
}

type v10Endpoint struct {
	parent, dir int
	name        string
	dirID       unix.Stat_t
	bound       bool
	socketID    unix.Stat_t
	anchored    bool
	socketKnown bool
}

func v10SameObject(got, want unix.Stat_t) bool {
	return got.Dev == want.Dev && got.Ino == want.Ino && got.Mode&unix.S_IFMT == want.Mode&unix.S_IFMT &&
		got.Uid == want.Uid && got.Gid == want.Gid
}

func (e v10Endpoint) cleanup() error {
	uncertain := func(reason string) error {
		return fmt.Errorf("witness endpoint cleanup uncertain (%s); leave residue and discard overlay", reason)
	}
	var got unix.Stat_t
	if !e.anchored || unix.Fstatat(e.parent, e.name, &got, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		!v10SameObject(got, e.dirID) {
		return uncertain("directory identity unavailable")
	}
	if e.bound {
		if !e.socketKnown || unix.Fstatat(e.dir, "peer", &got, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			!v10SameObject(got, e.socketID) {
			return uncertain("socket identity unavailable")
		}
		if err := unix.Unlinkat(e.dir, "peer", 0); err != nil {
			return uncertain(fmt.Sprintf("unlink owned socket: %v", err))
		}
	}
	if err := unix.Unlinkat(e.parent, e.name, unix.AT_REMOVEDIR); err != nil {
		return uncertain(fmt.Sprintf("remove owned directory: %v", err))
	}
	return nil
}

func v10WitnessPeer() (err error) {
	typ, err := unix.GetsockoptInt(v10WitnessFD, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || typ != unix.SOCK_SEQPACKET {
		return fmt.Errorf("missing private witness socket")
	}
	cred, err := unix.GetsockoptUcred(v10WitnessFD, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || cred.Uid != 0 || cred.Gid != 0 {
		return fmt.Errorf("untrusted witness supervisor")
	}
	unix.CloseOnExec(v10WitnessFD)
	parent, err := unix.Open("/run", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	var run unix.Stat_t
	if unix.Fstat(parent, &run) != nil || run.Mode&0022 != 0 || run.Uid != 0 || run.Gid != 0 {
		return fmt.Errorf("unprotected witness endpoint parent")
	}
	dir, err := os.MkdirTemp("/run", "byway-v10-witness.")
	if err != nil {
		return err
	}
	e := v10Endpoint{parent: parent, dir: -1, name: filepath.Base(dir)}
	defer func() {
		err = errors.Join(err, e.cleanup())
		if e.dir >= 0 {
			err = errors.Join(err, unix.Close(e.dir))
		}
	}()
	e.dir, err = unix.Openat(parent, e.name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if err := unix.Fstat(e.dir, &e.dirID); err != nil {
		return err
	}
	if e.dirID.Mode != unix.S_IFDIR|0700 || e.dirID.Uid != 0 || e.dirID.Gid != 0 {
		return fmt.Errorf("unprotected newly created witness directory")
	}
	e.anchored = true
	path := filepath.Join(dir, "peer")
	srv, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer unix.Close(srv)
	if err := unix.Bind(srv, &unix.SockaddrUnix{Name: path}); err != nil {
		return err
	}
	e.bound = true
	if err := unix.Fstatat(e.dir, "peer", &e.socketID, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if e.socketID.Mode&unix.S_IFMT != unix.S_IFSOCK || e.socketID.Uid != 0 || e.socketID.Gid != 0 {
		return fmt.Errorf("unowned bound witness endpoint")
	}
	e.socketKnown = true
	if err := unix.Fchmodat(e.dir, "peer", 0666, 0); err != nil {
		return err
	}
	if err := unix.Listen(srv, 1); err != nil {
		return err
	}
	if err := unix.Fchmod(e.dir, 0711); err != nil {
		return err
	}
	if err := v10WitnessSend(v10WitnessFD, "peer_ready "+path); err != nil {
		return err
	}
	if err := v10WitnessPoll(srv, 1800*time.Millisecond); err != nil {
		return err
	}
	conn, _, err := unix.Accept4(srv, unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK)
	if err != nil {
		return err
	}
	defer unix.Close(conn)
	fd, opener, err := v10ExactPeer(conn)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := v10WitnessSend(v10WitnessFD, fmt.Sprintf("peer_captured %d", opener.Pid)); err != nil {
		return err
	}
	// No record can count until this original, retained handle has exited.
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	if _, err := unix.Poll(fds, 1800); err != nil || fds[0].Revents&unix.POLLIN == 0 ||
		fds[0].Revents&^(unix.POLLIN|unix.POLLHUP) != 0 {
		return fmt.Errorf("original opener did not exit on its retained pidfd: %v", err)
	}
	if err := v10WitnessPoll(conn, 1000*time.Millisecond); err != nil {
		return err
	}
	rec, err := v10WitnessRecv(conn)
	if err != nil || rec != "holder-only" {
		return fmt.Errorf("unexpected held-open witness record: %v", err)
	}
	if err := v10WitnessSend(conn, "opener-dead"); err != nil {
		return err
	}
	return v10WitnessSend(v10WitnessFD, "peer_opener_dead_transport_usable")
}

func v10WitnessPending(ctx context.Context, b *protectedBackend, bundle *v10Bundle, child v10Child, gate int, group string, deadline int64) (bool, error) {
	if err := v10ChildIdentity(child, bundle, group); err != nil {
		return true, err
	}
	if err := protectedEmptyGroup(b.group.parent); err != nil {
		return true, err
	}
	if err := protectedGroupMembers(b.group.direct, strconv.Itoa(child.cmd.Process.Pid)+"\n"); err != nil {
		return true, err
	}
	if err := v10WitnessSend(v10WitnessFD, fmt.Sprintf("pending %d %d %s", child.cmd.Process.Pid, deadline, b.group.direct.Name())); err != nil {
		return true, err
	}
	// A never-released rendezvous. Any input/close on the root control
	// channel is an error, not permission to start verification.
	_, err := v10Await(ctx, deadline, func() error {
		if err := v10QuietFD(v10WitnessFD); err != nil {
			return fmt.Errorf("rendezvous unexpectedly released: %w", err)
		}
		if err := errors.Join(v10QuietFD(child.fd), v10QuietFD(gate)); err != nil {
			return err
		}
		return protectedWatchQuiet(b.watch)
	}, make(chan struct{}))
	return true, err
}

func v10WitnessClosed(cause, reap error, closedAt, deadline int64) error {
	if cause != errProtectedTopologyNotice || reap != nil || closedAt <= 0 || closedAt >= deadline {
		return fmt.Errorf("pending witness did not close and reap before expiry following a topology notice")
	}
	return v10WitnessSend(v10WitnessFD, fmt.Sprintf("watch_gate_closed_reaped %d %d", closedAt, deadline))
}
