package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func v10Clock() (int64, error) {
	var t unix.Timespec
	err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &t)
	return t.Nano(), err
}

func v10QuietFD(fd int) error {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLRDHUP}}
	n, err := unix.Poll(fds, 0)
	if fd < 0 || err != nil || n != 0 {
		return fmt.Errorf("exact handle not quiet: %v", err)
	}
	return nil
}

func v10CheckPidfd(fd int) error {
	if fd < 0 {
		return fmt.Errorf("exact pidfd unavailable")
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		return fmt.Errorf("unprotected pidfd: %v", err)
	}
	return v10QuietFD(fd)
}

// Socketpair only: no bind/listen and no external requester. This checks
// the kernel feature, not connect-time identity or handoff semantics.
func v10PeerFeature() error {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	fd, err := unix.GetsockoptInt(pair[0], unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	if err != nil {
		return fmt.Errorf("SO_PEERPIDFD preflight: %w", err)
	}
	defer unix.Close(fd)
	return v10CheckPidfd(fd)
}

// Exact connect-time opener; no numeric liveness fallback.
func v10ExactPeer(conn int) (fd int, cred *unix.Ucred, err error) {
	fd, err = unix.GetsockoptInt(conn, unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	if err != nil {
		return -1, nil, err
	}
	cred, err = unix.GetsockoptUcred(conn, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err == nil && (cred == nil || cred.Uid != 1000 || cred.Gid != 1000) {
		err = fmt.Errorf("untrusted opener account")
	}
	if err == nil {
		err = v10CheckPidfd(fd)
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, nil, err
	}
	return fd, cred, nil
}

// Await one result without letting it outrank a veto. The controller runs
// the veto both before waiting and after dequeuing a worker result. This
// slice has one attempt, no rearm, and deliberately has no release write.
func v10Await[T any](ctx context.Context, deadline int64, veto func() error, work <-chan T) (zero T, err error) {
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		now, err := v10Clock()
		if err != nil {
			return err
		}
		if now >= deadline {
			return context.DeadlineExceeded
		}
		return veto()
	}
	for {
		if err := check(); err != nil {
			return zero, err
		}
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case result := <-work:
			return result, check()
		case <-tick.C:
		}
	}
}

type v10Child struct {
	cmd *exec.Cmd
	fd  int
	err error
}

var errV10Unjoined = errors.New("preflight worker did not join; leave ambiguous state for overlay disposal")

func (c v10Child) reap() error {
	if c.fd >= 0 {
		defer unix.Close(c.fd)
	}
	if c.cmd.Process == nil {
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- c.cmd.Wait() }() // exact direct child, never a PID lookup
	select {
	case err := <-done:
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 125 {
			return nil // closed gate/no release
		}
		return fmt.Errorf("unexpected gated child result: %v", err)
	case <-time.After(2300 * time.Millisecond):
		if c.fd >= 0 {
			_ = unix.PidfdSendSignal(c.fd, unix.SIGKILL, nil, 0)
			select {
			case <-done:
			case <-time.After(300 * time.Millisecond):
			}
		}
		return fmt.Errorf("gated child reap deadline exceeded")
	}
}

func v10ChildIdentity(c v10Child, bundle *v10Bundle, group string) error {
	if err := v10CheckPidfd(c.fd); err != nil {
		return err
	}
	proc := fmt.Sprintf("/proc/%d", c.cmd.Process.Pid)
	exe, err := os.Stat(proc + "/exe")
	stub, e2 := bundle.stub.Stat()
	if err != nil || e2 != nil || !os.SameFile(stub, exe) {
		return fmt.Errorf("pending child is not the pinned stub")
	}
	member, err := os.ReadFile(proc + "/cgroup")
	status, e2 := os.ReadFile(proc + "/status")
	if err != nil || e2 != nil || string(member) != group ||
		!strings.Contains(string(status), "\nUid:\t0\t0\t0\t0\n") ||
		!strings.Contains(string(status), "\nGid:\t0\t0\t0\t0\n") {
		return fmt.Errorf("exact pending placement or identity mismatch")
	}
	return v10QuietFD(c.fd)
}

func v10ChildReadback(c v10Child, b *protectedBackend, bundle *v10Bundle, group string) error {
	if err := v10ChildIdentity(c, bundle, group); err != nil {
		return err
	}
	if err := b.readback(strconv.Itoa(c.cmd.Process.Pid) + "\n"); err != nil {
		return err
	}
	return v10QuietFD(c.fd)
}

func v10Pending(ctx context.Context, b *protectedBackend, bundle *v10Bundle, log *slog.Logger) (err error) {
	null, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer null.Close()
	caps, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return err
	}
	now, err := v10Clock()
	if err != nil {
		return err
	}
	deadline := now + int64(2*time.Second)
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return err
	}
	gate := pair[0]
	childGate := os.NewFile(uintptr(pair[1]), "gated-stub")
	group := "0::" + strings.TrimPrefix(b.group.direct.Name(), cgroupRoot) + "\n"
	cmd := exec.Command("/proc/self/fd/6", strings.TrimSpace(string(caps)), strconv.FormatInt(deadline, 10), group)
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = null, null, null
	cmd.ExtraFiles = []*os.File{b.group.direct, bundle.workflow, childGate, bundle.stub}
	fd := -1
	cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &fd, Setsid: true}

	spawn := make(chan v10Child, 1)
	var child v10Child
	var readDone <-chan error
	defer func() {
		// Invalidation comes first, independent of in-flight readback.
		if e := unix.Close(gate); e != nil {
			err = errors.Join(err, fmt.Errorf("close pending gate: %w", e))
		}
		closedAt, _ := v10Clock()
		log.Info("launch preflight", "state", "gate_closed", "admission", "unwired", "cause", err)
		if child.cmd == nil {
			select {
			case child = <-spawn:
			case <-time.After(3 * time.Second):
				err = errors.Join(err, errV10Unjoined)
				return
			}
		}
		if readDone != nil {
			select {
			case <-readDone: // before its owned kernel FDs close
			case <-time.After(3 * time.Second):
				err = errors.Join(err, errV10Unjoined)
			}
		}
		reap := child.reap()
		err = errors.Join(err, reap, v10WitnessClosed(err, reap, closedAt, deadline))
	}()
	go func() {
		e := cmd.Start()
		_ = childGate.Close()
		spawn <- v10Child{cmd, fd, e}
	}()
	watch := func() error { return protectedWatchQuiet(b.watch) }
	child, err = v10Await(ctx, deadline, watch, spawn)
	if err != nil {
		return err
	}
	if child.err != nil {
		return child.err
	}
	if err := v10CheckPidfd(child.fd); err != nil {
		return err
	}
	if err := unix.Send(gate, []byte{'B'}, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL); err != nil {
		return err
	}
	// No worker holds the controller's gate descriptor. A nonblocking
	// response parser can wait alongside watch/stop/deadline checks.
	placed := make(chan struct{}, 1)
	placement := func() error {
		if err := errors.Join(watch(), v10QuietFD(child.fd)); err != nil {
			return err
		}
		var token [1]byte
		n, _, flags, _, err := unix.Recvmsg(gate, token[:], nil, unix.MSG_DONTWAIT|unix.MSG_CMSG_CLOEXEC)
		if err == unix.EAGAIN {
			return nil
		}
		if err != nil || n != 1 || flags&^unix.MSG_CMSG_CLOEXEC != 0 || token[0] != 'P' {
			return fmt.Errorf("invalid placement acknowledgement: %v", err)
		}
		select {
		case placed <- struct{}{}:
		default:
			return fmt.Errorf("duplicate placement acknowledgement")
		}
		return nil
	}
	if _, err := v10Await(ctx, deadline, placement, placed); err != nil {
		return err
	}
	if handled, e := v10WitnessPending(ctx, b, bundle, child, gate, group, deadline); handled {
		return e
	}
	log.Info("launch preflight", "state", "verification_pending", "admission", "unwired", "pid", child.cmd.Process.Pid)
	verified := make(chan error, 1)
	finished := make(chan error)
	readDone = finished
	go func(c v10Child) {
		defer close(finished)
		verified <- v10ChildReadback(c, b, bundle, group)
	}(child)
	result, err := v10Await(ctx, deadline, func() error {
		return errors.Join(watch(), v10QuietFD(child.fd), v10QuietFD(gate))
	}, verified)
	if err := errors.Join(err, result); err != nil {
		return err
	}
	log.Info("launch preflight", "state", "verified_without_permit", "admission", "unwired", "pid", child.cmd.Process.Pid)
	return nil
}

func runV10Preflight(ctx context.Context, log *slog.Logger) (err error) {
	log.Info("launch preflight", "state", "before", "admission", "unwired")
	bundle, err := openV10Bundle()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, bundle.close()) }()
	if err := v10WitnessPeer(); err != nil {
		return err
	}
	if err := v10PeerFeature(); err != nil {
		return err
	}
	log.Info("launch preflight", "state", "socketpair_pidfd", "admission", "unwired")
	b := &protectedBackend{watch: -1, config: protectedM1Config()}
	defer func() {
		if errors.Is(err, errV10Unjoined) {
			log.Error("launch preflight", "state", "cleanup", "verified", false, "admission", "unwired")
			err = fmt.Errorf("unsafe preflight shutdown: %v", err) // not a normal canceled exit
			return                                                 // process exit closes unpinned BPF/nft; do not race the worker
		}
		e := b.stop()
		log.Info("launch preflight", "state", "cleanup", "verified", e == nil, "admission", "unwired")
		err = errors.Join(err, e)
	}()
	if err := netlink.SetSocketTimeout(250 * time.Millisecond); err != nil {
		return err
	}
	if err := b.establish(ctx); err != nil {
		return err
	}
	log.Info("launch preflight", "state", "backend_ready", "admission", "unwired", "group", b.group.direct.Name())
	return v10Pending(ctx, b, bundle, log)
}
