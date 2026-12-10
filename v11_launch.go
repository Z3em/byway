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

const (
	v11GrantPath = "/mnt/launch-offline.toml"
	v11Grant     = v10Grant + "offline_download = true\n"
	v11Request   = "v11 35b186ce"
	v11Budget    = 2 * time.Second
)

var v11StubSHA, v11WorkflowSHA, v11ClientSHA string

type v11Ticket struct {
	deadline int64
}

type v11Proof struct {
	ticket *v11Ticket
	at     int64
	fault  error
}

func v11Send(fd int, text string) error {
	return unix.Send(fd, []byte(text), unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
}

func v11Record(fd int, expect string) (bool, error) {
	var b [64]byte
	// With no ancillary buffer Linux disposes of delivered rights and sets
	// CTRUNC. No request receives a descriptor into the daemon.
	n, _, flags, _, err := unix.Recvmsg(fd, b[:], nil, unix.MSG_DONTWAIT|unix.MSG_CMSG_CLOEXEC)
	if err == unix.EAGAIN {
		return false, nil
	}
	if err != nil || flags&^unix.MSG_CMSG_CLOEXEC != 0 || string(b[:n]) != expect {
		return false, fmt.Errorf("malformed, incomplete or unexpected record: %v", err)
	}
	return true, nil
}

func v11Check(ctx context.Context, deadline int64) error {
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
	return nil
}

func v11WaitRecord(ctx context.Context, deadline int64, veto func() error, receive func() (bool, error)) error {
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if err := v11Check(ctx, deadline); err != nil {
			return err
		}
		if err := veto(); err != nil {
			return err
		}
		if ok, err := receive(); ok || err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func v11Commit(ctx context.Context, gate int, t *v11Ticket, proof v11Proof, veto func() error) error {
	if proof.fault != nil || t == nil || t != proof.ticket || proof.at <= 0 {
		return fmt.Errorf("no current dual-stack proof: %v", proof.fault)
	}
	if err := veto(); err != nil {
		return err
	}
	now, err := v10Clock()
	if err != nil || ctx.Err() != nil || now >= t.deadline ||
		now < proof.at || now-proof.at >= int64(protectedAge) {
		return errors.New("commit decision canceled, expired or stale")
	}
	return v11Send(gate, "C")
}

func v11Accept(ctx context.Context, s *v11Endpoint, b *protectedBackend) (int, error) {
	now, err := v10Clock()
	if err != nil {
		return -1, err
	}
	fd := -1
	err = v11WaitRecord(ctx, now+int64(45*time.Second), func() error { return protectedWatchQuiet(b.watch) }, func() (bool, error) {
		var e error
		fd, _, e = unix.Accept4(s.fd, unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK)
		if e == unix.EAGAIN {
			return false, nil
		}
		return fd >= 0, e
	})
	return fd, err
}

func v11Spawn(b *protectedBackend, bundle *v10Bundle, deadline int64, gate *os.File, null *os.File, caps string) (<-chan v10Child, string) {
	group := "0::" + strings.TrimPrefix(b.group.direct.Name(), cgroupRoot) + "\n"
	cmd := exec.Command("/proc/self/fd/6", caps, strconv.FormatInt(deadline, 10), group)
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = null, null, null
	cmd.ExtraFiles = []*os.File{b.group.direct, bundle.workflow, gate, bundle.stub}
	fd := -1
	cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &fd, Setsid: true}
	result := make(chan v10Child, 1)
	go func() {
		err := cmd.Start()
		_ = gate.Close()
		result <- v10Child{cmd, fd, err}
	}()
	return result, group
}

// No worker touches the root gate, accepted connection or topology observer.
// One private readback slot is created only after the actual child's P.
func v11Turn(ctx context.Context, conn int, b *protectedBackend, bundle *v10Bundle, null *os.File, caps string, log *slog.Logger) (_ *v10Child, err error) {
	now, err := v10Clock()
	if err != nil {
		return nil, err
	}
	t := &v11Ticket{deadline: now + int64(v11Budget)}
	opener, _, err := v10ExactPeer(conn)
	if err != nil {
		_ = v11Send(conn, "refused")
		return nil, err
	}
	defer unix.Close(opener)
	pair := [2]int{-1, -1}
	var child v10Child
	var spawn <-chan v10Child
	var done chan struct{}
	released := false
	defer func() {
		if pair[0] >= 0 {
			err = errors.Join(err, unix.Close(pair[0]))
		}
		if released {
			return
		}
		_ = v11Send(conn, "refused")
		// Invalidation and gate closure precede all worker joins and reaping.
		if child.cmd == nil && spawn != nil {
			select {
			case child = <-spawn:
			case <-time.After(3 * time.Second):
				err = errors.Join(err, errV10Unjoined)
				return
			}
		}
		if done != nil {
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				err = errors.Join(err, errV10Unjoined)
			}
		}
		if child.cmd != nil {
			if e := child.reap(); e != nil {
				err = fmt.Errorf("pending child shutdown: %v; %w", err, e)
			}
		}
	}()
	watchPeer := func() error { return errors.Join(protectedWatchQuiet(b.watch), v10QuietFD(opener)) }
	if err := v11WaitRecord(ctx, t.deadline, watchPeer, func() (bool, error) {
		return v11Record(conn, v11Request)
	}); err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	peer := func() error { return errors.Join(watchPeer(), v10QuietFD(conn)) }
	if err := peer(); err != nil {
		return nil, err
	}
	sockets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	pair = sockets
	var group string
	spawn, group = v11Spawn(b, bundle, t.deadline, os.NewFile(uintptr(pair[1]), "launch-stub-gate"), null, caps)
	child, err = v10Await(ctx, t.deadline, peer, spawn)
	if e := errors.Join(err, child.err); e != nil {
		return nil, fmt.Errorf("spawn: %w", e)
	}
	if err := v10CheckPidfd(child.fd); err != nil {
		return nil, err
	}
	if err := v11Send(pair[0], "B"); err != nil {
		return nil, err
	}
	pending := func() error { return errors.Join(peer(), v10QuietFD(child.fd)) }
	if err := v11WaitRecord(ctx, t.deadline, pending, func() (bool, error) {
		return v11Record(pair[0], "P")
	}); err != nil {
		return nil, fmt.Errorf("placement: %w", err)
	}
	final := func() error { return errors.Join(pending(), v10QuietFD(pair[0])) }
	// Give the read-only worker its own exact handle, so fault cleanup can
	// reap independently even if the worker has not returned.
	verifyFD, err := unix.FcntlInt(uintptr(child.fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	subject := child
	subject.fd = verifyFD
	proofs := make(chan v11Proof, 1)
	done = make(chan struct{})
	go func() {
		defer close(done)
		defer unix.Close(subject.fd)
		start, err := v10Clock()
		if err == nil {
			err = v10ChildReadback(subject, b, bundle, group)
		}
		proofs <- v11Proof{ticket: t, at: start, fault: err}
	}()
	proof, err := v10Await(ctx, t.deadline, final, proofs)
	if err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}
	if err := v11Commit(ctx, pair[0], t, proof, final); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}
	released = true
	_ = unix.Close(pair[0]) // commit occurred; a lost reply is indeterminate
	pair[0] = -1
	_ = v11Send(conn, "permit")
	log.Info("offline launch", "state", "released", "pid", child.cmd.Process.Pid)
	return &child, nil
}

func v11Drain(ctx context.Context, c *v10Child, b *protectedBackend) error {
	defer unix.Close(c.fd)
	exit := make(chan error, 1)
	go func() { exit <- c.cmd.Wait() }() // never signal released work
	clock, err := v10Clock()
	if err != nil {
		return err
	}
	deadline := clock + int64(21*time.Second)
	next := time.NewTicker(200 * time.Millisecond)
	defer next.Stop()
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	var checking <-chan error
	wait := func() error {
		for {
			if err := v11Check(ctx, deadline); err != nil {
				return err
			}
			if err := protectedWatchQuiet(b.watch); err != nil {
				return err
			}
			select {
			case err := <-exit:
				return err
			case err := <-checking:
				checking = nil
				if err != nil {
					return err
				}
			case <-next.C:
				if checking == nil {
					ch := make(chan error, 1)
					checking = ch
					go func() {
						ch <- b.readbackPolicy(func() error {
							fd, err := protectedGroupProcs(b.group.direct)
							if err != nil {
								return err
							}
							return unix.Close(fd)
						})
					}()
				}
			case <-poll.C:
			}
		}
	}
	err = wait()
	if checking != nil {
		select {
		case e := <-checking:
			err = errors.Join(err, e)
		case <-time.After(2 * time.Second):
			return errors.Join(err, errV10Unjoined)
		}
	}
	if err != nil {
		return fmt.Errorf("released workload outcome or policy unverified: %v", err)
	}
	return b.verify()
}

func runV11(ctx context.Context, log *slog.Logger) (err error) {
	bundle, err := openFixedBundle("launch-offline.toml", v11Grant, "v11-stub", v11StubSHA,
		"v11-workflow", v11WorkflowSHA, "v11-launch", v11ClientSHA)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, bundle.close()) }()
	if err := v10PeerFeature(); err != nil {
		return err
	}
	if err := v11EndpointAvailable(); err != nil {
		return err
	}
	null, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer null.Close()
	caps, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return err
	}
	capmax := strings.TrimSpace(string(caps))
	if parsed, err := strconv.Atoi(capmax); err != nil || parsed < 0 || parsed >= 64 {
		return fmt.Errorf("invalid fixed capability count")
	}
	b := &protectedBackend{watch: -1, config: protectedM1Config()}
	log.Info("offline launch", "state", "before")
	defer func() {
		if errors.Is(err, errV10Unjoined) {
			err = fmt.Errorf("offline launch shutdown uncertain: %v", err)
			return
		}
		e := b.stop()
		log.Info("offline launch", "state", "cleanup", "verified", e == nil)
		if e != nil {
			err = fmt.Errorf("offline launch cleanup uncertain: %v; %w", err, e)
		}
	}()
	if err := netlink.SetSocketTimeout(250 * time.Millisecond); err != nil {
		return err
	}
	if err := b.establish(ctx); err != nil {
		return err
	}
	s, err := openV11Endpoint(func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := b.verify(); err != nil {
			return err
		}
		return ctx.Err()
	})
	if err != nil {
		return err
	}
	defer func() {
		if e := s.close(); e != nil {
			err = fmt.Errorf("offline endpoint cleanup failed: %v; %w", err, e)
		}
	}()
	log.Info("offline launch", "state", "listening", "group", b.group.direct.Name())
	conn, err := v11Accept(ctx, s, b)
	if err != nil {
		return err
	}
	if err := s.closeAdmission(); err != nil {
		unix.Close(conn)
		return err
	}
	child, err := v11Turn(ctx, conn, b, bundle, null, capmax, log)
	_ = unix.Close(conn)
	if err != nil {
		log.Info("offline launch", "state", "refused", "cause", err)
		return err
	}
	if err := v11Drain(ctx, child, b); err != nil {
		return err
	}
	log.Info("offline launch", "state", "drained")
	return nil
}
