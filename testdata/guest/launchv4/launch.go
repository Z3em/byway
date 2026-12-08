// Package launchv4 implements the guest-only launch transport and gate.
package launchv4

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	Dir    = "/run/byway-v4"
	Socket = Dir + "/launch"
	budget = 800 * time.Millisecond
)

var ErrUncertain = errors.New("launch state uncertain; discard overlay")

// Config is passed by the root fixture controller, never read from a request.
type Config struct {
	UID, GID uint32
	Group    string
	// Verify must be bounded and sample the live kernel backend. It returns
	// independent family readiness for the fixed policy, or loss of authority.
	Verify  func(policy string) (ipv4, ipv6 bool, err error)
	Fixture *FixtureChecks
}

// FixtureChecks is wired only by the root disposable-guest test controller.
// No request field selects any of these checks.
type FixtureChecks struct {
	Held                                  func(pid, pidfd int, group string) error
	WrongPlacement, LatePermit, DropReply bool
}

type Server struct {
	fd int
	Config
	stub, null *os.File
	targets    [2]target
	capmax     string
	serial     uint64
	released   []<-chan error
}

type target struct {
	id, policy   string
	image, group *os.File
}

// Only root-protected non-symlink components in this fixture's mount
// namespace are accepted. Root and the booted guest kernel remain trusted.
func protected(path string, flags int) (*os.File, error) {
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { unix.Close(fd) }()
	for i, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return nil, errors.New("invalid anchor")
		}
		last := i == strings.Count(path, "/")-1
		mode := unix.O_PATH | unix.O_DIRECTORY
		if last {
			mode = flags
		}
		next, err := unix.Openat(fd, part, mode|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return nil, err
		}
		unix.Close(fd)
		fd = next
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return nil, err
		}
		if st.Uid != 0 || st.Gid != 0 || st.Mode&0022 != 0 || st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return nil, errors.New("unprotected anchor")
		}
	}
	result := os.NewFile(uintptr(fd), path)
	fd = -1
	return result, nil
}

func image(path string) (*os.File, error) {
	f, err := protected(path, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	valid := false
	defer func() {
		if !valid {
			f.Close()
		}
	}()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0555 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, errors.New("native file mode")
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(int(f.Fd()), &fs) != nil || fs.Type != unix.ISOFS_SUPER_MAGIC || fs.Flags&unix.ST_RDONLY == 0 {
		return nil, errors.New("native file not on read-only ISO")
	}
	e, err := elf.NewFile(f)
	if err != nil || e.Machine != elf.EM_X86_64 || e.Type != elf.ET_EXEC ||
		e.Class != elf.ELFCLASS64 || e.Data != elf.ELFDATA2LSB {
		return nil, errors.New("native ELF required")
	}
	entry := false
	for _, p := range e.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC || p.Type == elf.PT_GNU_STACK && p.Flags&elf.PF_X != 0 {
			return nil, errors.New("static ELF required")
		}
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && p.Memsz >= p.Filesz &&
			e.Entry >= p.Vaddr && e.Entry-p.Vaddr < p.Filesz {
			entry = true
		}
	}
	if !entry {
		return nil, errors.New("missing native executable entry")
	}
	valid = true
	return f, nil
}

func Open(c Config) (_ *Server, err error) {
	ur, ue, us := unix.Getresuid()
	gr, ge, gs := unix.Getresgid()
	if ur|ue|us|gr|ge|gs != 0 || c.UID == 0 || c.GID == 0 || c.UID == ^uint32(0) ||
		c.GID == ^uint32(0) || c.Verify == nil || !strings.HasPrefix(c.Group, "/sys/fs/cgroup/byway-dualstack.") ||
		filepath.Dir(c.Group) != "/sys/fs/cgroup" {
		return nil, errors.New("not a guest launch configuration")
	}
	s := &Server{fd: -1, Config: c}
	if err := os.Mkdir(Dir, 0755); err != nil {
		return nil, err
	} // no takeover
	defer func() {
		if err != nil {
			err = errors.Join(err, s.Close())
		}
	}()
	if err := os.Chmod(Dir, 0755); err != nil {
		return nil, err
	}
	d, err := protected(Dir, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	d.Close()
	s.stub, err = image("/mnt/v4-stub")
	if err != nil {
		return nil, err
	}
	s.null, err = os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	for i, pair := range [][2]string{{"direct-probe", "direct"}, {"host-probe", "host"}} {
		t := &s.targets[i]
		t.id, t.policy = pair[0], pair[1]
		t.image, err = image("/mnt/" + t.id)
		if err != nil {
			return nil, err
		}
		t.group, err = protected(c.Group+"/"+t.policy, unix.O_PATH|unix.O_DIRECTORY)
		if err != nil {
			return nil, err
		}
	}
	caps, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return nil, err
	}
	s.capmax = strings.TrimSpace(string(caps))
	if err := dumpable(); err != nil {
		return nil, err
	}
	s.fd, err = socket()
	if err != nil {
		return nil, err
	}
	if err = unix.Bind(s.fd, &unix.SockaddrUnix{Name: Socket}); err != nil {
		return nil, err
	}
	if err = os.Chmod(Socket, 0666); err != nil {
		return nil, err
	}
	if err = unix.Listen(s.fd, 4); err != nil {
		return nil, err
	}
	return s, nil
}

func dumpable() error {
	val, err := os.ReadFile("/proc/sys/fs/suid_dumpable")
	if err != nil || strings.TrimSpace(string(val)) != "0" {
		return errors.New("suid_dumpable must be 0")
	}
	return nil
}

func socket() (int, error) {
	return unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
}

func mono() (int64, error) {
	var n unix.Timespec
	err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &n)
	return n.Nano(), err
}

func poll(fds []unix.PollFd, until int64) error {
	for {
		n, err := mono()
		if err != nil {
			return err
		}
		if n >= until {
			return os.ErrDeadlineExceeded
		}
		left := unix.NsecToTimespec(until - n)
		ready, err := unix.Ppoll(fds, &left, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if ready == 0 {
			return os.ErrDeadlineExceeded
		}
		return nil
	}
}

func watch(fd int) unix.PollFd {
	return unix.PollFd{Fd: int32(fd), Events: unix.POLLIN | unix.POLLRDHUP}
}

func receive(fd int) (string, error) {
	var b [64]byte
	// Linux discards/closes SCM_RIGHTS with no ancillary buffer. Refuse even
	// when the data bytes otherwise form a valid request.
	n, _, flags, _, err := unix.Recvmsg(fd, b[:], nil, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return "", err
	}
	if n == 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return "", errors.New("malformed frame")
	}
	return string(b[:n]), nil
}

func send(fd int, message string) error {
	return unix.Send(fd, []byte(message), unix.MSG_NOSIGNAL)
}

// Turn handles at most one connection. Only the controller calls it;
// nested probes can connect while a released parent is still running.
// wait bounds idle listening, not the accepted request's separate budget.
func (s *Server) Turn(wait time.Duration) (result string, failure error) {
	begin, err := mono()
	if err != nil {
		return "", err
	}
	if err := poll([]unix.PollFd{watch(s.fd)}, begin+int64(wait)); err != nil {
		return "", err
	}
	conn, _, err := unix.Accept4(s.fd, unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK)
	if err != nil {
		return "", err
	}
	defer unix.Close(conn)
	s.serial++
	start, err := mono()
	if err != nil {
		return "", err
	}
	deadline := start + int64(budget)
	format := func(outcome string) string { return fmt.Sprintf("id=%d %s", s.serial, outcome) }
	deny := func(reason string) (string, error) {
		m := format("refused=" + reason)
		_ = send(conn, m)
		return m, nil
	}
	reject := ""
	peer, err := unix.GetsockoptInt(conn, unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	if err != nil || peer < 0 {
		reject = "peer-pidfd-unavailable"
		peer = -1 // ignored by poll; never admitted without a live peer handle
	} else {
		defer unix.Close(peer)
	}
	cred, err := unix.GetsockoptUcred(conn, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if reject == "" && (err != nil || cred.Uid != s.UID || cred.Gid != s.GID) {
		reject = "account"
	}
	fds := []unix.PollFd{watch(conn), watch(peer)}
	if err := poll(fds, deadline); err != nil {
		return deny("request-timeout")
	}
	if fds[1].Revents != 0 {
		return deny("peer-exit")
	}
	if fds[0].Revents != unix.POLLIN {
		return deny("disconnected")
	}
	message, err := receive(conn)
	// Closing with an unread seqpacket can reset the connection and discard
	// the refusal. Consume one bounded frame before sending it, but never
	// interpret a rejected peer's request or consult policy on its behalf.
	if reject != "" {
		return deny(reject)
	}
	if err != nil {
		return deny("malformed")
	}
	message, version := strings.CutPrefix(message, "v1 ")
	if !version {
		return deny("malformed")
	}
	message, timing := strings.CutPrefix(message, "timed ")
	var t *target
	for i := range s.targets {
		if s.targets[i].id == message {
			t = &s.targets[i]
		}
	}
	if message == "status" {
		v4, v6, err := s.Verify("direct")
		if err != nil {
			return deny("backend-authority")
		}
		if now, err := mono(); err != nil || now >= deadline {
			return deny("deadline")
		}
		m := format(fmt.Sprintf("status direct4=%t direct6=%t reason=%s", v4, v6, readiness(v4, v6)))
		_ = send(conn, m)
		return m, nil
	}
	if t == nil {
		return deny("unknown-target")
	}
	matched, err := mono()
	if err != nil {
		return deny("clock")
	}
	verify := func() string {
		v4, v6, err := s.Verify(t.policy)
		if err != nil {
			return "backend-authority"
		}
		if t.policy == "direct" && (!v4 || !v6) {
			return readiness(v4, v6)
		}
		return ""
	}
	if reason := verify(); reason != "" {
		return deny(reason)
	}
	ready, err := mono()
	if err != nil || ready >= deadline {
		return deny("deadline")
	}
	if err := dumpable(); err != nil {
		return deny("bootstrap-trust")
	}
	if len(s.released) >= 8 {
		return deny("fixture-budget")
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return deny("gate")
	}
	defer unix.Close(pair[0])
	childGate := os.NewFile(uintptr(pair[1]), "gate")
	childFD := -1
	expected := "0::" + strings.TrimPrefix(t.group.Name(), "/sys/fs/cgroup") + "\n"
	if s.Fixture != nil && s.Fixture.WrongPlacement {
		expected = "0::/fixture-placement-mismatch\n"
	}
	cmd := exec.Command("/proc/self/fd/6", strconv.FormatUint(uint64(s.UID), 10),
		strconv.FormatUint(uint64(s.GID), 10), s.capmax, strconv.FormatInt(deadline, 10),
		expected, t.id)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s.null, s.null, s.null
	cmd.ExtraFiles = []*os.File{t.group, t.image, childGate, s.stub}
	cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &childFD, Setsid: true}
	err = cmd.Start()
	childGate.Close()
	if err != nil {
		if childFD >= 0 {
			unix.Close(childFD)
		}
		return deny("spawn")
	}
	committed, reaped := false, false
	defer func() {
		if !committed && !reaped {
			var signal error
			if childFD >= 0 {
				signal = unix.PidfdSendSignal(childFD, unix.SIGKILL, nil, 0)
				if signal == unix.ESRCH {
					signal = nil
				}
			} else {
				_ = unix.Shutdown(pair[0], unix.SHUT_RDWR)
			}
			select {
			case <-waitCommand(cmd):
				failure = errors.Join(failure, signal)
			case <-time.After(time.Second):
				failure = errors.Join(failure, signal, ErrUncertain)
			}
		}
		if childFD >= 0 {
			unix.Close(childFD)
		}
	}()
	if childFD < 0 {
		return deny("child-pidfd-unavailable")
	}
	if flags, err := unix.FcntlInt(uintptr(childFD), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		return deny("child-pidfd-flags")
	}
	if err := send(pair[0], "B"); err != nil {
		return deny("bootstrap-gate")
	}
	fds = []unix.PollFd{watch(conn), watch(peer), watch(childFD), watch(pair[0])}
	if err := poll(fds, deadline); err != nil {
		return deny("placement-timeout")
	}
	if fds[1].Revents != 0 {
		return deny("peer-exit")
	}
	if fds[0].Revents != 0 {
		return deny("disconnected-or-extra-frame")
	}
	if s.Fixture != nil && s.Fixture.WrongPlacement {
		if err := poll([]unix.PollFd{watch(childFD)}, deadline); err != nil {
			return "", err
		}
		err := cmd.Wait()
		reaped = true
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 127 {
			return "", fmt.Errorf("native placement mismatch exit 127 required: %v", err)
		}
		return deny("placement-mismatch")
	}
	if fds[2].Revents != 0 || fds[3].Revents != unix.POLLIN {
		return deny("placement-or-credentials")
	}
	placed, err := receive(pair[0])
	if err != nil || placed != "P" {
		return deny("placement-or-credentials")
	}
	placement, err := mono()
	if err != nil {
		return deny("clock")
	}
	if s.Fixture != nil {
		if f := s.Fixture.Held; f != nil {
			if err := f(cmd.Process.Pid, childFD, t.group.Name()); err != nil {
				return "", err
			}
		}
	}
	// A synchronized backend turn can close admission while a task is held.
	// The accepted connection remains valid for the refusal, not for commit.
	if s.fd < 0 {
		return deny("admission-closed")
	}
	if s.Fixture != nil {
		if s.Fixture.LatePermit {
			done, err := checkLatePermit(cmd, childFD, pair[0], deadline)
			reaped = done
			if err != nil {
				return "", err
			}
			return deny("late-permit-expired")
		}
	}
	if reason := verify(); reason != "" {
		return deny(reason)
	}
	release, err := mono()
	if err != nil || release >= deadline {
		return deny("deadline")
	}
	// Last liveness sample; no atomic kernel transaction spans remote
	// process exit, route changes, and this send. A successful send commits
	// exactly one release; no subsequent error can become a refusal.
	_, err = unix.Poll(fds[:3], 0)
	if err != nil {
		return deny("release-liveness")
	}
	if fds[1].Revents != 0 {
		return deny("peer-exit")
	}
	if fds[0].Revents != 0 {
		return deny("disconnected-or-extra-frame")
	}
	if fds[2].Revents != 0 {
		return deny("pending-child-exit")
	}
	if now, err := mono(); err != nil || now >= deadline {
		return deny("deadline")
	}
	if err := send(pair[0], "C"); err != nil {
		return deny("gate-closed")
	}
	committed = true
	s.released = append(s.released, waitCommand(cmd))
	m := format("released=" + t.id + " policy=" + t.policy + " match=config-account placement=verified")
	if timing {
		m += fmt.Sprintf(" auth_ns=%d readiness_ns=%d placement_ns=%d release_check_ns=%d",
			matched-start, ready-matched, placement-ready, release-placement)
	}
	if s.Fixture == nil || !s.Fixture.DropReply {
		_ = send(conn, m)
	}
	return m, nil
}

// Deliberately queue a late token with the actual native stub stopped.
// An eligible exit must come from the stub, not from the controller's reap.
func checkLatePermit(cmd *exec.Cmd, fd, gate int, deadline int64) (bool, error) {
	if err := unix.PidfdSendSignal(fd, unix.SIGSTOP, nil, 0); err != nil {
		return false, err
	}
	for {
		var info unix.Siginfo
		if err := unix.Waitid(unix.P_PIDFD, fd, &info, unix.WSTOPPED|unix.WEXITED|unix.WNOWAIT|unix.WNOHANG, nil); err != nil {
			if err == unix.EINTR {
				continue
			}
			return false, err
		}
		// CLD_STOPPED is 5; WNOHANG reports zero if nothing is waitable.
		if info.Code == 5 {
			break
		}
		now, err := mono()
		if err != nil || now >= deadline || info.Code != 0 {
			return false, errors.New("stub did not stop before deadline")
		}
		time.Sleep(time.Millisecond)
	}
	for {
		now, err := mono()
		if err != nil {
			return false, err
		}
		if now >= deadline {
			break
		}
		time.Sleep(time.Duration(deadline - now))
	}
	if err := send(gate, "C"); err != nil {
		return false, err
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGCONT, nil, 0); err != nil {
		return false, err
	}
	now, err := mono()
	if err != nil {
		return false, err
	}
	if err := poll([]unix.PollFd{watch(fd)}, now+int64(time.Second)); err != nil {
		return false, err
	}
	var exit *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exit) || exit.ExitCode() != 124 {
		return true, fmt.Errorf("late gate: native expiry exit 124 required: %v", err)
	}
	return true, nil
}

func readiness(v4, v6 bool) string {
	switch {
	case v4 && v6:
		return "ready"
	case v4:
		return "ipv6-unready"
	case v6:
		return "ipv4-unready"
	default:
		return "both-unready"
	}
}

// CloseAdmission may precede Drain. Never kills a released workload.
func (s *Server) CloseAdmission() error {
	if s.fd < 0 {
		return nil
	}
	fd := s.fd
	s.fd = -1
	return errors.Join(unix.Close(fd), os.Remove(Socket))
}

func (s *Server) Drain() error {
	var err error
	limit := time.NewTimer(4 * time.Second)
	defer limit.Stop()
	for len(s.released) > 0 {
		select {
		case result := <-s.released[0]:
			err = errors.Join(err, result)
			s.released = s.released[1:]
		case <-limit.C:
			return errors.Join(err, ErrUncertain)
		}
	}
	return err
}

func waitCommand(cmd *exec.Cmd) <-chan error {
	result := make(chan error, 1)
	go func() { result <- cmd.Wait() }()
	return result
}

func (s *Server) Close() error {
	err := s.CloseAdmission()
	for _, t := range s.targets {
		if t.image != nil {
			err = errors.Join(err, t.image.Close())
		}
		if t.group != nil {
			err = errors.Join(err, t.group.Close())
		}
	}
	for _, f := range []*os.File{s.stub, s.null} {
		if f != nil {
			err = errors.Join(err, f.Close())
		}
	}
	return errors.Join(err, os.Remove(Dir))
}

// Request keeps the connecting process alive through the release response.
// A transport failure after send is indeterminate, not a refusal.
func Request(message string) (string, error) {
	return requestAt(Socket, message)
}

func requestAt(path, message string) (string, error) {
	fd, err := socket()
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		return "", err
	}
	if err := send(fd, "v1 "+message); err != nil {
		return "", err
	}
	now, err := mono()
	if err != nil {
		return "", err
	}
	if err := poll([]unix.PollFd{watch(fd)}, now+int64(3*time.Second)); err != nil {
		return "", err
	}
	return receiveReply(fd)
}

func receiveReply(fd int) (string, error) {
	var b [512]byte
	n, _, flags, _, err := unix.Recvmsg(fd, b[:], nil, unix.MSG_CMSG_CLOEXEC)
	// Linux can echo the requested CLOEXEC flag even for a complete payload.
	if err != nil || n == 0 || flags&^unix.MSG_CMSG_CLOEXEC != 0 {
		return "", errors.New("no complete launch response")
	}
	return string(b[:n]), nil
}
