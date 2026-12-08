// Package launchv7 implements only the fixed offline guest route.
package launchv7

import (
	"context"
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
	Dir           = "/run/byway-v7"
	Socket        = Dir + "/launch"
	RequestRecord = "v7 2f9aa4d6"
	Probe         = "/mnt/v7-probe"
	permitBudget  = 2 * time.Second
)

var ErrUncertain = errors.New("v7 state uncertain; discard overlay")

func protected(path string, flags int) (*os.File, error) {
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if fd >= 0 {
			unix.Close(fd)
		}
	}()
	for i, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return nil, errors.New("invalid anchor")
		}
		mode := unix.O_PATH | unix.O_DIRECTORY
		if i == strings.Count(path, "/")-1 {
			mode = flags
		}
		next, err := unix.Openat(fd, part, mode|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return nil, err
		}
		unix.Close(fd)
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Gid != 0 || st.Mode&0022 != 0 || st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return nil, errors.New("unprotected anchor")
		}
	}
	f := os.NewFile(uintptr(fd), path)
	fd = -1
	return f, nil
}

func image(path string) (*os.File, error) {
	f, err := protected(path, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Mode != unix.S_IFREG|0555 ||
		unix.Fstatfs(int(f.Fd()), &fs) != nil || fs.Type != unix.ISOFS_SUPER_MAGIC || fs.Flags&unix.ST_RDONLY == 0 {
		return nil, errors.New("fixed native image must be root-owned 0555 on read-only ISO")
	}
	e, err := elf.NewFile(f)
	if err != nil || e.Machine != elf.EM_X86_64 || e.Type != elf.ET_EXEC || e.Class != elf.ELFCLASS64 || e.Data != elf.ELFDATA2LSB {
		return nil, errors.New("fixed native ELF required")
	}
	entry := false
	for _, p := range e.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC || p.Type == elf.PT_GNU_STACK && p.Flags&elf.PF_X != 0 {
			return nil, errors.New("static native ELF required")
		}
		entry = entry || p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && e.Entry >= p.Vaddr && e.Entry-p.Vaddr < p.Filesz
	}
	if !entry {
		return nil, errors.New("missing native entry")
	}
	ok = true
	return f, nil
}

type Server struct {
	fd                       int
	bound                    bool
	group, stub, probe, null *os.File
	capmax                   string
	verify                   func() (bool, bool, error)
	pinned                   os.FileInfo
}

// Called only by the guarded root controller; one fixed direct group.
func Open(group string, verify func() (bool, bool, error)) (_ *Server, err error) {
	u, e, s := unix.Getresuid()
	g, f, h := unix.Getresgid()
	if u|e|s|g|f|h != 0 || verify == nil || filepath.Dir(group) != "/sys/fs/cgroup" || !strings.HasPrefix(filepath.Base(group), "byway-dualstack.") {
		return nil, errors.New("not a fixed guest launch")
	}
	srv := &Server{fd: -1, verify: verify}
	if srv.group, err = protected(group+"/direct", unix.O_PATH|unix.O_DIRECTORY); err != nil {
		return nil, err
	}
	created := false
	defer func() {
		if err != nil {
			err = errors.Join(err, srv.close(created))
		}
	}()
	if srv.stub, err = image("/mnt/v7-stub"); err != nil {
		return nil, err
	}
	if srv.probe, err = image(Probe); err != nil {
		return nil, err
	}
	if srv.pinned, err = srv.probe.Stat(); err != nil {
		return nil, err
	}
	if srv.null, err = os.OpenFile("/dev/null", os.O_RDWR, 0); err != nil {
		return nil, err
	}
	b, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return nil, err
	}
	srv.capmax = strings.TrimSpace(string(b))
	if err = os.Mkdir(Dir, 0755); err != nil {
		return nil, err
	} // never take over
	created = true
	if err = os.Chmod(Dir, 0755); err != nil {
		return nil, err
	}
	if srv.fd, err = socket(); err != nil {
		return nil, err
	}
	if err = unix.Bind(srv.fd, &unix.SockaddrUnix{Name: Socket}); err != nil {
		return nil, err
	}
	srv.bound = true
	if err = os.Chmod(Socket, 0666); err != nil {
		return nil, err
	}
	if err = unix.Listen(srv.fd, 4); err != nil {
		return nil, err
	}
	return srv, nil
}

func (s *Server) Close() error { return s.close(true) }
func (s *Server) CloseAdmission() (err error) {
	if s.fd >= 0 {
		err = unix.Close(s.fd)
		s.fd = -1
	}
	if s.bound {
		err = errors.Join(err, os.Remove(Socket))
		s.bound = false
	}
	return err
}
func (s *Server) close(dir bool) (err error) {
	err = s.CloseAdmission()
	for _, f := range []*os.File{s.group, s.stub, s.probe, s.null} {
		if f != nil {
			err = errors.Join(err, f.Close())
		}
	}
	if dir {
		err = errors.Join(err, os.Remove(Dir))
	}
	return err
}

func socket() (int, error) {
	return unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
}
func monotonic() (int64, error) {
	var t unix.Timespec
	err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &t)
	return t.Nano(), err
}
func watch(fd int) unix.PollFd {
	return unix.PollFd{Fd: int32(fd), Events: unix.POLLIN | unix.POLLRDHUP}
}
func wait(ctx context.Context, fds []unix.PollFd, until int64) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now, err := monotonic()
		if err != nil {
			return err
		}
		if until <= now {
			return context.DeadlineExceeded
		}
		ms := min((until-now+999999)/1000000, 50)
		n, err := unix.Poll(fds, int(ms))
		if err == unix.EINTR {
			continue
		}
		if err != nil || n > 0 {
			return err
		}
	}
}
func send(fd int, s string) error {
	return unix.Send(fd, []byte(s), unix.MSG_NOSIGNAL|unix.MSG_DONTWAIT)
}
func receive(fd, limit int) (string, error) {
	b := make([]byte, limit)
	// No control buffer: Linux disposes of delivered SCM_RIGHTS in the
	// recvmsg itself and reports MSG_CTRUNC, even for an otherwise valid
	// request. No received descriptor reaches the application's FD table.
	n, _, flags, _, err := unix.Recvmsg(fd, b, nil, unix.MSG_CMSG_CLOEXEC|unix.MSG_DONTWAIT)
	if err != nil {
		return "", err
	}
	if n == 0 || flags&^unix.MSG_CMSG_CLOEXEC != 0 {
		return "", errors.New("incomplete or ancillary record")
	}
	return string(b[:n]), nil
}

func peer(conn int) (int, string) {
	fd, err := unix.GetsockoptInt(conn, unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	if err != nil || fd < 0 {
		return -1, "exact-peer-unavailable"
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		unix.Close(fd)
		return -1, "exact-peer-unavailable"
	}
	cred, err := unix.GetsockoptUcred(conn, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || !authorized(cred) {
		return fd, "account"
	}
	return fd, ""
}
func authorized(c *unix.Ucred) bool { return c != nil && c.Uid == 1000 && c.Gid == 1000 }

func final(ctx context.Context, fds []unix.PollFd, deadline int64, verify func() (bool, bool, error)) string {
	if ctx.Err() != nil {
		return "stopped"
	}
	v4, v6, err := verify()
	if err != nil {
		return "backend"
	}
	if !v4 || !v6 {
		return "families-unready"
	}
	n, err := unix.Poll(fds, 0)
	if err != nil {
		return "liveness"
	}
	if n != 0 {
		if fds[1].Revents != 0 {
			return "peer-exit"
		}
		if fds[0].Revents != 0 {
			return "connection-ended-or-extra-record"
		}
		return "child-exit"
	}
	if ctx.Err() != nil {
		return "stopped"
	}
	now, err := monotonic()
	if err != nil || now >= deadline {
		return "deadline"
	}
	return ""
}

type Release struct {
	cmd    *exec.Cmd
	fd     int
	pinned os.FileInfo
	group  string
}

func (r *Release) PID() int { return r.cmd.Process.Pid }

// Inspect the exact, still unreaped child. No command field uses a proc PID
// from a requester. The OS may deny inspection; in that case don't attest.
func (r *Release) ObserveExec(ctx context.Context) error {
	p := fmt.Sprintf("/proc/%d", r.PID())
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		ready, e := unix.Poll([]unix.PollFd{watch(r.fd)}, 0)
		if e != nil || ready != 0 {
			return errors.New("released task ended before exec observation")
		}
		if st, err := os.Stat(p + "/exe"); err == nil && os.SameFile(st, r.pinned) {
			b, e := os.ReadFile(p + "/status")
			m, me := os.ReadFile(p + "/cgroup")
			if e != nil || me != nil || string(m) != r.group || !droppedStatus(string(b)) {
				return errors.New("pinned exec observed without expected dropped context or placement")
			}
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func droppedStatus(status string) bool {
	want := map[string]string{
		"Uid": "1000\t1000\t1000\t1000", "Gid": "1000\t1000\t1000\t1000", "Groups": "",
		"CapInh": "0000000000000000", "CapPrm": "0000000000000000", "CapEff": "0000000000000000",
		"CapBnd": "0000000000000000", "CapAmb": "0000000000000000", "NoNewPrivs": "1",
	}
	for _, line := range strings.Split(status, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if w, found := want[k]; ok && found {
			if strings.TrimSpace(v) != w {
				return false
			}
			delete(want, k)
		}
	}
	return len(want) == 0
}

func (r *Release) Wait(ctx context.Context) error {
	now, e := monotonic()
	if e != nil {
		return errors.Join(e, ErrUncertain)
	}
	if err := wait(ctx, []unix.PollFd{watch(r.fd)}, now+int64(22*time.Second)); err != nil {
		// Abort only the owned child; never move it or drain on a policy fault.
		return errors.Join(err, r.abort(), ErrUncertain)
	}
	unix.Close(r.fd)
	return r.cmd.Wait()
}
func (r *Release) Done() (bool, error) {
	n, err := unix.Poll([]unix.PollFd{watch(r.fd)}, 0)
	return n != 0, err
}
func (r *Release) Abort() error { return r.abort() }
func (r *Release) abort() error {
	defer unix.Close(r.fd)
	err := unix.PidfdSendSignal(r.fd, unix.SIGKILL, nil, 0)
	if err != nil && err != unix.ESRCH {
		return errors.Join(err, ErrUncertain)
	}
	now, e := monotonic()
	if e != nil {
		return errors.Join(e, ErrUncertain)
	}
	if e = wait(context.Background(), []unix.PollFd{watch(r.fd)}, now+int64(time.Second)); e != nil {
		return errors.Join(e, ErrUncertain)
	}
	_ = r.cmd.Wait()
	return nil
}

// Fixture runs inside the controller only. Neither mode is selectable from IPC.
type Fixture struct {
	// BeforeFinal borrows the exact child's pidfd after P and placement
	// verification, while this turn still exclusively owns the permit gate.
	BeforeFinal     func(pid, pidfd int, deadline int64)
	FailAfterPermit bool
	DropReply       bool
}

// Turn consumes at most one bounded record. Reply work is nonblocking and
// cannot change the commit decision. The controller serializes all turns.
func (s *Server) Turn(ctx context.Context, fixture Fixture) (msg string, release *Release, failure error) {
	now, err := monotonic()
	if err != nil {
		return "", nil, err
	}
	if err = wait(ctx, []unix.PollFd{watch(s.fd)}, now+int64(35*time.Second)); err != nil {
		return "", nil, err
	}
	conn, _, err := unix.Accept4(s.fd, unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK)
	if err != nil {
		return "", nil, err
	}
	defer unix.Close(conn)
	deny := func(reason string) (string, *Release, error) {
		m := "refused=" + reason
		_ = send(conn, m)
		return m, nil, nil
	}
	now, err = monotonic()
	if err != nil {
		return "", nil, err
	}
	deadline := now + int64(permitBudget)
	opener, reject := peer(conn)
	if opener >= 0 {
		defer unix.Close(opener)
	}
	fds := []unix.PollFd{watch(conn), watch(opener)}
	if err = wait(ctx, fds, deadline); err != nil {
		return deny("request-timeout-or-stop")
	}
	if fds[0].Revents != unix.POLLIN {
		return deny("connection-ended")
	}
	request, e := receive(conn, 64)
	// Drain the bounded frame even for an unauthorized connected account:
	// close with unread data can reset the peer and lose its refusal.
	if reject != "" {
		return deny(reject)
	}
	if fds[1].Revents != 0 {
		return deny("peer-exit")
	}
	if e != nil || request != RequestRecord {
		return deny("record")
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return deny("gate")
	}
	defer unix.Close(pair[0])
	childGate := os.NewFile(uintptr(pair[1]), "gate")
	group := "0::" + strings.TrimPrefix(s.group.Name(), "/sys/fs/cgroup") + "\n"
	mode := "probe"
	if fixture.FailAfterPermit {
		mode = "fail"
	}
	cmd := exec.Command("/proc/self/fd/6", s.capmax, strconv.FormatInt(deadline, 10), group, mode)
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s.null, s.null, s.null
	cmd.ExtraFiles = []*os.File{s.group, s.probe, childGate, s.stub}
	fd := -1
	cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &fd, Setsid: true}
	err = cmd.Start()
	childGate.Close()
	if err != nil {
		if fd >= 0 {
			unix.Close(fd)
		}
		return deny("spawn")
	}
	r := &Release{cmd: cmd, fd: fd, pinned: s.pinned, group: group}
	defer func() {
		if release != nil {
			return
		}
		if fd < 0 {
			_ = unix.Shutdown(pair[0], unix.SHUT_RDWR)
			ch := make(chan struct{})
			go func() { _ = cmd.Wait(); close(ch) }()
			select {
			case <-ch:
			case <-time.After(permitBudget + time.Second):
				failure = errors.Join(failure, ErrUncertain)
			}
			return
		}
		failure = errors.Join(failure, r.abort())
	}()
	if fd < 0 {
		return deny("exact-child-unavailable")
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		return deny("exact-child-unavailable")
	}
	if send(pair[0], "B") != nil {
		return deny("bootstrap")
	}
	fds = append(fds, watch(fd), watch(pair[0]))
	if err = wait(ctx, fds, deadline); err != nil {
		return deny("pending-timeout-or-stop")
	}
	if fds[1].Revents != 0 {
		return deny("peer-exit")
	}
	if fds[0].Revents != 0 || fds[2].Revents != 0 || fds[3].Revents != unix.POLLIN {
		return deny("pending")
	}
	if placed, e := receive(pair[0], 8); e != nil || placed != "P" {
		return deny("placement")
	}
	p := fmt.Sprintf("/proc/%d", r.PID())
	member, e := os.ReadFile(p + "/cgroup")
	status, se := os.ReadFile(p + "/status")
	if e != nil || se != nil || string(member) != group ||
		!strings.Contains(string(status), "\nUid:\t0\t0\t0\t0\n") ||
		!strings.Contains(string(status), "\nGid:\t0\t0\t0\t0\n") {
		return deny("placement")
	}
	if fixture.BeforeFinal != nil {
		fixture.BeforeFinal(r.PID(), fd, deadline)
	}
	if reason := final(ctx, fds[:3], deadline, s.verify); reason != "" {
		return deny(reason)
	}
	if send(pair[0], "C") != nil {
		return deny("gate-closed")
	}
	msg = fmt.Sprintf("permit pid=%d placement=direct precommit_uid=0", r.PID())
	if !fixture.DropReply {
		_ = send(conn, "permit")
	}
	return msg, r, nil
}

func Request() (string, error) {
	fd, err := socket()
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	if err = unix.Connect(fd, &unix.SockaddrUnix{Name: Socket}); err != nil {
		return "", err
	}
	if err = send(fd, RequestRecord); err != nil {
		return "", err
	}
	now, err := monotonic()
	if err != nil {
		return "", err
	}
	if err = wait(context.Background(), []unix.PollFd{watch(fd)}, now+int64(4*time.Second)); err != nil {
		return "", err
	}
	return receive(fd, 512)
}
