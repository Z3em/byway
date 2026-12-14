package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

type personalLaunch struct {
	argv       []string
	account    personalAccount
	policy     string
	foreground bool
	// trusted resolves argv[0] through the admin-controlled chain even when
	// the launch runs as a nonroot account (a configured program grant).
	trusted bool
}

func personalGate() (*net.UnixConn, *os.File, error) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	parent := os.NewFile(uintptr(pair[0]), "personal gate parent")
	child := os.NewFile(uintptr(pair[1]), "personal gate child")
	conn, err := personalFileConn(parent)
	if err != nil {
		child.Close()
		return nil, nil, err
	}
	return conn, child, nil
}

func personalFileConn(f *os.File) (*net.UnixConn, error) {
	defer f.Close()
	conn, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	if c, ok := conn.(*net.UnixConn); ok {
		return c, nil
	}
	conn.Close()
	return nil, errors.New("invalid private launch gate")
}

func personalChildMain(args []string) error {
	if len(args) != 0 || os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("internal launch helper")
	}
	// prctl and the subsequent exec act on this exact thread.
	runtime.LockOSThread()
	if err := unix.CloseRange(4, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return fmt.Errorf("marking all other descriptors close-on-exec: %w", err)
	}
	gate, err := personalFileConn(os.NewFile(3, "personal gate"))
	if err != nil {
		return err
	}
	defer gate.Close()
	peer, err := getPersonalPeer(gate, false)
	if err != nil {
		return err
	}
	defer peer.close()
	if peer.cred.Uid != 0 {
		return errors.New("invalid private gate peer")
	}
	if err := gate.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	spec, err := personalRead(gate)
	if err != nil || len(spec) != 3 || (spec[0] != "prepare" && spec[0] != "prepare-foreground") || !validPersonalPlacement(spec[1]) || spec[2] != "host" {
		return errors.New("invalid private gate placement specification")
	}
	foreground := spec[0] == "prepare-foreground"
	staged := [3]int{4, 5, 6}
	if foreground {
		if err := validatePersonalStreams(staged, false); err != nil {
			return err
		}
	}
	record, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || !personalPlacementMatches(string(record), spec[1]) {
		return errors.New("helper not in exact initial unified cgroup")
	}
	if err := personalSend(gate, "ready"); err != nil {
		return err
	}
	recordFields, err := personalRead(gate)
	if err != nil || len(recordFields) < 4 || recordFields[0] != "commit" || !personalArgv(recordFields[3:], false) {
		return errors.New("private gate closed without valid commit")
	}
	trusted := false
	switch recordFields[2] {
	case personalCommitArgv:
	case personalCommitProgram:
		trusted = true
	default:
		return errors.New("private gate closed without valid commit mode")
	}
	var a personalAccount
	if err := decodePersonalAccount(recordFields[1], &a); err != nil {
		_ = personalSend(gate, "exec-failed", err.Error())
		return err
	}
	argv := recordFields[3:]
	if err := runPersonalPayload(a, argv, trusted, func() error {
		if !foreground {
			return nil
		}
		if a.UID == 0 {
			return errors.New("foreground requires verified nonroot credentials")
		}
		for i, fd := range staged {
			if err := unix.Dup3(fd, i, 0); err != nil {
				return fmt.Errorf("installing foreground standard descriptors: %w", err)
			}
			_ = unix.Close(fd)
		}
		return personalSend(gate, "exec-ready")
	}); err != nil {
		// Captured before the helper exits; EOF alone is not proof of exec.
		_ = personalSend(gate, "exec-failed", err.Error())
		return err
	}
	panic("exec returned without error")
}

func runPersonalPayload(a personalAccount, argv []string, trusted bool, prepareExec func() error) error {
	// A configured program grant resolves its executable through the
	// admin-controlled chain before any credential drop, so the exact path
	// this launch will exec is verified while still privileged.
	var path string
	var err error
	if trusted {
		path, err = lookupPersonalTarget(argv[0], true)
		if err != nil {
			return fmt.Errorf("trusted program path: %w", err)
		}
	}
	if err := dropPersonalAccount(a); err != nil {
		return fmt.Errorf("credential verification: %w", err)
	}
	unix.Umask(0077)
	if !trusted {
		path, err = lookupPersonalTarget(argv[0], a.UID == 0)
		if err != nil {
			return err
		}
	}
	env := personalEnvironment(a)
	if err := prepareExec(); err != nil {
		return err
	}
	return syscall.Exec(path, argv, env)
}

func dropPersonalAccount(a personalAccount) error {
	groups := make([]int, len(a.Groups))
	for i, g := range a.Groups {
		groups[i] = int(g)
	}
	if a.UID != 0 {
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			return err
		}
		if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
			return err
		}
	}
	// syscall's setxid wrappers update the entire Go process (including when
	// linked to libc). Saved IDs must also be replaced, not just effective.
	if err := syscall.Setgroups(groups); err != nil {
		return err
	}
	if err := syscall.Setresgid(int(a.GID), int(a.GID), int(a.GID)); err != nil {
		return err
	}
	if err := syscall.Setresuid(int(a.UID), int(a.UID), int(a.UID)); err != nil {
		return err
	}
	u, e, s := unix.Getresuid()
	g, h, j := unix.Getresgid()
	actual, err := unix.Getgroups()
	slices.Sort(actual)
	if err != nil || u != int(a.UID) || e != u || s != u || g != int(a.GID) || h != g || j != g ||
		!slices.Equal(actual, groups) {
		return errors.New("real, effective, saved IDs or supplementary groups differ")
	}
	if a.UID != 0 {
		if nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || nnp != 1 {
			return errors.New("no_new_privs not verified")
		}
		var caps [2]unix.CapUserData
		head := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
		if err := unix.Capset(&head, &caps[0]); err != nil {
			return err
		}
		if err := unix.Capget(&head, &caps[0]); err != nil || caps != [2]unix.CapUserData{} {
			return errors.New("nonroot capability sets are not empty")
		}
	}
	return nil
}

func personalEnvironment(a personalAccount) []string {
	env := []string{"PATH=" + personalPath, "LANG=C", "HOME=" + a.Home, "USER=" + a.Name, "LOGNAME=" + a.Name}
	if a.UID == 0 {
		return env
	}
	dir := "/run/user/" + strconv.FormatUint(uint64(a.UID), 10)
	var st unix.Stat_t
	if unix.Lstat(dir, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != a.UID {
		return env
	}
	env = append(env, "XDG_RUNTIME_DIR="+dir)
	for _, v := range [][2]string{{"wayland-0", "WAYLAND_DISPLAY=wayland-0"}, {"bus", "DBUS_SESSION_BUS_ADDRESS=unix:path=" + dir + "/bus"}} {
		if unix.Lstat(dir+"/"+v[0], &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFSOCK && st.Uid == a.UID {
			env = append(env, v[1])
		}
	}
	return env
}

func lookupPersonalTarget(program string, root bool) (string, error) {
	if !personalArgv([]string{program}, false) {
		return "", errors.New("invalid executable path")
	}
	if root && filepath.IsAbs(program) && filepath.Clean(program) != program {
		return "", errors.New("root executable path must be canonical before resolving symlinks")
	}
	choices := []string{program}
	if !filepath.IsAbs(program) {
		choices = []string{"/usr/bin/" + program, "/bin/" + program}
	}
	for _, candidate := range choices {
		if root {
			resolved, err := personalRootTarget(candidate, 0)
			if err == nil {
				return resolved, nil
			}
		} else if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && unix.Access(candidate, unix.X_OK) == nil {
			return candidate, nil
		}
	}
	return "", errors.New("executable unavailable in the permitted lookup")
}

// Follow only symlinks reached through trusted directories, and verify the
// ultimate executable. This trusts the administrator, not pinned payload bytes.
func personalRootTarget(path string, depth int) (string, error) {
	if !filepath.IsAbs(path) || depth > 16 {
		return "", errors.New("untrusted root executable path")
	}
	path = filepath.Clean(path)
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	prefix := "/"
	for i, part := range parts {
		prefix = filepath.Join(prefix, part)
		var st unix.Stat_t
		if err := unix.Lstat(prefix, &st); err != nil {
			return "", err
		}
		if st.Uid != 0 || (st.Mode&unix.S_IFMT != unix.S_IFLNK && st.Mode&0022 != 0) {
			return "", errors.New("root executable path is not admin-controlled")
		}
		switch {
		case st.Mode&unix.S_IFMT == unix.S_IFLNK:
			target, err := os.Readlink(prefix)
			if err != nil {
				return "", err
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(prefix), target)
			}
			return personalRootTarget(filepath.Join(append([]string{target}, parts[i+1:]...)...), depth+1)
		case i == len(parts)-1:
			if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0111 == 0 {
				return "", errors.New("root executable is not an executable regular file")
			}
		case st.Mode&unix.S_IFMT != unix.S_IFDIR:
			return "", errors.New("root executable parent is not a trusted directory")
		}
	}
	return path, nil
}

type personalResult struct{ status, detail string }

type personalWaitStatus struct {
	code int
	err  error
}

func personalWaitCode(info *unix.Siginfo) (int, error) {
	// Linux siginfo's SIGCHLD union starts after three ints, with an
	// alignment word on 64-bit ABIs. The union starts with pid, uid,
	// status (all 32-bit); x/sys leaves the union opaque.
	off := 8 + int(unsafe.Sizeof(uintptr(0)))
	pid := *(*int32)(unsafe.Add(unsafe.Pointer(info), off))
	status := *(*int32)(unsafe.Add(unsafe.Pointer(info), off+8))
	if info.Signo == int32(unix.SIGCHLD) && info.Errno == 0 && pid > 0 {
		switch info.Code {
		case 1: // CLD_EXITED
			if status >= 0 && status <= 255 {
				return int(status), nil
			}
		case 2, 3: // CLD_KILLED, CLD_DUMPED
			if status > 0 && status <= 64 {
				return 128 + int(status), nil
			}
		}
	}
	return 0, errors.New("invalid exact child exit status")
}

func personalRefused(err error) personalResult { return personalResult{"refused", err.Error()} }

// Transfer the spawn pidfd to an exact reaper; no Process.Wait or numeric
// wait fallback. No caller closes the descriptor while waitid is using it.
func (s *personalServer) reap(pidfd int) <-chan personalWaitStatus {
	done := make(chan personalWaitStatus, 1)
	go func() {
		defer unix.Close(pidfd)
		var info unix.Siginfo
		for {
			err := unix.Waitid(unix.P_PIDFD, pidfd, &info, unix.WEXITED, nil)
			if err != unix.EINTR {
				var code int
				if err == nil {
					code, err = personalWaitCode(&info)
				}
				if err != nil {
					s.fail(fmt.Errorf("exact child reap: %w", err))
				}
				done <- personalWaitStatus{code, err}
				return
			}
		}
	}()
	return done
}

func (s *personalServer) profileGroup(backend *personalDirect) (*personalGroup, error) {
	s.directMu.Lock()
	defer s.directMu.Unlock()
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	if s.directPrepareErr != nil {
		return nil, s.directPrepareErr
	}
	if s.directGroup != nil {
		return s.directGroup, nil
	}
	p, err := s.groups.create()
	if err != nil {
		return nil, err
	}
	defer s.groups.idle(p)
	if err := s.groups.verify(p); err != nil {
		err = errors.Join(errPersonalGroupIntegrity, err)
		s.fail(err)
		return nil, err
	}
	err = backend.prepareProfile(p, func() {
		s.groups.mu.Lock()
		defer s.groups.mu.Unlock()
		p.retain = true
	})
	if err != nil {
		s.directPrepareErr = err
		s.fail(err)
		return nil, err
	}
	s.directGroup = p
	return p, nil
}

func (s *personalServer) launch(session *personalSession, launch personalLaunch) (res personalResult) {
	if err := s.ctx.Err(); err != nil {
		return personalRefused(err)
	}
	if err := session.live(); err != nil {
		return personalRefused(err)
	}
	if launch.foreground && (launch.account.UID == 0 || session.conn == nil) {
		return personalRefused(errors.New("foreground requires an unprivileged opener connection"))
	}
	profile, profileDirect := s.direct.(*personalDirect)
	if launch.policy == "direct" &&
		(s.direct == nil || session.op != personalConfigured || launch.account.UID == 0) {
		return personalRefused(errPersonalDirectUnavailable)
	}
	useProfile := launch.policy == "direct" && profileDirect
	var p *personalGroup
	var err error
	if useProfile {
		p, err = s.profileGroup(profile)
	} else {
		p, err = s.groups.create()
	}
	if err != nil {
		if errors.Is(err, errPersonalGroupIntegrity) {
			s.fail(err)
		}
		return personalRefused(err)
	}
	if !useProfile {
		defer s.groups.idle(p)
	}
	if err := s.groups.verify(p); err != nil {
		s.fail(errors.Join(errPersonalGroupIntegrity, err))
		return personalRefused(err)
	}
	if launch.policy == "direct" && !useProfile {
		s.groups.mu.Lock()
		p.retain = true
		s.groups.mu.Unlock()
		if err := s.direct.(personalDirectFixture).prepare(p); err != nil {
			if errors.Is(err, errPersonalFixtureUsed) {
				s.groups.mu.Lock()
				p.retain = false
				s.groups.mu.Unlock()
			} else {
				s.fail(err)
			}
			return personalRefused(err)
		}
	}
	parent, child, err := personalGate()
	if err != nil {
		return personalRefused(err)
	}
	defer parent.Close()
	defer child.Close()
	var clientPipes, childPipes personalStreams
	if launch.foreground {
		clientPipes, childPipes, err = makePersonalStreams()
		if err != nil {
			return personalRefused(err)
		}
		defer clientPipes.close()
		defer childPipes.close()
	}
	stop := context.AfterFunc(s.ctx, func() { _ = parent.Close() })
	defer stop()
	pidfd := -1
	cmd := exec.Command("/proc/self/exe", personalChildArg)
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s.null, s.null, s.null
	cmd.ExtraFiles = []*os.File{child}
	if launch.foreground {
		cmd.ExtraFiles = append(cmd.ExtraFiles, childPipes[:]...)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, UseCgroupFD: true, CgroupFD: p.fd, PidFD: &pidfd}
	if err := session.live(); err != nil {
		parent.Close()
		return personalRefused(err)
	}
	if err := cmd.Start(); err != nil {
		parent.Close()
		return personalRefused(fmt.Errorf("atomically spawning private helper: %w", err))
	}
	child.Close()
	childPipes.close()
	pid := cmd.Process.Pid
	_ = cmd.Process.Release() // release os.Process's separate handle
	released := false
	defer func() {
		parent.Close()
		if released {
			return // never signal or move a released child
		}
		if pidfd < 0 {
			s.fail(errors.New("spawn omitted exact pidfd; refusing numeric cleanup"))
			return
		}
		_ = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0)
		select {
		case <-s.reap(pidfd):
		case <-time.After(time.Second):
			s.fail(errors.New("pending child not reaped after closed gate"))
			res = personalResult{"indeterminate", "pending helper did not reap; admission stopped"}
		}
	}()
	budget := time.Now().Add(3 * time.Second)
	if session.deadline.Before(budget) {
		budget = session.deadline
	}
	if err := parent.SetDeadline(budget); err != nil {
		return personalRefused(err)
	}
	if err := v10CheckPidfd(pidfd); err != nil {
		return personalRefused(err)
	}
	prepare := "prepare"
	if launch.foreground {
		prepare = "prepare-foreground"
	}
	if err := personalSend(parent, prepare, p.procRecord(), "host"); err != nil {
		return personalRefused(err)
	}
	if err := awaitPersonalReady(s.ctx, parent, budget, session); err != nil {
		return personalRefused(fmt.Errorf("private launch helper did not become ready: %w", err))
	}
	account, err := encodePersonalAccount(launch.account)
	if err != nil {
		return personalRefused(err)
	}
	mode := personalCommitArgv
	if launch.trusted {
		mode = personalCommitProgram
	}
	commit, err := personalEncode(append([]string{"commit", account, mode}, launch.argv...))
	if err != nil {
		return personalRefused(err)
	}
	raw, err := parent.SyscallConn()
	if err != nil {
		return personalRefused(err)
	}
	// Best-effort shared-IP (v4) warns and requires the fixed acknowledgement
	// on the authenticated opener connection before the pipe offer or release,
	// under the same bounded deadline and outside the commit lock.
	if useProfile && profile.profile.Version == 4 {
		if err := sendPersonalDirectNotice(session, budget); err != nil {
			return personalRefused(err)
		}
	}
	if launch.foreground {
		// The offer is bounded and outside the commit lock, after
		// authorization/approval, only on the original opener connection.
		if err := session.live(); err != nil {
			return personalRefused(err)
		}
		if err := session.conn.SetWriteDeadline(budget); err != nil {
			return personalRefused(err)
		}
		if err := sendPersonalStreams(session.conn, clientPipes); err != nil {
			return personalRefused(err)
		}
		clientPipes.close()
	}
	err = s.admission.commit(session, budget, func() error {
		if err := s.groups.verify(p); err != nil {
			s.fail(errors.Join(errPersonalGroupIntegrity, err))
			return err
		}
		if launch.policy == "direct" {
			if err := s.direct.verify(); err != nil {
				s.fail(err)
				return err
			}
		}
		return checkPersonalPlacement(pid, pidfd, p.procRecord())
	}, func() error {
		if err := v10CheckPidfd(pidfd); err != nil {
			return err
		}
		var sendErr error
		err := raw.Control(func(fd uintptr) {
			sendErr = unix.Send(int(fd), commit, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
		})
		return errors.Join(err, sendErr)
	})
	if err != nil {
		return personalRefused(err)
	}
	released = true
	done := s.reap(pidfd)
	if launch.foreground {
		if err := parent.SetReadDeadline(budget); err != nil {
			return personalResult{"indeterminate", "released, could not bound helper status"}
		}
		res := personalForegroundGate(parent)
		if res.status == "foreground-running" {
			session.exit = done
		}
		return res
	}
	// A successful gate write is the point of no return. A bounded status
	// read distinguishes explicit exec failure from release/observed exit.
	_ = parent.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	reply, readErr := personalRead(parent)
	if readErr == nil {
		if len(reply) == 2 && reply[0] == "exec-failed" {
			return personalResult{"exec-failed", reply[1]}
		}
		return personalResult{"indeterminate", "released, unexpected helper status"}
	}
	select {
	case status := <-done:
		if status.err != nil {
			return personalResult{"indeterminate", "released, could not verify exit"}
		}
		return personalResult{"exited", "exact child exit observed"}
	default:
		if useProfile {
			return personalResult{"released", fmt.Sprintf("IPv4 direct v%d policy; no exec failure or exit observed", profile.profile.Version)}
		}
		if launch.policy == "direct" {
			return personalResult{"released", "disposable direct candidate; no exec failure or exit observed"}
		}
		return personalResult{"released", "host policy; no exec failure or exit observed"}
	}
}

func personalForegroundGate(gate *net.UnixConn) personalResult {
	r, err := personalRead(gate)
	if err == nil && len(r) == 1 && r[0] == "exec-ready" {
		// Closing the CLOEXEC gate is not in itself evidence of a
		// payload's exit. Require the explicit pre-exec checkpoint and
		// independently require the exact wait status for completion.
		r, err = personalRead(gate)
		if errors.Is(err, io.EOF) {
			return personalResult{"foreground-running", ""}
		}
	}
	if err == nil && len(r) == 2 && r[0] == "exec-failed" {
		return personalResult{"exec-failed", r[1]}
	}
	return personalResult{"indeterminate", "released, missing or invalid helper exec status"}
}

// sendPersonalDirectNotice sends the fixed best-effort shared-IP (v4)
// pre-release notice on the authenticated opener connection and requires the
// fixed acknowledgement before release. It runs outside the commit lock, under
// the caller's bounded deadline, and re-verifies opener liveness (credentials
// were pinned at accept time) before sending and before accepting the ack.
func sendPersonalDirectNotice(session *personalSession, deadline time.Time) error {
	if session.conn == nil {
		return errors.New("pre-release notice requires the opener connection")
	}
	if err := session.live(); err != nil {
		return err
	}
	if err := session.conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	if err := personalSend(session.conn, personalDirectNotice, "4"); err != nil {
		return fmt.Errorf("direct notice: %w", err)
	}
	if err := session.conn.SetReadDeadline(deadline); err != nil {
		return err
	}
	fields, err := personalRead(session.conn)
	if err != nil {
		return fmt.Errorf("direct notice not acknowledged: %w", err)
	}
	if len(fields) != 1 || fields[0] != personalDirectAck {
		return errors.New("direct notice not acknowledged")
	}
	return session.live()
}

func awaitPersonalReady(ctx context.Context, conn *net.UnixConn, deadline time.Time, session *personalSession) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := session.live(); err != nil {
			return err
		}
		if !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		r, err := personalRead(conn)
		if err == nil {
			if len(r) == 1 && r[0] == "ready" {
				return nil
			}
			return errors.New("invalid helper readiness")
		}
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			return err
		}
	}
}
