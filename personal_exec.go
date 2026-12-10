package main

import (
	"context"
	"errors"
	"fmt"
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

	"golang.org/x/sys/unix"
)

type personalLaunch struct {
	argv    []string
	account personalAccount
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
	if err != nil || len(spec) != 3 || spec[0] != "prepare" || !validPersonalPlacement(spec[1]) || spec[2] != "host" {
		return errors.New("invalid private gate placement specification")
	}
	record, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || string(record) != spec[1] {
		return errors.New("helper not in exact initial cgroup")
	}
	if err := personalSend(gate, "ready"); err != nil {
		return err
	}
	recordFields, err := personalRead(gate)
	if err != nil || len(recordFields) < 3 || recordFields[0] != "commit" || !personalArgv(recordFields[2:], false) {
		return errors.New("private gate closed without valid commit")
	}
	var a personalAccount
	if err := decodePersonalAccount(recordFields[1], &a); err != nil {
		_ = personalSend(gate, "exec-failed", err.Error())
		return err
	}
	argv := recordFields[2:]
	if err := runPersonalPayload(a, argv); err != nil {
		// Captured before the helper exits; EOF alone is not proof of exec.
		_ = personalSend(gate, "exec-failed", err.Error())
		return err
	}
	panic("exec returned without error")
}

func runPersonalPayload(a personalAccount, argv []string) error {
	if err := dropPersonalAccount(a); err != nil {
		return fmt.Errorf("credential verification: %w", err)
	}
	unix.Umask(0077)
	path, err := lookupPersonalTarget(argv[0], a.UID == 0)
	if err != nil {
		return err
	}
	return syscall.Exec(path, argv, personalEnvironment(a))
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

func personalRefused(err error) personalResult { return personalResult{"refused", err.Error()} }

// Transfer the spawn pidfd to an exact reaper; no Process.Wait or numeric
// wait fallback. No caller closes the descriptor while waitid is using it.
func (s *personalServer) reap(pidfd int) <-chan error {
	done := make(chan error, 1)
	go func() {
		defer unix.Close(pidfd)
		var info unix.Siginfo
		for {
			err := unix.Waitid(unix.P_PIDFD, pidfd, &info, unix.WEXITED, nil)
			if err != unix.EINTR {
				if err != nil {
					s.fail(fmt.Errorf("exact child reap: %w", err))
				}
				done <- err
				return
			}
		}
	}()
	return done
}

func (s *personalServer) launch(session *personalSession, launch personalLaunch) (res personalResult) {
	if err := s.ctx.Err(); err != nil {
		return personalRefused(err)
	}
	if err := session.live(); err != nil {
		return personalRefused(err)
	}
	p, err := s.groups.create()
	if err != nil {
		if errors.Is(err, errPersonalGroupIntegrity) {
			s.fail(err)
		}
		return personalRefused(err)
	}
	defer s.groups.idle(p)
	if err := s.groups.verify(p); err != nil {
		s.fail(errors.Join(errPersonalGroupIntegrity, err))
		return personalRefused(err)
	}
	parent, child, err := personalGate()
	if err != nil {
		return personalRefused(err)
	}
	defer child.Close()
	stop := context.AfterFunc(s.ctx, func() { _ = parent.Close() })
	defer stop()
	pidfd := -1
	cmd := exec.Command("/proc/self/exe", personalChildArg)
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s.null, s.null, s.null
	cmd.ExtraFiles = []*os.File{child}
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
	if err := personalSend(parent, "prepare", p.procRecord(), "host"); err != nil {
		return personalRefused(err)
	}
	if err := awaitPersonalReady(s.ctx, parent, budget, session); err != nil {
		return personalRefused(err)
	}
	account, err := encodePersonalAccount(launch.account)
	if err != nil {
		return personalRefused(err)
	}
	commit, err := personalEncode(append([]string{"commit", account}, launch.argv...))
	if err != nil {
		return personalRefused(err)
	}
	raw, err := parent.SyscallConn()
	if err != nil {
		return personalRefused(err)
	}
	err = s.admission.commit(session, budget, func() error {
		if err := s.groups.verify(p); err != nil {
			s.fail(errors.Join(errPersonalGroupIntegrity, err))
			return err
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
	case err := <-done:
		if err != nil {
			return personalResult{"indeterminate", "released, could not verify exit"}
		}
		return personalResult{"exited", "exact child exit observed"}
	default:
		return personalResult{"released", "host policy; no exec failure or exit observed"}
	}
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
