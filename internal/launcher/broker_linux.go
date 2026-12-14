package launcher

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/dkartachov/byway/internal/config"
)

func validateStreams(fds []int) error {
	if len(fds) != 3 {
		return fmt.Errorf("expected three streams")
	}
	for i, fd := range fds {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFREG, unix.S_IFCHR, unix.S_IFIFO, unix.S_IFSOCK:
		default:
			return fmt.Errorf("unsupported stream descriptor")
		}
		fl, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if err != nil {
			return err
		}
		mode := fl & unix.O_ACCMODE
		if fl&unix.O_PATH != 0 || i == 0 && mode != unix.O_RDONLY && mode != unix.O_RDWR ||
			i != 0 && mode != unix.O_WRONLY && mode != unix.O_RDWR {
			return fmt.Errorf("wrong stream access mode")
		}
	}
	return nil
}

func adminGuest() error {
	if runtime.GOARCH != "amd64" {
		return fmt.Errorf("M3 supports the amd64 guest only")
	}
	if err := requireRoot(); err != nil {
		return err
	}
	// No ambient administrator descriptors (e.g. those inherited from a
	// service manager) may cross the first exec into the unprivileged gate.
	if err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return fmt.Errorf("protecting inherited administrator descriptors: %w", err)
	}
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return err
	}
	if err = config.ValidateTarget(exe); err != nil || !sameObject(exe, "/proc/self/exe") {
		return fmt.Errorf("administrator daemon executable is not trusted: %v", err)
	}
	return protectedRuntime()
}

func runBroker() error {
	if err := adminGuest(); err != nil {
		return err
	}
	g, err := config.LoadGuest()
	if err != nil {
		return err
	}
	lock, err := daemonLock(runtimeDir + "/broker.lock")
	if err != nil {
		return err
	}
	defer unix.Close(lock)
	ln, err := listenDaemon(brokerSock, 0666)
	if err != nil {
		return err
	}
	defer unix.Close(ln)
	defer unix.Unlink(brokerSock)
	// main's OS thread is locked. The broker forks only on this thread.
	if err = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "byway: broker ready")
	active := make(chan struct{}, 32)
	for {
		if _, err := waitFD(ln, unix.POLLIN, time.Time{}); err != nil {
			return err
		}
		conn, err := acceptDaemon(ln)
		if err == unix.EAGAIN || err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		select {
		case active <- struct{}{}:
		default:
			_ = sendPacket(conn, packet{Kind: "error", Error: "broker launch limit"})
			unix.Close(conn)
			continue
		}
		p, detach, err := brokerLaunch(conn, g)
		if p == nil {
			if err != nil {
				_ = sendPacket(conn, packet{Kind: "error", Error: err.Error()})
			}
			unix.Close(conn)
			<-active
			continue
		}
		// Once released a child is never killed because of transport, exec
		// confirmation, shutdown, detach or wait errors.
		if err != nil {
			_ = sendPacket(conn, packet{Kind: "error", Error: err.Error()})
		}
		go func() {
			defer func() { <-active }()
			if detach || err != nil {
				unix.Close(conn)
			} else {
				defer unix.Close(conn)
			}
			state, e := p.Wait()
			if detach || err != nil {
				return
			}
			if e != nil {
				_ = sendPacket(conn, packet{Kind: "error", Error: e.Error()})
				return
			}
			w := state.Sys().(syscall.WaitStatus)
			code := w.ExitStatus()
			if w.Signaled() {
				code = 128 + int(w.Signal())
			}
			_ = sendPacket(conn, packet{Kind: "exit", Code: code})
		}()
	}
}

func brokerLaunch(conn int, g config.GuestProfile) (released *os.Process, detach bool, err error) {
	_, groups, err := verifyPeerGroups(conn, g.UID, g.GID, false, g.PreserveGroups)
	if err != nil {
		return
	}
	// Peek only the request kind/metadata through the normal bounded decoder;
	// both foreground and detach use the same receive path.
	req, streams, err := recvLaunch(conn)
	if err != nil {
		return
	}
	defer closeFDs(streams)
	detach = req.Detach
	apps, err := config.LoadApps()
	if err != nil {
		return nil, detach, err
	}
	a, ok := apps[req.App]
	if !ok || !a.Direct() || !a.Allows(g.UID) {
		return nil, detach, fmt.Errorf("unknown or unauthorized direct app")
	}
	path := a.Path()
	if err = config.ValidateTarget(path); err != nil {
		return
	}
	args := []string{"/proc/self/exe", "--internal-gate"}
	if g.Desktop {
		args = append(args, "--desktop")
	}
	args = append(args, path)
	for _, b := range req.Args {
		s := string(b)
		if strings.ContainsRune(s, 0) {
			return nil, detach, fmt.Errorf("NUL in argument")
		}
		args = append(args, s)
	}
	if !detach {
		if err = validateStreams(streams); err != nil {
			return
		}
	}
	owner, err := dialDaemon(ownerSock)
	if err != nil {
		return nil, detach, fmt.Errorf("connecting to owner: %w", err)
	}
	defer unix.Close(owner)
	if _, err = verifyPeer(owner, 0, 0, true); err != nil {
		return
	}
	authority := launchAuthority(g)
	if err = sendPacket(owner, packet{Kind: "offer", Snapshot: authority}); err != nil {
		return
	}
	offer, fds, err := expectPacket(owner, "cgroup", 1, admitTimeout)
	if err != nil {
		return
	}
	defer closeFDs(fds)
	if offer.Snapshot != authority {
		return nil, detach, fmt.Errorf("broker and owner guest profiles differ")
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(fds[0], &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil, detach, fmt.Errorf("invalid owner cgroup descriptor")
	}

	gate, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer func() { _ = unix.Close(gate[0]) }()
	gateChild := os.NewFile(uintptr(gate[1]), "gate")
	defer gateChild.Close()
	var pipe [2]int
	if err = unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		return
	}
	defer unix.Close(pipe[0])
	execChild := os.NewFile(uintptr(pipe[1]), "exec result")
	defer execChild.Close()
	files := make([]*os.File, 3, 5)
	if detach {
		null, e := os.OpenFile("/dev/null", os.O_RDWR, 0)
		if e != nil {
			return nil, detach, e
		}
		defer null.Close()
		for i := range files {
			files[i] = null
		}
	} else {
		// Duplicate for os.File ownership. Do not read, write, or change
		// flags on user-provided open file descriptions.
		for i, fd := range streams {
			d, e := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
			if e != nil {
				return nil, detach, e
			}
			files[i] = os.NewFile(uintptr(d), "application stream")
			defer files[i].Close()
		}
	}
	childFiles := append(files, gateChild, execChild)
	var desktopChild *os.File
	desktopPeer := -1
	if g.Desktop {
		pair, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
		if e != nil {
			return nil, detach, e
		}
		desktopPeer = pair[0]
		defer func() { _ = unix.Close(desktopPeer) }()
		desktopChild = os.NewFile(uintptr(pair[1]), "desktop gate")
		defer desktopChild.Close()
		childFiles = append(childFiles, desktopChild)
	}
	if err = checkLaunchAuthority(authority); err != nil {
		return
	}
	pidfd := -1
	p, err := os.StartProcess("/proc/self/exe", args, &os.ProcAttr{
		Dir: "/", Env: gateEnv, Files: childFiles,
		Sys: &syscall.SysProcAttr{Setsid: true, UseCgroupFD: true, CgroupFD: fds[0], PidFD: &pidfd,
			Credential: &syscall.Credential{Uid: g.UID, Gid: g.GID, Groups: groups}},
	})
	if err != nil {
		return
	}
	defer unix.Close(pidfd)
	for _, f := range files {
		_ = f.Close()
	}
	_ = gateChild.Close()
	_ = execChild.Close()
	if desktopChild != nil {
		_ = desktopChild.Close()
	}
	committed := false
	defer func() {
		if !committed {
			_ = p.Kill()
			_, _ = p.Wait()
		}
	}()
	// The exact child proves it reached the gate before owner readback.
	if _, _, err = expectPacket(gate[0], "gated", 0, admitTimeout); err != nil {
		return
	}
	if g.Desktop {
		err = sendPacket(conn, packet{Kind: "desktop"}, desktopPeer)
		_ = unix.Close(desktopPeer)
		desktopPeer = -1
		if err != nil {
			return
		}
		if _, _, err = expectPacket(gate[0], "desktop-ready", 0, admitTimeout); err != nil {
			return
		}
	}
	if err = sendPacket(owner, packet{Kind: "child", PID: p.Pid, App: req.App, Target: path}, pidfd, gate[0], conn); err != nil {
		return
	}
	_ = unix.Close(gate[0])
	gate[0] = -1
	report, _, err := expectPacket(owner, "verified", 0, admitTimeout)
	if err != nil {
		return
	}
	if err = sendPacket(conn, report); err != nil {
		return
	}
	if _, _, err = expectPacket(conn, "ack", 0, admitTimeout); err != nil {
		return
	}
	if !pendingConnection(conn) {
		return nil, detach, fmt.Errorf("CLI disconnected before release")
	}
	if err = sendPacket(owner, packet{Kind: "release"}); err != nil {
		return
	}
	// The owner may commit even if its response is lost. After submitting
	// release, cancel only by closing the gate/channel, never by killing.
	committed = true
	released = p
	if _, _, err = expectPacket(owner, "released", 0, admitTimeout); err != nil {
		return
	}
	if err = confirmExec(pipe[0]); err != nil {
		return
	}
	err = sendPacket(conn, packet{Kind: "exec"})
	return
}

func recvLaunch(fd int) (packet, []int, error) {
	p, fds, err := recvPacket(fd, -1, admitTimeout)
	if err == nil && (p.Kind != "launch" || len(p.Args) > 1024 || len(p.App) > 256 ||
		p.Detach && len(fds) != 0 || !p.Detach && len(fds) != 3) {
		closeFDs(fds)
		return packet{}, nil, fmt.Errorf("invalid launch message")
	}
	return p, fds, err
}

func requireRoot() error {
	u, e, s := unix.Getresuid()
	g, eg, sg := unix.Getresgid()
	if u != 0 || e != 0 || s != 0 || g != 0 || eg != 0 || sg != 0 {
		return fmt.Errorf("administrator command requires UID and GID 0")
	}
	return nil
}

// Exec gate and the broker-side exec acknowledgement.

var gateEnv = []string{"PATH=/usr/bin:/bin", "LANG=C"}

func confirmExec(fd int) error {
	if _, err := waitFD(fd, unix.POLLIN, time.Now().Add(admitTimeout)); err != nil {
		return err
	}
	b := make([]byte, 1024)
	n, err := unix.Read(fd, b)
	if err != nil {
		return err
	}
	if n == 0 || b[0] != 1 {
		return fmt.Errorf("gate exited without attempting exec")
	}
	if n > 1 {
		return fmt.Errorf("app exec: %s", b[1:n])
	}
	if _, err = waitFD(fd, unix.POLLIN, time.Now().Add(admitTimeout)); err != nil {
		return err
	}
	n, err = unix.Read(fd, b)
	if err != nil {
		return err
	}
	if n != 0 {
		return fmt.Errorf("app exec: %s", b[:n])
	}
	return nil
}

func runGate(args []string) {
	desktop := len(args) > 0 && args[0] == "--desktop"
	if desktop {
		args = args[1:]
	}
	if len(args) == 0 || !config.CanonicalPath(args[0]) {
		return
	}
	cred, err := unix.GetsockoptUcred(3, unix.SOL_SOCKET, unix.SO_PEERCRED)
	nnp, nerr := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	typ, terr := unix.GetsockoptInt(3, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || cred.Uid != 0 || cred.Gid != 0 ||
		nerr != nil || nnp != 1 || terr != nil || typ != unix.SOCK_SEQPACKET {
		return
	}
	if _, err = caller(); err != nil {
		return
	}
	if err = unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return
	}
	if err = sendPacket(3, packet{Kind: "gated"}); err != nil {
		return
	}
	env := gateEnv
	if desktop {
		env, err = receiveDesktop(5, uint32(unix.Getuid()))
		if err != nil || sendPacket(3, packet{Kind: "desktop-ready"}) != nil {
			return
		}
	}
	goPacket, _, err := expectPacket(3, "go", 0, 2*admitTimeout)
	if err != nil || !validGroups(goPacket.Groups) {
		return
	}
	groups, err := unix.Getgroups()
	if err != nil || !slices.EqualFunc(groups, goPacket.Groups, func(a int, b uint32) bool { return uint32(a) == b }) {
		return
	}
	_ = unix.Close(3)
	if err = config.ValidateTarget(args[0]); err != nil {
		return
	}
	if _, err = unix.Write(4, []byte{1}); err != nil {
		return
	}
	if err = syscall.Exec(args[0], args, env); err != nil {
		_, _ = unix.Write(4, []byte(err.Error()))
	}
}
