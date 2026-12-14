package launcher

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/dkartachov/byway/internal/config"
	"github.com/dkartachov/byway/internal/routing"
)

type invocation struct {
	detach bool
	status int // -1 means controlling terminal
	app    string
	args   []string
}

func parseArgs(args []string) (invocation, error) {
	in := invocation{status: -1}
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "--detach":
			if in.detach {
				return in, fmt.Errorf("duplicate --detach")
			}
			in.detach = true
		case "--status-fd":
			if in.status != -1 || len(args) < 2 {
				return in, fmt.Errorf("--status-fd requires one descriptor")
			}
			n, err := strconv.ParseUint(args[1], 10, 31)
			if err != nil || n < 3 {
				return in, fmt.Errorf("--status-fd requires a descriptor >= 3")
			}
			in.status = int(n)
			args = args[1:]
		default:
			return in, fmt.Errorf("unknown option %q", args[0])
		}
		args = args[1:]
	}
	if len(args) == 0 || args[0] == "" {
		return in, fmt.Errorf("usage: byway [--detach] [--status-fd N] APP [ARG ...]")
	}
	in.app, in.args = args[0], args[1:]
	return in, nil
}

func inheritedStatus(fd int) error {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		return err
	}
	// A descriptor genuinely inherited across exec cannot have FD_CLOEXEC.
	// In particular, do not accept a Go runtime-internal CLOEXEC descriptor.
	if flags&unix.FD_CLOEXEC != 0 {
		return fmt.Errorf("descriptor was not inherited across exec")
	}
	mode, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		return err
	}
	if mode&unix.O_ACCMODE != unix.O_WRONLY && mode&unix.O_ACCMODE != unix.O_RDWR {
		return fmt.Errorf("descriptor is not writable")
	}
	return nil
}

func caller() (uint32, error) {
	u, eu, su := unix.Getresuid()
	g, eg, sg := unix.Getresgid()
	if u == 0 || u != eu || u != su || g == 0 || g != eg || g != sg {
		return 0, fmt.Errorf("requires matching non-root real, effective and saved UID and GID")
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if err := unix.Capget(&hdr, &caps[0]); err != nil {
		return 0, fmt.Errorf("reading capabilities: %w", err)
	}
	// Ambient capabilities must be a subset of both permitted and inheritable.
	for _, c := range caps {
		if c.Effective|c.Permitted|c.Inheritable != 0 {
			return 0, fmt.Errorf("caller has capabilities")
		}
	}
	return uint32(u), nil
}

func run(args []string) error {
	in, err := parseArgs(args)
	if err != nil {
		return err
	}
	// Check before opening anything that might reuse a closed descriptor.
	if in.status != -1 {
		if err := inheritedStatus(in.status); err != nil {
			return fmt.Errorf("status fd %d: %w", in.status, err)
		}
	}
	uid, err := caller()
	if err != nil {
		return err
	}
	apps, err := config.LoadApps()
	if err != nil {
		return fmt.Errorf("%s: %w", config.AppsPath, err)
	}
	a, ok := apps[in.app]
	if !ok || !a.Allows(uid) {
		return fmt.Errorf("app %q is unknown or not authorized", in.app)
	}
	path := a.Path()
	if err := config.ValidateTarget(path); err != nil {
		return fmt.Errorf("target %q: %w", path, err)
	}

	status := in.status
	if status == -1 {
		status, err = unix.Open("/dev/tty", unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
		if err != nil {
			return fmt.Errorf("opening controlling terminal (use --status-fd for headless launch): %w", err)
		}
		defer unix.Close(status)
	}
	if a.Direct() {
		code, err := directCLI(in, status)
		if err != nil {
			return err
		}
		os.Exit(code)
	}
	var null *os.File
	if in.detach {
		null, err = os.OpenFile("/dev/null", os.O_RDWR, 0)
		if err != nil {
			return fmt.Errorf("opening /dev/null: %w", err)
		}
		defer null.Close()
	}
	argv := append([]string{path}, in.args...)
	env := os.Environ()

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("setting no_new_privs: %w", err)
	}
	if err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return fmt.Errorf("marking descriptors close-on-exec: %w", err)
	}
	if err := reportHost(status); err != nil {
		return fmt.Errorf("writing policy report: %w", err)
	}
	if !in.detach {
		return fmt.Errorf("exec %q: %w", path, syscall.Exec(path, argv, env))
	}
	p, err := os.StartProcess(path, argv, &os.ProcAttr{
		Env: env, Files: []*os.File{null, null, null},
		Sys: &syscall.SysProcAttr{Setsid: true},
	})
	if err != nil {
		return fmt.Errorf("starting %q: %w", path, err)
	}
	// StartProcess already received the exec handshake. Do not wait for the app.
	_ = p.Release()
	return nil
}

func reportHost(fd int) error {
	const line = "byway: policy host\n"
	n, err := writeStatus(fd, []byte(line))
	if err != nil {
		return err
	}
	if n != len(line) {
		return fmt.Errorf("short status write")
	}
	return nil
}

// A status record is written once; only retry an interrupted write that made
// no progress. Callers give short writes their own diagnostics.
func writeStatus(fd int, line []byte) (int, error) {
	for {
		n, err := unix.Write(fd, line)
		if err == unix.EINTR && n <= 0 {
			continue
		}
		return n, err
	}
}

func Main() {
	// no_new_privs is per-thread; keep the same thread through exec or fork.
	runtime.LockOSThread()
	if len(os.Args) > 1 {
		var fn func() error
		switch os.Args[1] {
		case "--switch", "--status":
			code, err := runControl(os.Args[1:], os.Stdout)
			if err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "byway: %v\n", err)
			}
			os.Exit(code)
		case "--internal-owner":
			fn = runOwnerChild
		case "--owner":
			fn = func() error {
				if len(os.Args) != 3 || os.Args[2] != "guest" {
					return fmt.Errorf("usage: byway --owner guest")
				}
				return runOwner()
			}
		case "--broker":
			fn = func() error {
				if len(os.Args) != 2 {
					return fmt.Errorf("usage: byway --broker")
				}
				return runBroker()
			}
		case "--internal-gate":
			runGate(os.Args[2:])
			os.Exit(125)
		}
		if fn != nil {
			if err := fn(); err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "byway: %v\n", err)
				os.Exit(125)
			}
			return
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "--plan" {
		code, err := runPlan(os.Args[2:], os.Stdout)
		if err != nil {
			_, _ = unix.Write(2, []byte(fmt.Sprintf("byway: %v\n", err)))
		}
		os.Exit(code)
	}
	if err := run(os.Args[1:]); err != nil {
		// Avoid os.File's special SIGPIPE handling on stderr.
		_, _ = unix.Write(2, []byte(fmt.Sprintf("byway: %v\n", err)))
		os.Exit(125)
	}
}

func runPlan(args []string, out io.Writer) (int, error) {
	if len(args) != 1 || !config.ValidPolicyName(args[0]) {
		return 125, fmt.Errorf("usage: byway --plan POLICY")
	}
	if u, e, s := unix.Getresuid(); u != 0 || e != 0 || s != 0 {
		return 125, fmt.Errorf("--plan requires real, effective and saved UID 0")
	}
	policies, err := config.LoadPolicies()
	if err != nil {
		return 125, err
	}
	p, ok := policies[args[0]]
	if !ok {
		return 125, fmt.Errorf("unknown policy %q", args[0])
	}
	report := routing.Plan(args[0], p, routing.ReadInventory())
	if err := json.NewEncoder(out).Encode(report); err != nil {
		return 125, fmt.Errorf("writing plan report: %w", err)
	}
	if report.Decision == "refuse" {
		return 1, nil
	}
	return 0, nil
}

// Direct launch client.

func directCLI(in invocation, status int) (int, error) {
	if !utf8.ValidString(in.app) {
		return 125, fmt.Errorf("invalid direct app name")
	}
	conn, err := dialDaemon(brokerSock)
	if err != nil {
		return 125, fmt.Errorf("connecting to broker: %w", err)
	}
	defer unix.Close(conn)
	// The root-owned server cannot be inspected via /proc by this caller.
	// Protected pathname resolution and kernel peer UID authenticate it.
	cred, err := unix.GetsockoptUcred(conn, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || cred.Uid != 0 || cred.Gid != 0 {
		return 125, fmt.Errorf("broker is not root")
	}
	p := packet{Kind: "launch", App: in.app, Detach: in.detach}
	for _, arg := range in.args {
		p.Args = append(p.Args, []byte(arg))
	}
	var streams []int
	if !in.detach {
		streams = []int{0, 1, 2}
	}
	if err = sendPacket(conn, p, streams...); err != nil {
		return 125, err
	}
	report, fds, err := recvPacket(conn, -1, admitTimeout)
	if err == nil && report.Kind == "desktop" && len(fds) == 1 {
		if err = sendDesktop(fds[0]); err != nil {
			return 125, err
		}
		report, _, err = expectPacket(conn, "verified", 0, admitTimeout)
	} else {
		closeFDs(fds)
		if err == nil && (report.Kind != "verified" || len(fds) != 0) {
			if report.Kind == "error" && len(fds) == 0 {
				return 125, fmt.Errorf("admission: %s", report.Error)
			}
			return 125, fmt.Errorf("invalid direct admission response")
		}
	}
	if err != nil {
		return 125, err
	}
	if report.Report == nil || report.Report.Policy != "guest" || report.Report.Decision != "verified" {
		return 125, fmt.Errorf("invalid direct status report")
	}
	line := []byte("byway: policy direct profile guest " + marshalReport(report.Report) + "\n")
	n, err := writeStatus(status, line)
	if err != nil {
		return 125, fmt.Errorf("writing direct status: %w", err)
	}
	if n != len(line) {
		return 125, io.ErrShortWrite
	}
	if err = sendPacket(conn, packet{Kind: "ack"}); err != nil {
		return 125, err
	}
	if _, _, err = expectPacket(conn, "exec", 0, admitTimeout); err != nil {
		return 125, err
	}
	if in.detach {
		return 0, nil
	}
	exit, _, err := expectPacket(conn, "exit", 0, 0)
	if err != nil {
		return 125, fmt.Errorf("foreground status lost; application may still be running: %w", err)
	}
	if exit.Code < 0 || exit.Code > 255 {
		return 125, fmt.Errorf("invalid app exit code")
	}
	return exit.Code, nil
}
