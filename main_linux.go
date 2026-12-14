package main

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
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
	apps, err := loadConfig()
	if err != nil {
		return fmt.Errorf("%s: %w", configPath, err)
	}
	a, ok := apps[in.app]
	if !ok || !a.uids[uid] {
		return fmt.Errorf("app %q is unknown or not authorized", in.app)
	}
	if err := validateTarget(a.path); err != nil {
		return fmt.Errorf("target %q: %w", a.path, err)
	}

	status := in.status
	if status == -1 {
		status, err = unix.Open("/dev/tty", unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
		if err != nil {
			return fmt.Errorf("opening controlling terminal (use --status-fd for headless launch): %w", err)
		}
		defer unix.Close(status)
	}
	if a.direct {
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
	argv := append([]string{a.path}, in.args...)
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
		return fmt.Errorf("exec %q: %w", a.path, syscall.Exec(a.path, argv, env))
	}
	p, err := os.StartProcess(a.path, argv, &os.ProcAttr{
		Env: env, Files: []*os.File{null, null, null},
		Sys: &syscall.SysProcAttr{Setsid: true},
	})
	if err != nil {
		return fmt.Errorf("starting %q: %w", a.path, err)
	}
	// StartProcess already received the exec handshake. Do not wait for the app.
	_ = p.Release()
	return nil
}

func reportHost(fd int) error {
	const line = "byway: policy host\n"
	for {
		n, err := unix.Write(fd, []byte(line))
		if err == unix.EINTR && n <= 0 {
			continue
		}
		if err != nil {
			return err
		}
		if n != len(line) {
			return fmt.Errorf("short status write")
		}
		return nil
	}
}

func main() {
	// no_new_privs is per-thread; keep the same thread through exec or fork.
	runtime.LockOSThread()
	if len(os.Args) > 1 {
		var fn func() error
		switch os.Args[1] {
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
