package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func dialPersonal(ctx context.Context, path string) (*net.UnixConn, error) {
	dir, err := personalTrustedOpen(personalRunDir, unix.O_PATH|unix.O_DIRECTORY, unix.S_IFDIR)
	if err != nil {
		return nil, fmt.Errorf("personal daemon unavailable: %w", err)
	}
	defer dir.Close()
	var st unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), strings.TrimPrefix(path, personalRunDir+"/"), &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	if st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFSOCK ||
		(path == personalRootSock && st.Mode&0777 != 0600) ||
		(path == personalUserSock && st.Mode&0777 != 0666) {
		return nil, errors.New("untrusted personal daemon socket")
	}
	var dialer net.Dialer
	c, err := dialer.DialContext(ctx, "unixpacket", path)
	if err != nil {
		return nil, err
	}
	conn := c.(*net.UnixConn)
	peer, err := getPersonalPeer(conn, false)
	if err == nil {
		defer peer.close()
		if peer.cred.Uid != 0 {
			err = errors.New("personal daemon peer is not root")
		}
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func personalApprovalCLI(args []string) error {
	if len(args) != 0 || os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("approval requires root and only a bounded stdin ticket")
	}
	// No input supplied by the unprivileged opener is used as argv, env, an
	// endpoint, or an identity. EOF is required. Bound even direct invocation.
	read := make(chan string, 1)
	go func() {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 2*personalTicketSize+1))
		if err != nil {
			read <- ""
			return
		}
		read <- string(b)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var ticket string
	select {
	case ticket = <-read:
	case <-ctx.Done():
		return errors.New("approval input timed out")
	}
	if !personalValidTicket(ticket) {
		return errors.New("invalid approval ticket")
	}
	conn, err := dialPersonal(ctx, personalRootSock)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := personalSend(conn, personalApproval, ticket); err != nil {
		return err
	}
	answer, err := personalRead(conn)
	if err != nil || len(answer) != 1 || answer[0] != "approved" {
		return fmt.Errorf("approval not confirmed: %v", err)
	}
	return nil
}

func requestPersonalApproval(ctx context.Context, ticket string) error {
	sudo, err := resolvePersonalSudo()
	if err != nil {
		return fmt.Errorf("trusted sudo unavailable: %w", err)
	}
	f, err := personalTrustedOpen(personalBinary, unix.O_PATH, unix.S_IFREG)
	if err != nil {
		return fmt.Errorf("trusted approval entrypoint unavailable: %w", err)
	}
	f.Close()
	cmd := exec.CommandContext(ctx, sudo, "--", personalBinary, personalApprove)
	cmd.Dir, cmd.Env = "/", []string{"PATH=" + personalPath, "LANG=C"}
	cmd.Stdin = strings.NewReader(ticket)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	return cmd.Run()
}

// personalCLIRequest builds the wire request for a normal CLI invocation from
// the caller's arguments without dialing. It is pure apart from reading the
// process identity via root, which selects the admin authority channel for a
// root-invoked --policy launch. It returns the request fields, the target
// socket path, and whether the launch runs in the attached foreground form.
func personalCLIRequest(args []string, root bool) (request []string, path string, foreground bool, err error) {
	path = personalUserSock
	detached := len(args) > 0 && args[0] == "--detach"
	if detached {
		args = args[1:]
	}
	foreground = !root && !detached
	switch {
	case len(args) >= 1 && args[0] == "--switch":
		return nil, "", false, errPersonalSwitchUnavailable
	case len(args) >= 1 && args[0] == "--policy":
		if len(args) < 3 || !personalArgv(args[2:], false) {
			return nil, "", false, errors.New("usage: byway --policy host PROGRAM [ARG ...]")
		}
		if err := checkPersonalLaunchPolicy(args[1]); err != nil {
			return nil, "", false, err
		}
		op := personalPending
		if root {
			op, path = personalRoot, personalRootSock
		}
		return append([]string{op, "host"}, args[2:]...), path, foreground, nil
	case len(args) >= 1 && personalKey.MatchString(args[0]) && !root:
		if !personalTailArgs(args[1:]) {
			return nil, "", false, errors.New("usage: byway APP [ARG ...] with bounded literal UTF-8 arguments")
		}
		return append([]string{personalConfigured, args[0]}, args[1:]...), path, foreground, nil
	default:
		return nil, "", false, errors.New("usage: byway APP [ARG ...] or byway --policy host PROGRAM [ARG ...]")
	}
}

func runPersonalCLI(args []string) (result error) {
	root := os.Getuid() == 0 && os.Geteuid() == 0
	request, path, foreground, err := personalCLIRequest(args, root)
	if err != nil {
		return err
	}
	if root && request[0] == personalRoot {
		fmt.Fprintln(os.Stderr, "warning: launching as root; only initial cgroup placement is verified; root can change routing afterward")
	}
	lifetime := context.Background()
	if foreground {
		var stop context.CancelFunc
		lifetime, stop = signal.NotifyContext(lifetime, os.Interrupt)
		defer stop()
		defer func() {
			if lifetime.Err() != nil {
				result = personalExit(130)
			}
		}()
	}
	ctx, cancel := context.WithTimeout(lifetime, personalBudget)
	defer cancel()
	conn, err := dialPersonal(ctx, path)
	if err != nil {
		return err
	}
	defer conn.Close()
	stopClose := context.AfterFunc(lifetime, func() { _ = conn.Close() })
	defer stopClose()
	pending := request[0] == personalPending
	if foreground {
		if pending {
			request[0] = personalPendingForeground
		} else {
			request[0] = personalConfiguredForeground
		}
	}
	if err := personalSend(conn, request...); err != nil {
		return err
	}
	if pending {
		answer, err := personalRead(conn)
		if err == nil && len(answer) == 2 && answer[0] == "refused" {
			return fmt.Errorf("refused before approval: %s", answer[1])
		}
		if err != nil || len(answer) != 2 || answer[0] != "ticket" || !personalValidTicket(answer[1]) {
			return fmt.Errorf("request refused before approval: %v", err)
		}
		if err := requestPersonalApproval(ctx, answer[1]); err != nil {
			return fmt.Errorf("sudo approval failed or was not confirmed; launch outcome indeterminate if approval reached daemon: %w", err)
		}
	}
	if foreground {
		return runPersonalForeground(lifetime, conn, os.Stdin, os.Stdout, os.Stderr)
	}
	answer, err := personalRead(conn)
	if err != nil {
		return fmt.Errorf("launch outcome indeterminate: %w", err)
	}
	if ack, noticeErr := personalDirectNoticeAck(answer, conn, os.Stderr); noticeErr != nil {
		return noticeErr
	} else if ack {
		answer, err = personalRead(conn)
		if err != nil {
			return fmt.Errorf("launch outcome indeterminate: %w", err)
		}
	}
	if len(answer) != 2 {
		return errors.New("launch outcome indeterminate: invalid response")
	}
	switch answer[0] {
	case "released":
		fmt.Printf("released: %s\n", answer[1])
		return nil
	case "exited":
		fmt.Printf("released; observed exit: %s\n", answer[1])
		return nil
	case "exec-failed", "refused", "indeterminate":
		return fmt.Errorf("%s: %s", answer[0], answer[1])
	default:
		return errors.New("launch outcome indeterminate: unknown response")
	}
}
