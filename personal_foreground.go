package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

const (
	personalConfiguredForeground = "configured-foreground"
	personalPendingForeground    = "request-host-foreground"
	personalPipeOffer            = "foreground-pipes"
)

type personalStreams [3]*os.File

func (s personalStreams) close() {
	for _, f := range s {
		if f != nil {
			_ = f.Close()
		}
	}
}

func makePersonalStreams() (client, child personalStreams, err error) {
	for i := range client {
		var fds [2]int
		if err = unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
			client.close()
			child.close()
			return personalStreams{}, personalStreams{}, err
		}
		r, w := os.NewFile(uintptr(fds[0]), "personal pipe read"), os.NewFile(uintptr(fds[1]), "personal pipe write")
		client[i], child[i] = r, w
		if i == 0 {
			client[i], child[i] = w, r
		}
	}
	return
}

func validatePersonalStreams(fds [3]int, client bool) error {
	var ids [3]unix.Stat_t
	for i, fd := range fds {
		mode := unix.O_WRONLY
		if (i == 0) != client {
			mode = unix.O_RDONLY
		}
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if err != nil || flags&(unix.O_ACCMODE|unix.O_NONBLOCK|unix.O_PATH) != mode {
			return errors.New("invalid foreground pipe direction or flags")
		}
		flags, err = unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			return errors.New("unprotected foreground pipe")
		}
		var fs unix.Statfs_t
		if err := unix.Fstatfs(fd, &fs); err != nil || fs.Type != unix.PIPEFS_MAGIC {
			return errors.New("foreground descriptor is not an anonymous pipe")
		}
		if err := unix.Fstat(fd, &ids[i]); err != nil || ids[i].Mode&unix.S_IFMT != unix.S_IFIFO {
			return errors.New("invalid foreground pipe identity")
		}
		for _, other := range ids[:i] {
			if ids[i].Dev == other.Dev && ids[i].Ino == other.Ino {
				return errors.New("foreground pipes are not independent")
			}
		}
	}
	return nil
}

func sendPersonalStreams(conn *net.UnixConn, streams personalStreams) error {
	b, err := personalEncode([]string{personalPipeOffer})
	if err != nil {
		return err
	}
	oob := unix.UnixRights(int(streams[0].Fd()), int(streams[1].Fd()), int(streams[2].Fd()))
	n, m, err := conn.WriteMsgUnix(b, oob, nil)
	if err == nil && (n != len(b) || m != len(oob)) {
		err = io.ErrShortWrite
	}
	return err
}

func receivePersonalStreams(conn *net.UnixConn) ([]string, personalStreams, error) {
	var b [personalMaxRecord]byte
	// Linux net.ReadMsgUnix uses MSG_CMSG_CLOEXEC atomically. Linux closes
	// rights that don't fit; we own and close even the truncated prefix.
	oob := make([]byte, unix.CmsgSpace(4*3))
	n, m, flags, _, err := conn.ReadMsgUnix(b[:], oob)
	var fds []int
	defer func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}()
	bundles := 0
	for control := oob[:m]; len(control) != 0; {
		h, data, rest, parseErr := unix.ParseOneSocketControlMessage(control)
		if parseErr != nil {
			return nil, personalStreams{}, parseErr
		}
		rights, parseErr := unix.ParseUnixRights(&unix.SocketControlMessage{Header: h, Data: data})
		if parseErr == nil {
			fds = append(fds, rights...)
			if len(data)%4 != 0 {
				return nil, personalStreams{}, errors.New("misaligned foreground rights")
			}
		}
		bundles++
		control = rest
	}
	if err != nil || n == 0 || flags&^unix.MSG_CMSG_CLOEXEC != 0 {
		return nil, personalStreams{}, errors.Join(err, errors.New("invalid foreground response"))
	}
	fields, err := personalDecode(b[:n])
	if err != nil {
		return nil, personalStreams{}, err
	}
	if len(fields) != 1 || fields[0] != personalPipeOffer {
		if bundles != 0 {
			return nil, personalStreams{}, errors.New("unexpected ancillary data")
		}
		return fields, personalStreams{}, nil
	}
	if bundles != 1 || len(fds) != 3 {
		return nil, personalStreams{}, errors.New("expected exactly three offered pipe ends")
	}
	if err := validatePersonalStreams([3]int(fds), true); err != nil {
		return nil, personalStreams{}, err
	}
	// Only the client ends are made nonblocking, so Close unblocks the Go
	// copies without changing application-side blocking pipe semantics.
	for _, fd := range fds {
		if err := unix.SetNonblock(fd, true); err != nil {
			return nil, personalStreams{}, err
		}
	}
	var streams personalStreams
	for i, fd := range fds {
		streams[i] = os.NewFile(uintptr(fd), "personal foreground pipe")
	}
	fds = nil
	return fields, streams, nil
}

// personalExit is handled by main without adding a diagnostic for application
// exit codes. A foreground zero exit is represented by nil.
type personalExit int

func (e personalExit) Error() string { return fmt.Sprintf("exit %d", e) }

func personalForegroundError(fields []string, err error) error {
	if err == nil && len(fields) == 2 {
		switch fields[0] {
		case "refused", "exec-failed", "indeterminate":
			return fmt.Errorf("%s: %s", fields[0], fields[1])
		}
	}
	return errors.Join(errors.New("launch outcome indeterminate: invalid or missing foreground status"), err)
}

// personalDirectNoticeAck consumes a best-effort shared-IP (v4) pre-release
// notice read from the authenticated control socket: it prints the fixed
// warning to the launcher's stderr and sends the fixed acknowledgement. It
// reports whether the record was a notice, and errors on a malformed notice
// version. A non-notice record is returned unhandled.
func personalDirectNoticeAck(fields []string, conn *net.UnixConn, stderr io.Writer) (bool, error) {
	if len(fields) == 0 || fields[0] != personalDirectNotice {
		return false, nil
	}
	if len(fields) != 2 || fields[1] != "4" {
		return false, errors.New("invalid best-effort direct notice")
	}
	if _, err := fmt.Fprintln(stderr, personalDirectNoticeText); err != nil {
		return false, fmt.Errorf("could not write best-effort direct warning: %w", err)
	}
	if err := personalSend(conn, personalDirectAck); err != nil {
		return false, fmt.Errorf("launch outcome indeterminate: could not acknowledge direct notice: %w", err)
	}
	return true, nil
}

func runPersonalForeground(ctx context.Context, conn *net.UnixConn, stdin io.Reader, stdout, stderr io.Writer) error {
	fields, streams, err := receivePersonalStreams(conn)
	if err != nil {
		return personalForegroundError(fields, err)
	}
	if streams[0] == nil {
		handled, noticeErr := personalDirectNoticeAck(fields, conn, stderr)
		if noticeErr != nil {
			return personalForegroundError(fields, noticeErr)
		}
		if !handled {
			return personalForegroundError(fields, nil)
		}
		fields, streams, err = receivePersonalStreams(conn)
		if err != nil {
			return personalForegroundError(fields, err)
		}
		if streams[0] == nil {
			return personalForegroundError(fields, nil)
		}
	}
	defer streams.close()
	go func() {
		_, _ = io.Copy(streams[0], stdin)
		// Ctrl-D/EOF must reach the payload while it is still running.
		_ = streams[0].Close()
	}()
	drained := make(chan error, 2)
	copyOutput := func(dst io.Writer, src *os.File) {
		_, err := io.Copy(dst, src)
		_ = src.Close()
		drained <- err
	}
	go copyOutput(stdout, streams[1])
	go copyOutput(stderr, streams[2])

	fields, err = personalRead(conn)
	if err != nil || len(fields) != 1 || fields[0] != "foreground-running" {
		return personalForegroundError(fields, err)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return personalForegroundError(nil, err)
	}
	fields, err = personalRead(conn)
	// Do not join the stdin copy (e.g. the caller may leave a tty idle).
	_ = streams[0].Close()
	if err != nil || ctx.Err() != nil {
		return personalForegroundError(fields, err)
	}
	if len(fields) != 2 || fields[0] != "foreground-exit" {
		return personalForegroundError(fields, nil)
	}
	code, codeErr := strconv.Atoi(fields[1])
	if codeErr != nil || code < 0 || code > 255 || strconv.Itoa(code) != fields[1] {
		return personalForegroundError(nil, nil)
	}
	var drainErr error
	for i := 0; i < 2; i++ {
		select {
		case e := <-drained:
			drainErr = errors.Join(drainErr, e)
		case <-ctx.Done():
			return personalExit(130)
		}
	}
	if drainErr != nil {
		fmt.Fprintf(os.Stderr, "byway: foreground output copy failed: %v\n", drainErr)
	}
	if code == 0 {
		return nil
	}
	return personalExit(code)
}
