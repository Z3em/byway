package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	personalRunDir   = "/run/byway-personal"
	personalUserSock = personalRunDir + "/user.sock"
	personalRootSock = personalRunDir + "/root.sock"
	personalApprove  = "--personal-approve"
	personalChildArg = "--personal-child"
	personalSudo     = "/usr/bin/sudo"
	personalBinary   = "/usr/local/bin/byway"

	personalConfigured = "configured"
	personalPending    = "request-host"
	personalApproval   = "approve"
	personalRoot       = "root-host"
	personalTicketSize = 32
	personalBudget     = 45 * time.Second

	// Commit-record executable resolution modes for the private gate. A
	// configured program grant resolves through the admin-controlled chain;
	// every other launch keeps the existing per-account resolution.
	personalCommitArgv    = "argv"
	personalCommitProgram = "program"

	// Best-effort shared-IP (v4) pre-release handshake. The daemon sends the
	// fixed notice on the authenticated control socket before the foreground
	// pipe offer or release; the launcher prints the fixed warning to stderr
	// and replies with the fixed acknowledgement before the daemon releases.
	personalDirectNotice = "direct-notice"
	personalDirectAck    = "direct-ack"
)

// personalDirectNoticeText is the fixed warning the launcher prints to stderr
// on a best-effort shared-IP (v4) pre-release notice. It must not claim the
// packet path is confirmed; release and exit status only confirm launch.
const personalDirectNoticeText = "byway: IPv4 direct v4 is best effort; release or exit does not confirm the packet path and traffic may follow ambient routing"

func personalSend(conn *net.UnixConn, fields ...string) error {
	b, err := personalEncode(fields)
	if err != nil {
		return err
	}
	n, err := conn.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return err
}

func personalEncode(fields []string) ([]byte, error) {
	b, err := json.Marshal(fields)
	if err != nil || len(b) > personalMaxRecord {
		return nil, errors.New("record exceeds protocol bounds")
	}
	return b, nil
}

func personalDecode(b []byte) ([]string, error) {
	var fields []string
	err := json.Unmarshal(b, &fields)
	if err != nil || len(fields) == 0 || len(fields) > personalMaxArgv+3 {
		return nil, errors.New("invalid personal protocol record")
	}
	canonical, err := personalEncode(fields)
	if err != nil || !bytes.Equal(b, canonical) {
		return nil, errors.New("noncanonical or non-string protocol field")
	}
	return fields, nil
}

func personalRead(conn *net.UnixConn) ([]string, error) {
	var b [personalMaxRecord]byte
	n, _, flags, _, err := conn.ReadMsgUnix(b[:], nil)
	if err != nil {
		return nil, err
	}
	// With no ancillary buffer Linux rejects truncated ancillary data and
	// discards its rights without installing any descriptors.
	if flags&^unix.MSG_CMSG_CLOEXEC != 0 {
		return nil, errors.New("empty or truncated protocol record")
	}
	if n == 0 {
		return nil, io.EOF
	}
	return personalDecode(b[:n])
}

type personalPeer struct {
	raw    syscall.RawConn
	pidfd  int
	cred   unix.Ucred
	groups []uint32
}

func getPersonalPeer(conn *net.UnixConn, groups bool) (p personalPeer, err error) {
	p.pidfd = -1
	p.raw, err = conn.SyscallConn()
	if err != nil {
		return p, err
	}
	err = p.control(func(fd int) error {
		c, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil || c.Pid <= 0 {
			return fmt.Errorf("unavailable peer credentials: %v", err)
		}
		p.cred = *c
		p.pidfd, err = unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PEERPIDFD)
		if err != nil {
			return fmt.Errorf("unavailable exact peer pidfd: %w", err)
		}
		if err := v10CheckPidfd(p.pidfd); err != nil {
			return err
		}
		if groups {
			p.groups, err = personalPeerGroups(fd, c.Gid)
		}
		return err
	})
	if err != nil {
		p.close()
	}
	return p, err
}

func personalPeerGroups(fd int, primary uint32) ([]uint32, error) {
	var buf [256]uint32
	size := uint32(unsafe.Sizeof(buf))
	_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.SOL_SOCKET,
		unix.SO_PEERGROUPS, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if errno != 0 || size > uint32(unsafe.Sizeof(buf)) || size%4 != 0 {
		return nil, fmt.Errorf("unavailable bounded peer groups: %v", errno)
	}
	return normalizedPersonalGroups(buf[:size/4], primary), nil
}

func (p personalPeer) control(f func(int) error) error {
	var inner error
	if err := p.raw.Control(func(fd uintptr) { inner = f(int(fd)) }); err != nil {
		return err
	}
	return inner
}

func (p personalPeer) quiet() error {
	if err := v10QuietFD(p.pidfd); err != nil {
		return err
	}
	return p.control(v10QuietFD)
}

func (p personalPeer) close() {
	if p.pidfd >= 0 {
		_ = unix.Close(p.pidfd)
		p.pidfd = -1
	}
}

func personalValidTicket(ticket string) bool {
	if len(ticket) != 2*personalTicketSize {
		return false
	}
	b, err := hex.DecodeString(ticket)
	return err == nil && hex.EncodeToString(b) == ticket
}
