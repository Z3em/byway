package launcher

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/dkartachov/byway/internal/config"
	"github.com/dkartachov/byway/internal/routing"
)

const (
	runtimeDir   = "/run/byway"
	ownerSock    = runtimeDir + "/owner.sock"
	brokerSock   = runtimeDir + "/broker.sock"
	packetLimit  = 32 << 10
	admitTimeout = 35 * time.Second
)

type packet struct {
	Kind      string
	App       string
	Target    string
	Args      [][]byte // preserve non-UTF-8 argv as well as empty strings
	Detach    bool
	PID       int
	Code      int
	Report    *routing.Report
	Error     string
	Selection string
	Control   *controlResult
	Snapshot  string   `json:",omitempty"`
	Groups    []uint32 `json:",omitempty"`
}

func closeFDs(fds []int) {
	for _, fd := range fds {
		_ = unix.Close(fd)
	}
}

func waitFD(fd int, events int16, until time.Time) (int16, error) {
	for {
		ms := -1
		if !until.IsZero() {
			remaining := time.Until(until)
			if remaining <= 0 {
				return 0, fmt.Errorf("IPC deadline exceeded")
			}
			ms = int(remaining/time.Millisecond) + 1
		}
		p := []unix.PollFd{{Fd: int32(fd), Events: events}}
		n, err := unix.Poll(p, ms)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, fmt.Errorf("IPC deadline exceeded")
		}
		return p[0].Revents, nil
	}
}

func sendPacket(fd int, p packet, fds ...int) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if len(b) > packetLimit || len(fds) > 3 {
		return fmt.Errorf("IPC packet exceeds limit")
	}
	var oob []byte
	if len(fds) > 0 {
		oob = unix.UnixRights(fds...)
	}
	n, err := unix.SendmsgN(fd, b, oob, nil, unix.MSG_NOSIGNAL|unix.MSG_DONTWAIT)
	if err != nil {
		return err
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return nil
}

func recvPacket(fd int, count int, timeout time.Duration) (p packet, fds []int, err error) {
	var until time.Time
	if timeout != 0 {
		until = time.Now().Add(timeout)
	}
	if _, err = waitFD(fd, unix.POLLIN, until); err != nil {
		return
	}
	b, oob := make([]byte, packetLimit), make([]byte, unix.CmsgSpace(3*4))
	n, oobn, flags, _, err := unix.Recvmsg(fd, b, oob, unix.MSG_DONTWAIT|unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return
	}
	// Account for every installed descriptor, even on a truncated packet.
	valid := true
	for remaining := oob[:oobn]; len(remaining) != 0; {
		if len(remaining) < unix.SizeofCmsghdr {
			valid = false
			break
		}
		h, data, rest, e := unix.ParseOneSocketControlMessage(remaining)
		if e != nil {
			valid = false
			break
		}
		remaining = rest
		rights, e := unix.ParseUnixRights(&unix.SocketControlMessage{Header: h, Data: data})
		if e != nil {
			valid = false
			continue
		}
		fds = append(fds, rights...)
	}
	defer func() {
		if err != nil {
			closeFDs(fds)
			fds = nil
		}
	}()
	if n == 0 {
		err = io.EOF
		return
	}
	if !valid || len(fds) > 3 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		err = fmt.Errorf("invalid IPC ancillary data or packet size")
		return
	}
	dec := json.NewDecoder(bytes.NewReader(b[:n]))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&p); err != nil {
		return
	}
	var extra any
	if dec.Decode(&extra) != io.EOF || p.Kind == "" {
		err = fmt.Errorf("invalid IPC payload")
	}
	if count >= 0 && len(fds) != count && !(p.Kind == "error" && len(fds) == 0) {
		err = fmt.Errorf("unexpected IPC descriptor count")
	}
	return
}

func expectPacket(fd int, kind string, count int, timeout time.Duration) (packet, []int, error) {
	p, rights, err := recvPacket(fd, count, timeout)
	if err == nil && p.Kind != kind {
		closeFDs(rights)
		rights = nil
		if p.Kind == "error" {
			err = fmt.Errorf("admission: %s", p.Error)
		} else {
			err = fmt.Errorf("expected IPC %s, received %s", kind, p.Kind)
		}
	}
	return p, rights, err
}

func pendingConnection(fd int) bool {
	p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLRDHUP}}
	n, err := unix.Poll(p, 0)
	return err == nil && n == 0
}

func procField(data, name string) []string {
	for _, line := range strings.Split(data, "\n") {
		if value, ok := strings.CutPrefix(line, name+":"); ok {
			return strings.Fields(value)
		}
	}
	return nil
}

func procID(pid int, file string) string { return fmt.Sprintf("/proc/%d/%s", pid, file) }

func sameObject(a, b string) bool {
	var x, y unix.Stat_t
	return unix.Stat(a, &x) == nil && unix.Stat(b, &y) == nil && x.Dev == y.Dev && x.Ino == y.Ino
}

func sameNamespaces(pid int) bool {
	for _, ns := range []string{"user", "pid", "net", "mnt", "cgroup"} {
		if !sameObject("/proc/thread-self/ns/"+ns, procID(pid, "ns/"+ns)) {
			return false
		}
	}
	return true
}

func pidfdMatches(pidfd, pid int) bool {
	if pid <= 0 || unix.PidfdSendSignal(pidfd, 0, nil, 0) != nil {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", pidfd))
	return err == nil && strings.Join(procField(string(b), "Pid"), " ") == strconv.Itoa(pid)
}

func procCredentials(pid int, uid, gid uint32, child bool, want []uint32) bool {
	const limit = 64 << 10
	f, err := os.Open(procID(pid, "status"))
	if err != nil {
		return false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) == 0 || len(b) > limit || b[len(b)-1] != '\n' {
		return false
	}
	data := string(b)
	for _, pair := range []struct {
		field string
		id    uint32
	}{{"Uid", uid}, {"Gid", gid}} {
		fields := procField(data, pair.field)
		if len(fields) != 4 {
			return false
		}
		for _, x := range fields {
			if x != strconv.FormatUint(uint64(pair.id), 10) {
				return false
			}
		}
	}
	if groups, ok := statusGroups(data); !ok || !slices.Equal(groups, want) {
		return false
	}
	for _, c := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
		if v := procField(data, c); len(v) != 1 || strings.Trim(v[0], "0") != "" {
			return false
		}
	}
	return !child || strings.Join(procField(data, "NoNewPrivs"), " ") == "1"
}

const maxGroups = 256

// Kernel group vectors are sorted, not deduplicated. In particular setgroups
// may include the primary GID multiple times; preserve the exact vector.
func validGroups(groups []uint32) bool {
	return len(groups) <= maxGroups && slices.IsSorted(groups) &&
		!slices.Contains(groups, 0) && !slices.Contains(groups, ^uint32(0))
}

func statusGroups(data string) ([]uint32, bool) {
	var out []uint32
	found := false
	for _, line := range strings.Split(data, "\n") {
		value, ok := strings.CutPrefix(line, "Groups:")
		if !ok {
			continue
		}
		if found {
			return nil, false
		}
		found = true
		value, ok = strings.CutPrefix(value, "\t")
		if !ok {
			return nil, false
		}
		// Linux 7.0 emits a trailing space even for an empty vector.
		if value == "" || value == " " {
			continue
		}
		value, ok = strings.CutSuffix(value, " ")
		if !ok {
			return nil, false
		}
		for _, x := range strings.Split(value, " ") {
			n, err := strconv.ParseUint(x, 10, 32)
			if err != nil || strconv.FormatUint(n, 10) != x || len(out) == maxGroups {
				return nil, false
			}
			out = append(out, uint32(n))
		}
	}
	return out, found && validGroups(out)
}

func socketGroups(fd int) ([]uint32, error) {
	const soPeerGroups = 59       // Linux amd64
	var buf [maxGroups + 1]uint32 // detect even a single excess group
	size := uint32(4 * len(buf))
	_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.SOL_SOCKET, soPeerGroups,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if errno != 0 || size%4 != 0 || size > maxGroups*4 || !validGroups(buf[:size/4]) {
		return nil, fmt.Errorf("unavailable or invalid socket peer groups")
	}
	return buf[:size/4], nil
}

// SO_PEERPIDFD binds verification to the original socket peer, not a
// subsequently reused numerical PID (Linux >= 6.5).
func verifyPeer(fd int, uid, gid uint32, trusted bool) (int, error) {
	pid, _, err := verifyPeerGroups(fd, uid, gid, trusted, false)
	return pid, err
}

func verifyPeerGroups(fd int, uid, gid uint32, trusted, preserve bool) (int, []uint32, error) {
	const soPeerPIDFD = 77 // asm-generic Linux ABI; guest daemons are amd64 only
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, nil, err
	}
	if cred.Uid != uid || cred.Gid != gid {
		return 0, nil, fmt.Errorf("unauthorized peer credentials")
	}
	pidfd, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, soPeerPIDFD)
	if err != nil {
		return 0, nil, err
	}
	defer unix.Close(pidfd)
	unix.CloseOnExec(pidfd)
	pid := int(cred.Pid)
	if !pidfdMatches(pidfd, pid) || !sameNamespaces(pid) {
		return 0, nil, fmt.Errorf("unverified peer identity or namespace")
	}
	var groups []uint32
	if preserve {
		groups, err = socketGroups(fd)
		if err != nil {
			return 0, nil, err
		}
	}
	if trusted && !sameObject("/proc/self/exe", procID(pid, "exe")) ||
		!trusted && !procCredentials(pid, uid, gid, false, groups) ||
		!pidfdMatches(pidfd, pid) {
		return 0, nil, fmt.Errorf("unverified peer identity or namespace")
	}
	return pid, groups, nil
}

func dialDaemon(path string) (int, error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return -1, err
	}
	if err = unix.Connect(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func protectedRuntime() error {
	if err := os.Mkdir(runtimeDir, 0755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fd, err := unix.Open(runtimeDir, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_, err = config.CheckFile(fd, unix.S_IFDIR)
	return err
}

func daemonLock(path string) (int, error) {
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return -1, err
	}
	st, err := config.CheckFile(fd, unix.S_IFREG)
	if err == nil && (st.Mode&0777 != 0600 || st.Nlink != 1) {
		err = fmt.Errorf("unsafe daemon lock")
	}
	if err == nil {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// Caller holds the corresponding daemon lock in a protected directory.
func listenDaemon(path string, mode uint32) (int, error) {
	var st unix.Stat_t
	err := unix.Lstat(path, &st)
	if err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != 0 {
			return -1, fmt.Errorf("unexpected socket path object")
		}
		if err = unix.Unlink(path); err != nil {
			return -1, err
		}
	} else if err != unix.ENOENT {
		return -1, err
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return -1, err
	}
	if err = unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err == nil {
		err = unix.Chmod(path, mode)
	}
	if err == nil {
		err = unix.Listen(fd, 8)
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func acceptDaemon(fd int) (int, error) {
	c, _, err := unix.Accept4(fd, unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK)
	return c, err
}
