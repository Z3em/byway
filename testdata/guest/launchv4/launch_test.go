package launchv4

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestBoundedFramesAndAncillary(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	pipe := [2]int{}
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[0])
	const valid = "v1 direct-probe"
	_, err = unix.SendmsgN(pair[0], []byte(valid), unix.UnixRights(pipe[1]), nil, 0)
	unix.Close(pipe[1])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := receive(pair[1]); err == nil {
		t.Fatal("accepted ancillary data")
	}
	var b [1]byte
	// EOF proves the kernel closed the queued rights instead of leaving
	// another writer in this process's descriptor table.
	if n, err := unix.Read(pipe[0], b[:]); n != 0 || err != nil {
		t.Fatalf("ancillary FD still open: %d %v", n, err)
	}
	if err := send(pair[0], string(make([]byte, 65))); err != nil {
		t.Fatal(err)
	}
	if _, err := receive(pair[1]); err == nil {
		t.Fatal("accepted truncated data")
	}
	if err := send(pair[0], valid); err != nil {
		t.Fatal(err)
	}
	if got, err := receive(pair[1]); got != valid || err != nil {
		t.Fatalf("normal request %q %v", got, err)
	}
}

func TestReceiveReplyAfterServerClose(t *testing.T) {
	const status = "id=1 status direct4=true direct6=false reason=ipv6-unready"
	for _, tt := range []struct {
		name, frame string
		valid       bool
	}{
		{"complete", status, true},
		{"truncated", strings.Repeat("x", 513), false},
		{"missing", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(pair[1])
			if tt.frame != "" {
				err = send(pair[0], tt.frame)
			}
			unix.Close(pair[0])
			if err != nil {
				t.Fatal(err)
			}
			got, err := receiveReply(pair[1])
			if tt.valid && (got != tt.frame || err != nil) || !tt.valid && err == nil {
				t.Fatalf("reply = %q, err = %v", got, err)
			}
		})
	}
}

func TestTurnDeliversStatusAndAccountRefusal(t *testing.T) {
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	for _, tt := range []struct {
		name        string
		uid         uint32
		request     string
		reply       string
		wantBackend bool
	}{
		{"status", uid, "status", "id=1 status direct4=true direct6=false reason=ipv6-unready", true},
		{"wrong-account", uid ^ 1, "direct-probe", "id=1 refused=account", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "socket")
			fd, err := socket()
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
				t.Fatal(err)
			}
			if err := unix.Listen(fd, 1); err != nil {
				t.Fatal(err)
			}
			backend := false
			s := Server{fd: fd, Config: Config{UID: tt.uid, GID: gid, Verify: func(string) (bool, bool, error) {
				backend = true
				return true, false, nil
			}}}
			type response struct {
				got string
				err error
			}
			client := make(chan response, 1)
			go func() {
				got, err := requestAt(path, tt.request)
				client <- response{got, err}
			}()
			got, err := s.Turn(time.Second)
			reply := <-client
			if got == "id=1 refused=peer-pidfd-unavailable" {
				t.Skip("kernel does not support SO_PEERPIDFD")
			}
			if got != tt.reply || err != nil || reply.got != tt.reply || reply.err != nil || backend != tt.wantBackend {
				t.Fatalf("server = %q, %v; client = %q, %v; backend called = %t", got, err, reply.got, reply.err, backend)
			}
		})
	}
}

func TestPeerPIDFDAndMonotonicDeadline(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	peer, err := unix.GetsockoptInt(pair[0], unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	if errors.Is(err, unix.ENOPROTOOPT) {
		t.Skip("kernel does not support SO_PEERPIDFD; guest entry point would refuse")
	}
	if err != nil || peer < 0 {
		t.Fatalf("peer pidfd: %d %v", peer, err)
	}
	defer unix.Close(peer)
	flags, err := unix.FcntlInt(uintptr(peer), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("peer pidfd not CLOEXEC: %d %v", flags, err)
	}
	now, err := mono()
	if err != nil {
		t.Fatal(err)
	}
	if err := poll([]unix.PollFd{watch(peer)}, now+int64(time.Millisecond)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("live peer did not wait to deadline: %v", err)
	}
}
