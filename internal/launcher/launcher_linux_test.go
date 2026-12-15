package launcher

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestArgs(t *testing.T) {
	args := []string{"", "; echo hi", "--detach", "--status-fd", "1"}
	got, err := parseArgs(append([]string{"--status-fd", "9", "--detach", "echo"}, args...))
	if err != nil || !reflect.DeepEqual(got, invocation{true, 9, "echo", args}) {
		t.Fatalf("parseArgs = %+v, %v", got, err)
	}
	for _, args := range [][]string{
		nil, {""}, {"--"}, {"--detach", "--detach", "echo"},
		{"--status-fd"}, {"--status-fd", "2", "echo"}, {"--status-fd", "2147483648", "echo"},
		{"--status-fd", "3", "--status-fd", "4", "echo"}, {"--unknown", "echo"},
	} {
		if _, err := parseArgs(args); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
}

func TestStatus(t *testing.T) {
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[1])
	closed := false
	defer func() {
		if !closed {
			unix.Close(pipe[0])
		}
	}()
	if err := inheritedStatus(pipe[1]); err == nil {
		t.Fatal("accepted a CLOEXEC descriptor")
	}
	for _, fd := range pipe {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := inheritedStatus(pipe[0]); err == nil {
		t.Fatal("accepted the read end")
	}
	if err := inheritedStatus(pipe[1]); err != nil {
		t.Fatal(err)
	}
	if err := reportHost(pipe[1]); err != nil {
		t.Fatal(err)
	}
	var b [64]byte
	n, err := unix.Read(pipe[0], b[:])
	if err != nil || string(b[:n]) != "byway: policy host\n" {
		t.Fatalf("status: %d bytes, %v", n, err)
	}
	unix.Close(pipe[0])
	closed = true
	if err := reportHost(pipe[1]); !errors.Is(err, unix.EPIPE) {
		t.Fatalf("broken pipe: %v", err)
	}
}

func TestGuestIPCFraming(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFDs(pair[:])
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	arg := []byte{0xff, ' ', '\n', '$'}
	p := packet{Kind: "launch", App: "a", Args: [][]byte{nil, arg}}
	if err = sendPacket(pair[0], p, int(f.Fd())); err != nil {
		t.Fatal(err)
	}
	got, fds, err := expectPacket(pair[1], "launch", 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFDs(fds)
	if len(got.Args) != 2 || len(got.Args[0]) != 0 || !bytes.Equal(got.Args[1], arg) {
		t.Fatalf("argv changed: %q", got.Args)
	}
	flags, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("received an inheritable descriptor")
	}
	for _, malformed := range []struct {
		data []byte
		nfd  int
	}{
		{[]byte(`{"Kind":"ack"}`), 1},
		{[]byte(`{"Kind":"ack"} {"Kind":"go"}`), 0},
		{[]byte(`{"Kind":"ack","unknown":true}`), 0},
		{bytes.Repeat([]byte{'x'}, packetLimit+1), 0},
		{[]byte(`{"Kind":"ack"}`), 8},
	} {
		var oob []byte
		if malformed.nfd != 0 {
			toPass := make([]int, malformed.nfd)
			for i := range toPass {
				toPass[i] = int(f.Fd())
			}
			oob = unix.UnixRights(toPass...)
		}
		if _, err := unix.SendmsgN(pair[0], malformed.data, oob, nil, unix.MSG_NOSIGNAL); err != nil {
			t.Fatal(err)
		}
		if _, rights, err := recvPacket(pair[1], 0, time.Second); err == nil || len(rights) != 0 {
			t.Fatalf("malformed packet accepted or descriptors leaked: %v %v", rights, err)
		}
	}
	if !pendingConnection(pair[1]) {
		t.Fatal("healthy idle connection rejected")
	}
	if err = unix.Shutdown(pair[0], unix.SHUT_WR); err != nil {
		t.Fatal(err)
	}
	if pendingConnection(pair[1]) {
		t.Fatal("EOF not detected")
	}
}

func TestGuestRejectsStreamMismatches(t *testing.T) {
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer closeFDs(pipe[:])
	if err := validateStreams([]int{pipe[0], pipe[1], pipe[1]}); err != nil {
		t.Fatal(err)
	}
	if err := validateStreams([]int{pipe[1], pipe[0], pipe[1]}); err == nil {
		t.Fatal("reversed pipe modes accepted")
	}
	fd, err := unix.Open(".", unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err = validateStreams([]int{fd, pipe[1], pipe[1]}); err == nil {
		t.Fatal("directory accepted as stream")
	}
}

func TestGuestClassifierInstructionBounds(t *testing.T) {
	prog := markInstructions(17)
	if unsafe.Sizeof(prog[0]) != 8 || int(prog[9].imm) != 17 || prog[9].regs != 0x11 || prog[10] != (bpfInstruction{}) {
		t.Fatal("classifier map relocation encoding changed")
	}
	for _, i := range []int{3, 5, 12} {
		j := i + 1 + int(prog[i].off)
		if j != 15 || prog[j].op != 0xb7 || prog[j].imm != 1 || prog[j+1].op != 0x95 {
			t.Fatal("skip branch no longer permits without assigning mark")
		}
	}
}

func TestGuestExecHandshake(t *testing.T) {
	for _, tt := range []struct {
		b  []byte
		ok bool
	}{
		{nil, false},
		{[]byte{1}, true},
		{[]byte("\x01permission denied"), false},
	} {
		var fds [2]int
		if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
			t.Fatal(err)
		}
		if len(tt.b) != 0 {
			if _, err := unix.Write(fds[1], tt.b); err != nil {
				t.Fatal(err)
			}
		}
		unix.Close(fds[1])
		err := confirmExec(fds[0])
		unix.Close(fds[0])
		if (err == nil) != tt.ok {
			t.Fatalf("%q: exec confirmation %v", tt.b, err)
		}
	}
}

func TestChildCgroupParsing(t *testing.T) {
	for _, tt := range []struct {
		name string
		data string
		ok   bool
	}{
		{"single unified", "0::/byway-guest\n", true},
		{"hybrid legacy after unified", "0::/byway-guest\n1:name=systemd:/user.slice\n", true},
		{"hybrid legacy before unified", "12:cpu,cpuacct:/guest:slot\n1:name=systemd:/user.slice\n0::/byway-guest\n", true},
		{"named and controller hierarchies", "5:memory:/x\n4:name=systemd:/y\n0::/byway-guest\n", true},
		{"wrong unified path", "0::/byway-other\n", false},
		{"unified subpath", "0::/byway-guest/sub\n", false},
		{"empty unified path", "0::\n", false},
		{"duplicate unified", "0::/byway-guest\n0::/byway-guest\n", false},
		{"missing unified", "1:name=systemd:/user.slice\n", false},
		{"legacy only duplicate missing unified", "1:cpu:/\n2:memory:/\n", false},
		{"too few fields", "0:/byway-guest\n", false},
		{"too many field separators", "0:::/byway-guest\n", false},
		{"empty line", "0::/byway-guest\n\n", false},
		{"leading empty line", "\n0::/byway-guest\n", false},
		{"missing final newline", "0::/byway-guest", false},
		{"empty input", "", false},
		{"carriage return", "0::/byway-guest\r\n", false},
		{"leading zero hierarchy", "00::/byway-guest\n", false},
		{"signed hierarchy", "+0::/byway-guest\n", false},
		{"negative hierarchy", "-1:cpu:/x\n0::/byway-guest\n", false},
		{"nondecimal hierarchy", "abc:cpu:/x\n0::/byway-guest\n", false},
		{"space in hierarchy", " 1:cpu:/x\n0::/byway-guest\n", false},
		{"overflow hierarchy", "18446744073709551616:cpu:/x\n0::/byway-guest\n", false},
		{"relative unified path", "0::byway-guest\n", false},
		{"relative legacy path", "1:cpu:relative\n0::/byway-guest\n", false},
		{"empty legacy path", "1:cpu:\n0::/byway-guest\n", false},
		{"nul in path", "0::/byway-guest\x00\n", false},
		{"newline in legacy path", "1:cpu:/a\nb\n0::/byway-guest\n", false},
		{"tab in controllers", "1:cpu\t:/\n0::/byway-guest\n", false},
		{"space in controllers", "1:cpu, memory:/\n0::/byway-guest\n", false},
		{"non-ASCII path", "0::/byway-guést\n", false},
		{"delete byte", "0::/byway-guest\x7f\n", false},
		{"controllers on unified", "0:memory:/byway-guest\n", false},
		{"empty legacy controllers", "1::/\n0::/byway-guest\n", false},
	} {
		if got := validChildCgroup([]byte(tt.data)); got != tt.ok {
			t.Errorf("%s: validChildCgroup(%q) = %v, want %v", tt.name, tt.data, got, tt.ok)
		}
	}
}
