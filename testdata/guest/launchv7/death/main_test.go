package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestControlTransferAndExactExit(t *testing.T) {
	// Host-safe unit test: ordinary helper process; no ISO, cgroup, root
	// operations, listener or launch contract execution.
	gate, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(gate[0])
	defer unix.Close(gate[1])
	cmd := exec.Command("/bin/sh", "-c", "read token")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	child, err := start(cmd, &syscall.SysProcAttr{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = in.Close()
		if err := child.cleanup(); err != nil {
			t.Error(err)
		}
	}()
	if child.fd < 0 {
		t.Fatal("unit test needs clone-created pidfd")
	}
	message := fmt.Sprintf("%d 123", cmd.Process.Pid)
	if err := unix.Sendmsg(gate[1], []byte(message), unix.UnixRights(child.fd), nil, 0); err != nil {
		t.Fatal(err)
	}
	got, fd, err := receive(gate[0])
	if err != nil || fd < 0 || got != message {
		t.Fatalf("got %q, %d, %v", got, fd, err)
	}
	defer unix.Close(fd)
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("transferred handle not close-on-exec")
	}
	info, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil || !strings.Contains(string(info), fmt.Sprintf("\nPid:\t%d\n", cmd.Process.Pid)) {
		t.Fatal("transferred handle not tied to helper")
	}
	if gone, err := poll(fd, 0); err != nil || gone {
		t.Fatal("helper not observed live")
	}
	if err := waitable(fd); err == nil {
		t.Fatal("live helper reported waitable exit")
	}
	if _, err := in.Write([]byte("finish\n")); err != nil {
		t.Fatal(err)
	}
	if gone, err := poll(fd, 1500); err != nil || !gone {
		t.Fatal("helper exit not observable via transferred handle")
	}
	if err := waitable(fd); err != nil {
		t.Fatal(err)
	}
	status, err := child.wait()
	if err != nil || !status.Exited() || status.ExitStatus() != 0 {
		t.Fatalf("unexpected helper exit: %v %v", status, err)
	}
	if err := unix.Sendmsg(gate[1], []byte("extra"), unix.UnixRights(fd, fd, fd), nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, fd, err := receive(gate[0]); fd != -1 || err == nil {
		t.Fatal("extra descriptor record accepted")
	}
}
