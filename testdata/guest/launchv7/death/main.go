// Linux amd64, standalone offline guest fixture; not a production client.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"github.com/dkartachov/byway/testdata/guest/launchv7"
	"golang.org/x/sys/unix"
)

const (
	self   = "/mnt/v7-death"
	groups = "/sys/fs/cgroup/byway-dualstack.death."
	prefix = "V7_DEATH event="
)

func main() {
	var err error
	switch {
	case len(os.Args) == 1 && os.Args[0] == self:
		err = supervise()
	case len(os.Args) == 3 && os.Args[0] == self && os.Args[1] == "controller" &&
		strings.HasPrefix(os.Args[2], groups) && !strings.Contains(os.Args[2][len(groups):], "/"):
		err = controller(os.Args[2])
	default:
		err = errors.New("fixed ISO entry point required")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err, "; discard overlay without retry")
		os.Exit(1)
	}
	fmt.Println(prefix + "cleanup groups=removed admission=absent tasks=reaped")
}

func controller(group string) error {
	const control = 3
	unix.CloseOnExec(control)
	// The phase never reaches the backend check or sends C. A future
	// accidental return from the pending hook must still deny admission.
	s, err := launchv7.Open(group, func() (bool, bool, error) {
		return false, false, errors.New("death fixture cannot authorize release")
	})
	if err != nil {
		return err
	}
	defer s.Close()
	if err := unix.Send(control, []byte("ready"), unix.MSG_NOSIGNAL); err != nil {
		return err
	}
	msg, _, err := s.Turn(context.Background(), launchv7.Fixture{
		BeforeFinal: func(pid, fd int, deadline int64) {
			// Only the controller owns the server end of the gate. Send
			// its child's stable handle, not the gate, to the supervisor.
			_ = unix.Sendmsg(control, []byte(fmt.Sprintf("%d %d", pid, deadline)),
				unix.UnixRights(fd), nil, unix.MSG_NOSIGNAL)
			var b [1]byte
			_, _ = unix.Read(control, b[:]) // supervisor sends nothing
			os.Exit(1)                      // even rollback never returns to Turn
		},
	})
	return fmt.Errorf("controller did not park in pending hook: %s (%v)", msg, err)
}

func poll(fd int, ms int) (bool, error) {
	for {
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(p, ms)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return false, err
		}
		if p[0].Revents&(unix.POLLIN|unix.POLLHUP) == 0 || p[0].Revents&unix.POLLNVAL != 0 {
			return false, errors.New("invalid lifecycle observation")
		}
		return true, nil
	}
}

func receive(fd int) (string, int, error) {
	if ready, err := poll(fd, 2000); err != nil || !ready {
		return "", -1, fmt.Errorf("controller control timeout/error: %v", err)
	}
	var data [64]byte
	oob := make([]byte, unix.CmsgSpace(4))
	n, nn, flags, _, err := unix.Recvmsg(fd, data[:], oob, unix.MSG_DONTWAIT|unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return "", -1, err
	}
	handle := -1
	controls, err := unix.ParseSocketControlMessage(oob[:nn])
	for _, c := range controls {
		rights, e := unix.ParseUnixRights(&c)
		if e != nil {
			err = e
		}
		for _, r := range rights {
			if handle >= 0 {
				unix.Close(r)
				err = errors.New("extra handle")
			} else {
				handle = r
			}
		}
	}
	if err != nil || n == 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		if handle >= 0 {
			unix.Close(handle)
		}
		return "", -1, errors.New("incomplete controller observation")
	}
	return string(data[:n]), handle, nil
}

type task struct {
	cmd *exec.Cmd
	fd  int
}

func start(cmd *exec.Cmd, attr *syscall.SysProcAttr) (*task, error) {
	t := &task{cmd: cmd, fd: -1}
	attr.PidFD = &t.fd
	cmd.SysProcAttr = attr
	cmd.Env = []string{}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return t, nil
}

func (t *task) kill() error {
	if t.fd < 0 {
		return errors.New("exact task handle unavailable")
	}
	err := unix.PidfdSendSignal(t.fd, unix.SIGKILL, nil, 0)
	if err == unix.ESRCH {
		return nil
	}
	return err
}

func (t *task) wait() (syscall.WaitStatus, error) {
	if ready, err := poll(t.fd, 1500); err != nil || !ready {
		return 0, fmt.Errorf("owned task not observed exiting: %v", err)
	}
	err := t.cmd.Wait()
	if t.cmd.ProcessState == nil {
		return 0, fmt.Errorf("owned task not reaped: %v", err)
	}
	return t.cmd.ProcessState.Sys().(syscall.WaitStatus), nil
}

func (t *task) cleanup() error {
	defer unix.Close(t.fd)
	if t.cmd.ProcessState != nil {
		return nil
	}
	k := t.kill()
	_, w := t.wait()
	return errors.Join(k, w)
}

func pending(record string, fd, daemon int, direct string) (int, int64, error) {
	fields := strings.Fields(record)
	if len(fields) != 2 || fd < 0 {
		return 0, 0, errors.New("missing exact pending handle")
	}
	pid, p := strconv.Atoi(fields[0])
	deadline, d := strconv.ParseInt(fields[1], 10, 64)
	if p != nil || d != nil || pid <= 1 || pid == daemon {
		return 0, 0, errors.New("bad pending identity")
	}
	// Bind the proc observations to the transferred child, while it is
	// unreaped (the controller is parked, and we are the subreaper).
	info, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil || !strings.Contains(string(info), fmt.Sprintf("\nPid:\t%d\n", pid)) {
		return 0, 0, errors.New("pidfd/proc identity mismatch")
	}
	proc := fmt.Sprintf("/proc/%d", pid)
	st, se := os.Stat(proc + "/exe")
	stub, ie := os.Stat("/mnt/v7-stub")
	status, pe := os.ReadFile(proc + "/status")
	members, me := os.ReadFile(direct + "/cgroup.procs")
	if se != nil || ie != nil || pe != nil || me != nil || !os.SameFile(st, stub) ||
		string(members) != fmt.Sprintf("%d\n", pid) ||
		!strings.Contains(string(status), fmt.Sprintf("\nPPid:\t%d\n", daemon)) ||
		!strings.Contains(string(status), "\nUid:\t0\t0\t0\t0\n") {
		return pid, deadline, errors.New("exact child is not the privileged placed stub")
	}
	if gone, err := poll(fd, 0); err != nil || gone {
		return pid, deadline, errors.New("child not alive at pending checkpoint")
	}
	return pid, deadline, nil
}

// Only called with the clone-created handle passed by the controller and
// the corresponding PID from the same trusted record. The exiting child is
// adopted by this subreaper; no other waiter can reap or recycle that PID.
func reapChild(fd, pid int) (syscall.WaitStatus, error) {
	if pid <= 1 {
		return 0, errors.New("child identity uncertain")
	}
	if ready, err := poll(fd, 1500); err != nil || !ready {
		return 0, fmt.Errorf("pending child did not exit: %v", err)
	}
	if err := waitable(fd); err != nil {
		return 0, err
	}
	// Wait4 gets the native wait status only after pidfd wait confirms
	// adoption. WNOWAIT leaves the zombie in place until this exact reap.
	var status unix.WaitStatus
	n, err := unix.Wait4(pid, &status, unix.WNOHANG, nil)
	if err != nil || n != pid {
		return 0, fmt.Errorf("exact child not reaped: %v", err)
	}
	return syscall.WaitStatus(status), nil
}

func waitable(fd int) error {
	var info unix.Siginfo
	if err := unix.Waitid(unix.P_PIDFD, fd, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil); err != nil ||
		info.Signo != int32(unix.SIGCHLD) {
		return fmt.Errorf("exited pidfd is not an owned waitable child: %v", err)
	}
	return nil
}

func removeAdmission(dir, sock os.FileInfo) error {
	for _, anchor := range []struct {
		path string
		old  os.FileInfo
	}{{launchv7.Socket, sock}, {launchv7.Dir, dir}} {
		st, err := os.Lstat(anchor.path)
		if err != nil || anchor.old == nil || !os.SameFile(anchor.old, st) {
			return errors.New("admission ownership uncertain")
		}
		if err := os.Remove(anchor.path); err != nil {
			return err
		}
	}
	return nil
}

func supervise() (result error) {
	if os.Geteuid() != 0 || os.Getenv("BYWAY_V7_DEATH") != "offline-qemu" {
		return errors.New("use the guarded guest wrapper")
	}
	var fs unix.Statfs_t
	if err := unix.Statfs("/proc/self/exe", &fs); err != nil ||
		fs.Type != unix.ISOFS_SUPER_MAGIC || fs.Flags&unix.ST_RDONLY == 0 {
		return errors.New("supervisor must run from read-only ISO")
	}
	if _, err := os.Lstat(launchv7.Dir); !os.IsNotExist(err) {
		return errors.New("admission already exists or could not be checked")
	}
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return err
	}
	group, err := os.MkdirTemp("/sys/fs/cgroup", "byway-dualstack.death.")
	if err != nil {
		return err
	}
	direct := group + "/direct"
	defer func() { result = errors.Join(result, os.Remove(group)) }()
	if err := os.Mkdir(direct, 0755); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Remove(direct)) }()
	gate, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	wire := os.NewFile(uintptr(gate[1]), "control")
	cmd := exec.Command(self, "controller", group)
	cmd.ExtraFiles = []*os.File{wire}
	cmd.Stderr = os.Stderr
	daemon, err := start(cmd, &syscall.SysProcAttr{})
	wire.Close()
	if err != nil {
		unix.Close(gate[0])
		return err
	}
	var client *task
	var dir, sock os.FileInfo
	child, pid := -1, 0
	reaped := false
	defer func() {
		unix.Close(gate[0]) // abort a parked controller even if pidfd is unavailable
		result = errors.Join(result, daemon.cleanup())
		if child >= 0 {
			defer unix.Close(child)
			if pid > 1 && !reaped {
				if _, err := reapChild(child, pid); err != nil {
					k := unix.PidfdSendSignal(child, unix.SIGKILL, nil, 0)
					_, w := reapChild(child, pid)
					result = errors.Join(result, err, k, w)
				}
			}
		}
		if client != nil {
			result = errors.Join(result, client.cleanup())
		}
		if dir != nil && sock != nil {
			result = errors.Join(result, removeAdmission(dir, sock))
		}
		if _, err := os.Lstat(launchv7.Dir); !os.IsNotExist(err) {
			result = errors.Join(result, errors.New("admission not absent"))
		}
	}()
	if daemon.fd < 0 {
		return errors.New("no clone-created controller pidfd")
	}
	record, fd, err := receive(gate[0])
	if fd >= 0 {
		unix.Close(fd)
	}
	if err != nil || record != "ready" || fd >= 0 {
		return errors.New("controller not ready")
	}
	dir, err = os.Lstat(launchv7.Dir)
	if err != nil || !dir.IsDir() {
		dir = nil
		return errors.New("missing owned admission directory")
	}
	sock, err = os.Lstat(launchv7.Socket)
	if err != nil || sock.Mode()&os.ModeSocket == 0 {
		sock = nil
		return errors.New("missing owned admission socket")
	}
	client, err = start(exec.Command("/mnt/v7-launch"), &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: 1000, Gid: 1000},
	})
	if err != nil {
		return err
	}
	record, child, err = receive(gate[0])
	if err != nil {
		return err
	}
	var deadline int64
	pid, deadline, err = pending(record, child, daemon.cmd.Process.Pid, direct)
	if err != nil {
		return err
	}
	if gone, err := poll(daemon.fd, 0); err != nil || gone {
		return errors.New("controller already ended")
	}
	var now unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &now) != nil || now.Nano() >= deadline {
		return errors.New("pending deadline no longer live")
	}
	if err := unix.PidfdSendSignal(daemon.fd, unix.SIGKILL, nil, 0); err != nil {
		return err
	}
	status, err := daemon.wait()
	if err != nil || !status.Signaled() || status.Signal() != unix.SIGKILL {
		return errors.New("exact controller SIGKILL not observed")
	}
	status, err = reapChild(child, pid)
	reaped = err == nil
	if err != nil || !status.Exited() || status.ExitStatus() != 125 ||
		unix.ClockGettime(unix.CLOCK_MONOTONIC, &now) != nil || now.Nano() >= deadline {
		return errors.New("exact child did not exit at the closed permit gate before deadline")
	}
	fmt.Printf("%spending daemon=%d child=%d image=stub uid=0 placement=direct gate=uncommitted\n",
		prefix, daemon.cmd.Process.Pid, pid)
	fmt.Printf("%scontroller_exit daemon=%d signal=SIGKILL\n", prefix, daemon.cmd.Process.Pid)
	fmt.Printf("%schild_exit child=%d status=125 before_deadline=true release=absent exec=absent\n", prefix, pid)
	status, err = client.wait()
	if err != nil || !status.Exited() || status.ExitStatus() != 3 {
		return errors.New("fixed client did not report unknown")
	}
	fmt.Println(prefix + "client_exit status=3 result=unknown fallback=absent")
	for _, path := range []string{group, direct} {
		if b, err := os.ReadFile(path + "/cgroup.procs"); err != nil || len(b) != 0 {
			return errors.New("owned cgroup not empty")
		}
	}
	return nil
}
