//go:build byway_dualstack_fixture && byway_ipv6_evidence_fixture

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dkartachov/byway/testdata/guest/launchv4"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func dsLaunchV4Run(t *testing.T, cg string, publish6 func(), verify func(bool), orderly, republish func(), index uint32, contain func() error, uncertain *bool) {
	must := func(err error) {
		t.Helper()
		if errors.Is(err, launchv4.ErrUncertain) {
			*uncertain = true
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	uid, err := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
	must(err)
	gid, err := strconv.ParseUint(os.Getenv("SUDO_GID"), 10, 32)
	must(err)
	v6 := false
	var pending func()
	samples := 0
	hooks := &launchv4.FixtureChecks{}
	cfg := launchv4.Config{UID: uint32(uid), GID: uint32(gid), Group: cg, Fixture: hooks,
		Verify: func(string) (bool, bool, error) {
			samples++
			if samples == 2 && pending != nil {
				pending()
			}
			verify(v6)
			return true, v6, nil
		}}
	s, err := launchv4.Open(cfg)
	must(err)
	defer func() {
		// Defer ordering matters: close admission before waiting for
		// released work; contain (routing withdrawal) runs after this.
		if s != nil {
			must(errors.Join(s.CloseAdmission(), s.Drain(), s.Close(), dsLaunchV4GroupsDrained(cg)))
		}
	}()
	runAs := func(user, group string, args ...string) *exec.Cmd {
		cmd := exec.Command("/usr/bin/setpriv", append([]string{"--reuid", user, "--regid", group,
			"--clear-groups", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all",
			"--no-new-privs", "--"}, args...)...)
		cmd.Env = []string{}
		return cmd
	}
	turn := func(want string) {
		samples = 0
		msg, err := s.Turn(3 * time.Second)
		must(err)
		if !strings.Contains(msg, want) {
			t.Fatalf("launch result %q lacks %q", msg, want)
		}
		t.Logf("V4 event=turn %s", msg)
	}
	client := func(user, group, want string, status int, args ...string) {
		cmd := runAs(user, group, append([]string{"/mnt/v4-launch"}, args...)...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		var stderr bytes.Buffer
		if status == 3 {
			cmd.Stderr = &stderr
		}
		must(cmd.Start())
		turn(want)
		err := cmd.Wait()
		var exit *exec.ExitError
		if status == 0 {
			must(err)
		} else if !errors.As(err, &exit) || exit.ExitCode() != status {
			t.Fatalf("client status %v, want %d", err, status)
		}
		if status == 3 {
			if !strings.HasPrefix(stderr.String(), "launch outcome unknown:") {
				t.Fatal("lost reply was not indeterminate")
			}
			fmt.Print(stderr.String())
		}
	}
	user, group := strconv.FormatUint(uid, 10), strconv.FormatUint(gid, 10)
	client(user, group, "status direct4=true direct6=false", 0, "status")
	client(user, group, "refused=ipv6-unready", 1, "direct-probe")
	client(user, group, "refused=unknown-target", 1, "not-configured")
	other := "65534"
	if other == user {
		other = "65533"
	}
	client(other, group, "refused=account", 1, "direct-probe")
	publish6()
	v6 = true
	client(user, group, "status direct4=true direct6=true", 0, "status")
	raw := func(code string) *exec.Cmd {
		cmd := runAs(user, group, "/usr/bin/python3", "-I", "-S", "-c",
			`import socket, os, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.settimeout(3)
s.connect("/run/byway-v4/launch")
`+code)
		cmd.SysProcAttr = &syscall.SysProcAttr{}
		cmd.Stderr = os.Stderr
		return cmd
	}
	for _, row := range [][2]string{
		{"s.send(b'v0 direct-probe'); assert b'refused=malformed' in s.recv(512)", "refused=malformed"},
		{"s.send(b'x'*65); assert b'refused=malformed' in s.recv(512)", "refused=malformed"},
		{`import array
fd = os.open("/dev/null", os.O_RDONLY)
s.sendmsg([b"v1 direct-probe"], [(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",[fd]))])
os.close(fd)
assert b"refused=malformed" in s.recv(512)`, "refused=malformed"},
		{"assert b'refused=request-timeout' in s.recv(512)", "refused=request-timeout"},
	} {
		cmd := raw(row[0])
		must(cmd.Start())
		turn(row[1])
		must(cmd.Wait())
	}
	pending = func() { time.Sleep(850 * time.Millisecond) }
	client(user, group, "refused=deadline", 1, "direct-probe")
	pending = nil
	hooks.WrongPlacement = true
	client(user, group, "refused=placement-mismatch", 1, "direct-probe")
	hooks.WrongPlacement = false
	must(dsLaunchV4GroupsDrained(cg))
	hooks.LatePermit = true
	client(user, group, "refused=late-permit-expired", 1, "direct-probe")
	hooks.LatePermit = false
	must(dsLaunchV4GroupsDrained(cg))
	t.Log("V4 event=late_permit native_exit=124 groups=empty")
	for _, exit := range []bool{false, true} {
		cmd := raw(`s.send(b"v1 direct-probe")
assert sys.stdin.readline() == "close\n"
s.close()
print("closed",flush=True)
sys.stdin.readline()`)
		in, err := cmd.StdinPipe()
		must(err)
		out, err := cmd.StdoutPipe()
		must(err)
		fd := -1
		cmd.SysProcAttr.PidFD = &fd
		must(cmd.Start())
		if fd < 0 {
			t.Fatal("no exact requester child handle")
		}
		pending = func() {
			if exit {
				must(unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0))
				must(dsStopWaitPeerExit(fd))
				return
			}
			_, err := fmt.Fprintln(in, "close")
			must(err)
			ack, err := bufio.NewReader(out).ReadString('\n')
			must(err)
			if ack != "closed\n" {
				t.Fatal("unexpected disconnect ack")
			}
		}
		want := "refused=disconnected-or-extra-frame"
		if exit {
			want = "refused=peer-exit"
		}
		turn(want)
		pending = nil
		must(in.Close())
		err = cmd.Wait()
		must(unix.Close(fd))
		if !exit {
			must(err)
		} else if err == nil {
			t.Fatal("expected terminated requester")
		}
	}
	must(runAs(user, group, "/mnt/direct-probe").Run())
	t.Log("V4 event=ordinary_done")
	hooks.Held = func(pid, fd int, groupPath string) error {
		if err := dsLaunchV4Held(pid, fd, groupPath, user, group); err != nil {
			return err
		}
		t.Logf("V4 event=held policy=%s pidfd=clone credentials=verified", strings.TrimPrefix(groupPath, cg+"/"))
		return nil
	}
	client(user, group, "released=direct-probe", 0, "--timing", "direct-probe")
	turn("released=host-probe")
	must(s.Drain()) // identify the next host matrix as the lost-reply release
	hooks.Held = nil
	hooks.DropReply = true
	client(user, group, "released=host-probe", 3, "host-probe")
	must(s.CloseAdmission())
	must(s.Drain())
	must(dsLaunchV4GroupsDrained(cg))
	must(s.Close())
	s = nil
	t.Log("V4 event=drained lost_reply=unknown committed_workloads=exited_zero")
	work, err := dsLossWork()
	must(err)
	orderly()
	must(dsLossWrite(work, "launch_orderly", true))
	waitUntil := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(work + "/launch_orderly_ack"); err == nil {
			break
		} else if !os.IsNotExist(err) {
			must(err)
		}
		if time.Now().After(waitUntil) {
			t.Fatal("independent orderly readback not acknowledged")
		}
		time.Sleep(10 * time.Millisecond)
	}
	republish()
	*uncertain = true
	must(dsLaunchV4DaemonDeath(user, group))
	*uncertain = false
	t.Log("V4 event=daemon_death_pending gate=closed host=empty")
	cfg.Fixture = &launchv4.FixtureChecks{Held: func(pid, fd int, groupPath string) error {
		if err := dsLaunchV4Held(pid, fd, groupPath, user, group); err != nil {
			return err
		}
		// The root wrapper waits for the observer's armed record, then
		// emits the netlink stimulus independently. The launch turn
		// remains at its private gate until the observer returns.
		result := make(chan error, 1)
		go func() { result <- dsLaunchV4ObserveFault(t, work, index, s.CloseAdmission) }()
		return <-result
	}}
	s, err = launchv4.Open(cfg)
	must(err)
	client(user, group, "refused=admission-closed", 1, "direct-probe")
	var closed *exec.ExitError
	if err := runAs(user, group, "/mnt/v4-launch", "direct-probe").Run(); !errors.As(err, &closed) || closed.ExitCode() != 3 {
		t.Fatalf("fault admission not independently closed to client: %v", err)
	}
	t.Log("V4 event=fault_admission closed_client_exit=3")
	must(s.Drain())
	must(dsLaunchV4GroupsDrained(cg))
	must(s.Close())
	s = nil
	must(contain())
	must(dsLossWrite(work, "contained", true))
}

func dsLaunchV4ObserveFault(t *testing.T, work string, index uint32, closeAdmission func() error) error {
	fd, err := dsNotifyOpen()
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := dsLossWrite(work, "launch_fault_armed", true); err != nil {
		return err
	}
	gate := &dsRoamGate{}
	var closeErr error
	dispatch := dsRuntimeDispatch{gate: gate, contain: func() error {
		closeErr = closeAdmission()
		return closeErr
	}}
	issued := false
	sealed, err := dispatch.turn(false, func() (time.Time, bool, error) {
		_, err := dsNotifyReceiveSized(fd, index, true, 1, 400*time.Millisecond)
		if errors.Is(err, dsNotifyObservationGap) {
			t.Log("V4 event=runtime_fault source=kernel flags=MSG_TRUNC observer=classified")
		}
		return time.Now(), true, err
	}, func(bool) error {
		issued = true
		return errors.New("unexpected permit during observation gap test")
	}, func() {})
	if !sealed || !dispatch.sealed || !gate.closed || issued || closeErr != nil || !errors.Is(err, dsNotifyObservationGap) {
		return fmt.Errorf("runtime observer did not close admission on a classified receive gap: %v", err)
	}
	t.Log("V4 event=runtime_latched source=observer admission=closed")
	return nil
}

// Supplement the stub's own checks with a controller-side kernel readback
// while the clone handle still identifies the unreaped child.
func dsLaunchV4Held(pid, fd int, group, user, gid string) error {
	if pid <= 1 {
		return errors.New("invalid daemon child")
	}
	live := func() bool {
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
		return err == nil && n == 0
	}
	if !live() {
		return errors.New("held child not live")
	}
	link, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil || !strings.Contains(string(link), fmt.Sprintf("\nPid:\t%d\n", pid)) {
		return errors.New("pidfd did not identify daemon child")
	}
	stem := fmt.Sprintf("/proc/%d", pid)
	member, err := os.ReadFile(stem + "/cgroup")
	if err != nil || string(member) != "0::"+strings.TrimPrefix(group, "/sys/fs/cgroup")+"\n" {
		return errors.New("held child cgroup differs")
	}
	status, err := os.ReadFile(stem + "/status")
	if err != nil {
		return err
	}
	want := map[string]string{
		"Uid:": strings.TrimSpace(strings.Repeat(user+" ", 4)), "Gid:": strings.TrimSpace(strings.Repeat(gid+" ", 4)),
		"PPid:": strconv.Itoa(os.Getpid()), "Groups:": "", "NoNewPrivs:": "1", "TracerPid:": "0",
		"CapInh:": "0000000000000000", "CapPrm:": "0000000000000000", "CapEff:": "0000000000000000",
		"CapBnd:": "0000000000000000", "CapAmb:": "0000000000000000",
	}
	for _, line := range strings.Split(string(status), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 {
			if value, ok := want[fields[0]]; ok && strings.Join(fields[1:], " ") == value {
				delete(want, fields[0])
			}
		}
	}
	if len(want) != 0 || !live() {
		return errors.New("held child credential/liveness mismatch")
	}
	return nil
}

// Run a separate daemon incarnation while the parent still owns the
// backend. SIGKILL tests the real pending gate, not a simulated callback
// error. The parent never signals a numeric PID or removes unknown state.
func dsLaunchV4DaemonDeath(user, group string) error {
	fd := -1
	daemon := exec.Command("/mnt/dual.test", "-test.run", "^TestDualStackLaunchV4CrashChild$", "-test.timeout=5s")
	daemon.Env = append(os.Environ(), "BYWAY_LAUNCH_V4_CRASH_CHILD=yes")
	daemon.SysProcAttr = &syscall.SysProcAttr{PidFD: &fd}
	input, err := daemon.StdinPipe()
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := daemon.StdoutPipe()
	if err != nil {
		return err
	}
	daemon.Stderr = os.Stderr
	if err := daemon.Start(); err != nil {
		return err
	}
	waited := false
	defer func() {
		if fd >= 0 {
			if !waited {
				_ = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
			}
			unix.Close(fd)
		}
		if !waited {
			_ = daemon.Wait()
		}
	}()
	if fd < 0 {
		return errors.New("no clone-created daemon pidfd")
	}
	out := bufio.NewReader(output)
	readMarker := func(want string) error {
		got, err := out.ReadString('\n')
		if got != want+"\n" || err != nil {
			return fmt.Errorf("daemon marker %q, want %q: %v", got, want, err)
		}
		return nil
	}
	if err := readMarker("V4_DAEMON_READY"); err != nil {
		return err
	}
	socket, err := os.Lstat(launchv4.Socket)
	if err != nil || socket.Mode()&os.ModeSocket == 0 {
		return errors.New("no owned crash-test socket")
	}
	dir, err := os.Lstat(launchv4.Dir)
	if err != nil || !dir.IsDir() {
		return errors.New("no owned crash-test directory")
	}
	client := exec.Command("/usr/bin/setpriv", "--reuid", user, "--regid", group, "--clear-groups",
		"--no-new-privs", "--", "/mnt/v4-launch", "host-probe")
	client.Env = []string{}
	if err := client.Start(); err != nil {
		return err
	}
	defer func() {
		if client.ProcessState == nil {
			_ = client.Wait()
		}
	}()
	if err := readMarker("V4_DAEMON_PENDING"); err != nil {
		return err
	}
	cg := os.Getenv("BYWAY_DUALSTACK_GROUP")
	data, err := os.ReadFile(cg + "/host/cgroup.procs")
	if err != nil || len(strings.Fields(string(data))) != 1 {
		return errors.New("pending host task not parked")
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil {
		return err
	}
	err = daemon.Wait()
	waited = true
	var gone *exec.ExitError
	if !errors.As(err, &gone) || gone.Sys().(syscall.WaitStatus).Signal() != unix.SIGKILL {
		return fmt.Errorf("daemon death: %v", err)
	}
	var unknown *exec.ExitError
	if err := client.Wait(); !errors.As(err, &unknown) || unknown.ExitCode() != 3 {
		return fmt.Errorf("client death outcome: %v", err)
	}
	limit := time.Now().Add(time.Second)
	for {
		data, err := os.ReadFile(cg + "/host/cgroup.procs")
		if err != nil {
			return err
		}
		if len(data) == 0 {
			break
		}
		if time.Now().After(limit) {
			return errors.New("pending host task did not leave on daemon death")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for path, old := range map[string]os.FileInfo{launchv4.Dir: dir, launchv4.Socket: socket} {
		now, err := os.Lstat(path)
		if err != nil || !os.SameFile(old, now) {
			return errors.New("crash-test socket anchor changed")
		}
	}
	if err := os.Remove(launchv4.Socket); err != nil {
		return err
	}
	return os.Remove(launchv4.Dir)
}

func TestDualStackLaunchV4CrashChild(t *testing.T) {
	if os.Getenv("BYWAY_LAUNCH_V4_CRASH_CHILD") != "yes" {
		t.Skip("disposable guest crash child only")
	}
	if os.Args[0] != "/mnt/dual.test" || os.Geteuid() != 0 ||
		os.Getenv("BYWAY_IPV6_LAB") != "disposable-qemu" || os.Getenv("BYWAY_DUALSTACK_PHASE") != "launch-v4" {
		t.Fatal("crash subprocess requires guarded guest")
	}
	cg := os.Getenv("BYWAY_DUALSTACK_GROUP")
	member, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || string(member) != "0::"+strings.TrimPrefix(cg, "/sys/fs/cgroup")+"/control\n" {
		t.Fatal("crash subprocess outside fixture control group")
	}
	uid, e1 := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
	gid, e2 := strconv.ParseUint(os.Getenv("SUDO_GID"), 10, 32)
	if err := errors.Join(e1, e2); err != nil {
		t.Fatal(err)
	}
	samples := 0
	s, err := launchv4.Open(launchv4.Config{UID: uint32(uid), GID: uint32(gid), Group: cg,
		Verify: func(policy string) (bool, bool, error) {
			if policy != "host" {
				return false, false, errors.New("only host used by crash test")
			}
			if err := dsLaunchV4HostRoutes(); err != nil {
				return false, false, err
			}
			samples++
			if samples == 2 {
				fmt.Println("V4_DAEMON_PENDING")
				var b [1]byte
				_, _ = os.Stdin.Read(b[:]) // root parent kills before replying
				return false, false, errors.New("crash test interrupted")
			}
			return true, true, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	fmt.Println("V4_DAEMON_READY")
	if _, err := s.Turn(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	t.Fatal("crash-test daemon survived pending checkpoint")
}

func dsLaunchV4HostRoutes() error {
	for _, row := range [][2]string{{"192.0.2.99", "198.51.100.2"}, {"2001:db8:99::1", "2001:db8:20::2"}} {
		routes, err := netlink.RouteGet(net.ParseIP(row[0]))
		if err != nil || len(routes) != 1 || routes[0].Src.String() != row[1] {
			return fmt.Errorf("crash-test host path not verified: %v", err)
		}
	}
	return nil
}

func dsStopWaitPeerExit(fd int) error {
	_, err := dsLossWaitExit(fd, 200*time.Millisecond)
	return err
}

func dsLaunchV4GroupsDrained(cg string) error {
	limit := time.Now().Add(time.Second)
	for {
		empty := true
		for _, name := range []string{"direct", "host"} {
			data, err := os.ReadFile(cg + "/" + name + "/cgroup.events")
			if err != nil {
				return errors.Join(err, launchv4.ErrUncertain)
			}
			if !strings.HasPrefix(string(data), "populated 0\n") {
				empty = false
			}
		}
		if empty {
			return nil
		}
		if time.Now().After(limit) {
			return launchv4.ErrUncertain
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Runs as an independent wrapper child outside all fixture placement.
func dsLaunchV4Diagnostic(cg, namespace, member string) error {
	work, err := dsLossWork()
	if err != nil {
		return err
	}
	if dsLossPID("LOSS_WRAPPER") != os.Getppid() ||
		strings.HasPrefix(member, "0::"+strings.TrimPrefix(cg, "/sys/fs/cgroup")) {
		return errors.New("v4 verifier not independent of placement")
	}
	snapshot, err := dsLossSnapshot(cg, namespace)
	if err != nil {
		return err
	}
	if err := dsLossPolicy(cg, ""); err != nil {
		return err
	}
	action := os.Getenv("BYWAY_DUALSTACK_LOSS_ACTION")
	groups := []string{"direct", "host"}
	if action != "launch_orderly" {
		groups = append(groups, "control")
	}
	for _, name := range groups {
		data, err := os.ReadFile(cg + "/" + name + "/cgroup.procs")
		if err != nil || len(data) != 0 {
			return fmt.Errorf("v4 verifier: %s not independently empty: %v", name, err)
		}
	}
	switch action {
	case "baseline":
		return dsLossWrite(work, "baseline", snapshot)
	case "after", "launch_orderly":
		var prior dsLossBaseline
		if err := dsLossRead(work, "baseline", &prior); err != nil {
			return err
		}
		if prior != snapshot {
			return errors.New("v4 verifier: foreign state changed")
		}
		if _, err := os.Lstat(launchv4.Socket); !os.IsNotExist(err) {
			return errors.New("v4 admission socket still present")
		}
		if action == "launch_orderly" {
			fmt.Println("V4 event=independent_orderly workload_groups=empty policy=absent foreign=unchanged")
		} else {
			fmt.Println("V4 event=independent_fault groups=empty policy=absent foreign=unchanged")
		}
		return nil
	default:
		return errors.New("v4 verifier: unknown action")
	}
}
