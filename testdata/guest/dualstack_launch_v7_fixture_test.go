//go:build byway_dualstack_fixture && byway_ipv6_evidence_fixture

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dkartachov/byway/testdata/guest/launchv7"
)

func dsLaunchV7Run(t *testing.T, cg string, publish6 func(), verify func(bool), uncertain *bool, loaderPID func() int) {
	version := dsLaunchVersion()
	event := func(format string, args ...any) { t.Logf(version+" event="+format, args...) }
	must := func(err error) {
		t.Helper()
		if errors.Is(err, launchv7.ErrUncertain) {
			*uncertain = true
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer cancel()
	null, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	must(err)
	defer null.Close()
	runAs := func(ctx context.Context, uid, image string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "/usr/bin/setpriv", "--reuid", uid, "--regid", "1000",
			"--clear-groups", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all",
			"--no-new-privs", "--", image)
		cmd.Dir = "/"
		cmd.Stdin, cmd.Stdout, cmd.Stderr = null, null, null
		cmd.Env = []string{}
		return cmd
	}
	var server *launchv7.Server
	var pending *launchv7.Release
	if dsLaunchV8() {
		// Abort only the owned wrapper; this independent membership read
		// fails closed if any subprocess survives or cannot be accounted for.
		defer func() {
			for _, name := range []string{"direct", "host", "control"} {
				b, err := os.ReadFile(cg + "/" + name + "/cgroup.procs")
				if err != nil || !dsV8Members(string(b), name, os.Getpid(), loaderPID()) {
					*uncertain = true
					t.Errorf("V8 %s not independently accounted for; discard overlay", name)
				}
			}
		}()
	}
	drained := func() {
		for _, name := range []string{"direct", "host"} {
			b, err := os.ReadFile(cg + "/" + name + "/cgroup.events")
			if err != nil || !strings.HasPrefix(string(b), "populated 0\n") {
				must(errors.Join(err, launchv7.ErrUncertain))
			}
		}
	}
	defer func() {
		if server != nil {
			if err := server.CloseAdmission(); err != nil {
				t.Error(err)
			}
		}
		if pending != nil {
			if err := pending.Abort(); err != nil {
				*uncertain = true
				t.Error(err)
			}
		}
		if server != nil {
			if err := server.Close(); err != nil {
				t.Error(err)
			}
		}
	}()
	v6 := false
	open := func() {
		server, err = launchv7.Open(cg, func() (bool, bool, error) { verify(v6); return true, v6, nil })
		must(err)
	}
	turn := func(f launchv7.Fixture) (string, *launchv7.Release) {
		msg, r, err := server.Turn(ctx, f)
		pending = r
		must(err)
		event("turn %s", msg)
		return msg, r
	}
	client := func(uid, want string, code int, f launchv7.Fixture) *launchv7.Release {
		bounded, stop := context.WithTimeout(ctx, 6*time.Second)
		defer stop()
		cmd := runAs(bounded, uid, "/mnt/v7-launch")
		must(cmd.Start())
		waited := false
		defer func() {
			if !waited {
				stop()
				_ = cmd.Wait()
			}
		}()
		msg, r := turn(f)
		err := cmd.Wait()
		waited = true
		var exit *exec.ExitError
		if msg != want && !strings.HasPrefix(msg, want+" ") {
			t.Fatalf("unexpected turn (%q, want %q)", msg, want)
		}
		if !errors.As(err, &exit) || exit.ExitCode() != code {
			t.Fatalf("unexpected client result: %v", err)
		}
		return r
	}
	if _, err := os.Lstat(launchv7.Dir); !os.IsNotExist(err) {
		t.Fatal("default-off admission path not absent")
	}
	open()
	client("65534", "refused=account", 1, launchv7.Fixture{})
	for _, row := range []string{
		`s.send(b"v7 other")`,
		`s.send(b"x"*65)`,
		`import array
fd=os.open("/dev/null",os.O_RDONLY)
s.sendmsg([b"v7 2f9aa4d6"],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",[fd]))])
os.close(fd)`,
	} {
		bounded, stop := context.WithTimeout(ctx, 6*time.Second)
		cmd := exec.CommandContext(bounded, "/usr/bin/setpriv", "--reuid", "1000", "--regid", "1000",
			"--clear-groups", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all",
			"--no-new-privs", "--", "/usr/bin/python3", "-I", "-S", "-c", `import os,socket
s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
s.settimeout(4)
s.connect("/run/byway-v7/launch")
`+row+`
assert s.recv(512)==b"refused=record"`)
		cmd.Env = []string{}
		func() {
			defer stop()
			must(cmd.Start())
			waited := false
			defer func() {
				if !waited {
					stop()
					_ = cmd.Wait()
				}
			}()
			msg, r := turn(launchv7.Fixture{})
			err := cmd.Wait()
			waited = true
			must(err)
			if r != nil || msg != "refused=record" {
				t.Fatal("invalid record not refused")
			}
		}()
	}
	client("1000", "refused=families-unready", 1, launchv7.Fixture{})
	must(server.Close())
	server = nil
	drained()
	publish6()
	v6 = true
	verify(v6)
	// Ordinary comparison: same image, fixed profile, no admission or
	// placement; inherit the controller's existing neutral control group.
	ordinaryBudget := 12 * time.Second
	if dsLaunchV8() {
		ordinaryBudget = 18 * time.Second
	}
	ordinary, stop := context.WithTimeout(ctx, ordinaryBudget)
	cmd := runAs(ordinary, "1000", launchv7.Probe)
	cmd.Env = []string{"XDG_RUNTIME_DIR=/run/user/1000", "WAYLAND_DISPLAY=wayland-0"}
	fmt.Printf("%s event=ordinary_begin session=gnome-wayland\n", version)
	func() {
		defer stop()
		if !dsLaunchV8() {
			must(cmd.Run())
			return
		}
		must(cmd.Start())
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		waited := false
		defer func() {
			if !waited {
				stop()
				<-done
			}
		}()
		exited := func() error {
			select {
			case err := <-done:
				waited = true
				return dsV8OrdinaryExit(err)
			default:
				return nil
			}
		}
		must(dsV8Audit(ordinary, cmd.Process.Pid, cg, "ordinary", func() { verify(v6) }, exited))
		err := <-done
		waited = true
		if err != nil {
			must(dsV8OrdinaryExit(err))
		}
	}()
	event("ordinary_exit status=0 admission=absent")
	open()
	r := client("1000", "permit", 3, launchv7.Fixture{FailAfterPermit: true, DropReply: true})
	if r == nil {
		t.Fatal("postcommit injection was not permitted")
	}
	err = r.Wait(ctx)
	pending = nil
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 126 {
		must(fmt.Errorf("expected postcommit setup exit 126: %w", err))
	}
	drained()
	event("postcommit_stop native_exit=126 lost_reply=unknown direct_empty=true")

	fmt.Printf("%s event=shortcut_ready: as ordinary guest account run gio launch /mnt/byway-%s.desktop once\n",
		version, strings.ToLower(version))
	msg, r := turn(launchv7.Fixture{})
	must(server.CloseAdmission())
	if r == nil {
		t.Fatalf("shortcut had no permit: %s", msg)
	}
	evidence, stop := context.WithTimeout(ctx, 2500*time.Millisecond)
	err = r.ObserveExec(evidence)
	stop()
	must(err)
	fmt.Printf("%s event=exec pid=%d image=pinned uid=1000 gid=1000 groups=empty caps=zero nnp=1 placement=direct\n", version, r.PID())
	if dsLaunchV8() {
		must(dsV8Audit(ctx, r.PID(), cg, "shortcut", func() { verify(v6) }, nil))
	}
	// Verification failures unwind through exact-child abort above before
	// the backend's teardown defer. A fault is not a request to drain.
	drain, stop := context.WithTimeout(ctx, 22*time.Second)
	defer stop()
	for {
		must(drain.Err())
		verify(v6)
		done, err := r.Done()
		must(err)
		if done {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	err = r.Wait(ctx)
	pending = nil
	must(err)
	drained()
	event("direct_exit status=0 admission=closed")
	must(server.Close())
	server = nil
}

func dsLaunchV7Diagnostic(cg, namespace, member string) error {
	work, err := dsLossWork()
	if err != nil {
		return err
	}
	if dsLossPID("LOSS_WRAPPER") != os.Getppid() ||
		strings.HasPrefix(member, "0::"+strings.TrimPrefix(cg, "/sys/fs/cgroup")) {
		return errors.New("v7 witness not independent of placement")
	}
	snapshot, err := dsLossSnapshot(cg, namespace)
	if err != nil {
		return err
	}
	if _, err = os.Lstat(launchv7.Dir); !os.IsNotExist(err) {
		return errors.New("v7 admission path not absent")
	}
	if err = dsLossPolicy(cg, ""); err != nil {
		return err
	}
	for _, name := range []string{"direct", "host", "control"} {
		b, e := os.ReadFile(cg + "/" + name + "/cgroup.procs")
		if e != nil || len(b) != 0 {
			return fmt.Errorf("v7 group %s not independently empty: %v", name, e)
		}
	}
	switch os.Getenv("BYWAY_DUALSTACK_LOSS_ACTION") {
	case "baseline":
		return dsLossWrite(work, "baseline", snapshot)
	case "after":
		var baseline dsLossBaseline
		if err = dsLossRead(work, "baseline", &baseline); err != nil {
			return err
		}
		if baseline != snapshot {
			return errors.New("v7 foreign state changed")
		}
		fmt.Printf("%s event=independent_cleanup groups=empty policy=absent admission=absent foreign=unchanged\n", dsLaunchVersion())
		return nil
	default:
		return errors.New("unknown v7 diagnostic")
	}
}
