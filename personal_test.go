package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

func TestPersonalInvocation(t *testing.T) {
	for _, tt := range []struct {
		args, operands []string
		child, legacy  bool
	}{
		{args: []string{personalChildArg}, child: true},
		{args: []string{personalChildArg, "unexpected"}, operands: []string{"unexpected"}, child: true},
		{args: []string{personalApprove}},
		{args: []string{personalApprove, "unexpected"}, operands: []string{"unexpected"}},
		{args: []string{"app"}, operands: []string{"app"}},
		{args: []string{"--policy", "host", "id"}, operands: []string{"--policy", "host", "id"}},
		{args: []string{"--switch", "host", "app"}, operands: []string{"--switch", "host", "app"}},
		{args: []string{"--config", "byway.toml"}, legacy: true},
		{legacy: true},
	} {
		run, operands, child := personalInvocation(tt.args)
		if (run == nil) != tt.legacy || child != tt.child || !slices.Equal(operands, tt.operands) {
			t.Errorf("%q: handler=%v operands=%q child=%v", tt.args, run != nil, operands, child)
		}
	}
}

func TestPersonalInheritedPrivateGate(t *testing.T) {
	const key = "BYWAY_TEST_INHERITED_GATE"
	if os.Getenv(key) == "1" {
		if err := unix.CloseRange(4, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
			t.Fatal(err)
		}
		gate, err := personalFileConn(os.NewFile(3, "personal gate"))
		if err != nil {
			t.Fatal(err)
		}
		defer gate.Close()
		if err := gate.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		p, err := getPersonalPeer(gate, false)
		if err != nil {
			t.Fatal(err)
		}
		defer p.close()
		if p.cred.Pid != int32(os.Getppid()) || p.cred.Uid != uint32(os.Geteuid()) {
			t.Fatalf("unexpected socketpair creator credentials: %+v", p.cred)
		}
		request, err := personalRead(gate)
		if err != nil || !slices.Equal(request, []string{"prepare", "test"}) {
			t.Fatalf("private prepare: %v %v", request, err)
		}
		if err := personalSend(gate, "ready"); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := v10PeerFeature(); err != nil {
		t.Skipf("kernel lacks exact UNIX peers: %v", err)
	}
	gate, child, err := personalGate()
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	defer child.Close()
	if err := gate.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestPersonalInheritedPrivateGate$")
	cmd.Env = append(os.Environ(), key+"=1")
	cmd.ExtraFiles = []*os.File{child}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = child.Close()
	sendErr := personalSend(gate, "prepare", "test")
	reply, readErr := personalRead(gate)
	waitErr := cmd.Wait()
	if sendErr != nil || readErr != nil || waitErr != nil || !slices.Equal(reply, []string{"ready"}) {
		t.Fatalf("private gate: send=%v reply=%v read=%v wait=%v\n%s", sendErr, reply, readErr, waitErr, output.String())
	}
}

const personalTestConfig = `
[protected]
account = "desktop"
[protected.apps.app]
argv = ["/usr/bin/true", "one arg"]
policy = "host"
`

func TestPersonalUnavailableOperations(t *testing.T) {
	a := personalAccount{UID: 1200, GID: 1300}
	daemon := personalServer{account: a}
	user := personalPeer{cred: unix.Ucred{Uid: a.UID, Gid: a.GID}}
	root := personalPeer{cred: unix.Ucred{Uid: 0}}
	for _, tt := range []struct {
		policy string
		want   error
	}{
		{"direct", errPersonalDirectUnavailable},
		{"missing", errPersonalUnknownPolicy},
	} {
		if err := runPersonalCLI([]string{"--policy", tt.policy, "true"}); !errors.Is(err, tt.want) {
			t.Errorf("CLI policy %q: %v", tt.policy, err)
		}
		cfg := strings.Replace(personalTestConfig, `policy = "host"`, `policy = "`+tt.policy+`"`, 1)
		if _, err := decodeConfig(strings.NewReader(cfg)); !errors.Is(err, tt.want) {
			t.Errorf("config policy %q: %v", tt.policy, err)
		}
		if _, err := daemon.authorize(false, user, []string{personalPending, tt.policy, "true"}); !errors.Is(err, tt.want) {
			t.Errorf("user wire policy %q: %v", tt.policy, err)
		}
		if _, err := daemon.authorize(true, root, []string{personalRoot, tt.policy, "true"}); !errors.Is(err, tt.want) {
			t.Errorf("root wire policy %q: %v", tt.policy, err)
		}
		if _, err := daemon.authorize(true, user, []string{personalRoot, tt.policy, "true"}); err == nil || errors.Is(err, tt.want) {
			t.Errorf("unauthenticated admin wire request reached policy parsing: %v", err)
		}
	}
	if err := runPersonalCLI([]string{"--switch", "host", "app"}); !errors.Is(err, errPersonalSwitchUnavailable) {
		t.Errorf("CLI switch: %v", err)
	}
	if _, err := daemon.authorize(true, root, []string{"switch", "host", "app"}); err == nil {
		t.Error("daemon accepted unsupported switch operation")
	}
}

func TestPersonalConfig(t *testing.T) {
	cfg, err := decodeConfig(strings.NewReader(personalTestConfig))
	if err != nil || cfg.Protected.Account != "desktop" || !slices.Equal(cfg.Protected.Apps["app"].Argv, []string{"/usr/bin/true", "one arg"}) {
		t.Fatalf("personal config: %+v, %v", cfg, err)
	}
	for _, invalid := range []string{
		`interface = ""` + "\n" + personalTestConfig,
		`apps = []` + "\n" + personalTestConfig,
		`reconcile = "0s"` + "\n" + personalTestConfig,
		personalTestConfig + "\n[m1]\n",
		strings.Replace(personalTestConfig, `account = "desktop"`, `account = "desktop"`+"\nuid = 0", 1),
		strings.Replace(personalTestConfig, `account = "desktop"`, `account = ""`, 1),
		strings.Replace(personalTestConfig, `account = "desktop"`, `account = "desktop"`+"\ngid = 0", 1),
		strings.Replace(personalTestConfig, `account = "desktop"`, `account = "desktop"`+"\npreset = \"\"", 1),
		strings.Replace(personalTestConfig, `/usr/bin/true`, `usr/bin/true`, 1),
		strings.Replace(personalTestConfig, `"host"`, `"direct"`, 1),
		strings.Replace(personalTestConfig, `.apps.app`, `.apps."with space"`, 1),
		personalTestConfig + "\nunknown = 0\n",
		"[protected]\naccount = \"desktop\"\n",
	} {
		if _, err := decodeConfig(strings.NewReader(invalid)); err == nil {
			t.Errorf("accepted invalid/mixed config: %s", invalid)
		}
	}
	cfg, err = decodeConfig(strings.NewReader(`interface="eth0"
apps=["/proc/self/exe"]`))
	if err != nil || cfg.Protected != nil {
		t.Fatalf("default enabled personal mode: %+v %v", cfg, err)
	}
	if _, err := loadPersonalConfig(writeStartupConfig(t, personalTestConfig)); err == nil {
		t.Error("trusted config accepted through untrusted temporary parent")
	}
}

func TestPersonalAuthority(t *testing.T) {
	s := personalServer{
		account: personalAccount{UID: 1200, GID: 1300, Groups: []uint32{1400}},
		apps:    map[string]PersonalApp{"app": {Policy: "host", Argv: []string{"/usr/bin/true", "fixed"}}},
	}
	ticket := strings.Repeat("a", 64)
	user := personalPeer{cred: unix.Ucred{Uid: 1200, Gid: 1300}, groups: []uint32{1400}}
	badUID := personalPeer{cred: unix.Ucred{Uid: 1201, Gid: 1300}, groups: []uint32{1400}}
	badGID := personalPeer{cred: unix.Ucred{Uid: 1200, Gid: 1301}, groups: []uint32{1400}}
	badGroups := personalPeer{cred: unix.Ucred{Uid: 1200, Gid: 1300}}
	root := personalPeer{cred: unix.Ucred{Uid: 0, Gid: 2222}}
	for _, tt := range []struct {
		admin bool
		peer  personalPeer
		req   []string
		want  string
	}{
		{false, user, []string{personalConfigured, "app"}, personalConfigured},
		{false, user, []string{personalConfigured, "app", "override"}, ""},
		{false, user, []string{personalConfigured, "unknown"}, ""},
		{false, user, []string{personalPending, "host", "id", "-a"}, personalPending},
		{false, user, []string{personalPending, "direct", "id"}, ""},
		{false, user, []string{personalPending, "host", "./id"}, ""},
		{false, user, []string{personalApproval, ticket}, ""},
		{false, user, []string{personalRoot, "host", "id"}, ""},
		{false, root, []string{personalConfigured, "app"}, ""},
		{false, root, []string{personalApproval, ticket}, ""},
		{false, badUID, []string{personalConfigured, "app"}, ""},
		{false, badGID, []string{personalConfigured, "app"}, ""},
		{false, badGroups, []string{personalConfigured, "app"}, ""},
		{true, user, []string{personalApproval, ticket}, ""},
		{true, user, []string{personalRoot, "host", "id"}, ""},
		{true, root, []string{personalConfigured, "app"}, ""},
		{true, root, []string{personalPending, "host", "id"}, ""},
		{true, root, []string{personalRoot, "host", "id"}, personalRoot},
		{true, root, []string{personalApproval, ticket}, personalApproval},
		{true, root, []string{personalApproval, ticket, "id"}, ""},
		{true, root, []string{personalApproval, strings.Repeat("z", 64)}, ""},
	} {
		r, err := s.authorize(tt.admin, tt.peer, tt.req)
		if r.op != tt.want || (err == nil) != (tt.want != "") {
			t.Errorf("admin=%v peer=%+v req=%v got %q %v want %q", tt.admin, tt.peer.cred, tt.req, r.op, err, tt.want)
		}
		if tt.want == personalPending && (r.launch.account.UID != user.cred.Uid || !slices.Equal(r.launch.argv, []string{"id", "-a"})) {
			t.Error("pending request changed identity or arguments")
		}
		if tt.want == personalConfigured && !slices.Equal(r.launch.argv, []string{"/usr/bin/true", "fixed"}) {
			t.Error("configured request did not use fixed argv")
		}
		if tt.want == personalRoot && (r.launch.account.UID != 0 || r.launch.account.GID != 0 || len(r.launch.account.Groups) != 0) {
			t.Error("root request borrowed identity")
		}
	}
	original := []string{personalPending, "host", "id", "before"}
	frozen, err := s.authorize(false, user, original)
	original[3] = "after"
	if err != nil || frozen.launch.argv[1] != "before" {
		t.Fatalf("mutable pending argv: %+v %v", frozen, err)
	}
}

func personalTestPeer(t *testing.T) (personalPeer, *net.UnixConn) {
	t.Helper()
	conn, child, err := personalGate()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	other, err := personalFileConn(child)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	peer, err := getPersonalPeer(conn, true)
	if err != nil {
		if errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EINVAL) {
			t.Skipf("kernel lacks exact UNIX peers: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(peer.close)
	if peer.cred.Pid != int32(os.Getpid()) || peer.cred.Uid != uint32(os.Geteuid()) {
		t.Fatalf("unexpected kernel peer: %+v", peer.cred)
	}
	return peer, other
}

func TestPersonalTicketAndCommitVetoes(t *testing.T) {
	a := personalAdmission{ctx: context.Background(), tickets: make(map[string]*personalSession)}
	pending := func() (*personalSession, *net.UnixConn) {
		peer, remote := personalTestPeer(t)
		return &personalSession{
			op: personalPending, peer: peer, deadline: time.Now().Add(time.Minute),
			launch: personalLaunch{account: personalAccount{UID: 1234}}, approved: make(chan struct{}),
		}, remote
	}
	s, _ := pending()
	aPeer, _ := personalTestPeer(t)
	aPeer.cred.Uid = 0 // exercise root authority without privileged runtime
	approver := &personalSession{peer: aPeer, deadline: s.deadline}
	notRoot := *approver
	notRoot.peer.cred.Uid = 1000
	ticket, err := a.issue(s)
	if err != nil {
		t.Fatal(err)
	}
	verify := func() error { return nil }
	noRelease := func() error {
		t.Error("gate written despite veto")
		return nil
	}
	veto := func(s *personalSession, verify func() error) {
		t.Helper()
		if err := a.commit(s, s.deadline, verify, noRelease); err == nil {
			t.Fatal("commit unexpectedly accepted")
		}
	}
	veto(s, verify)
	if err := a.approve(ticket, &notRoot); err == nil {
		t.Fatal("nonroot approval")
	}
	if err := a.approve(strings.Repeat("f", 64), approver); err == nil {
		t.Fatal("unknown ticket accepted")
	}
	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a.approve(ticket, approver) == nil {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("expected one approval, got %d", winners.Load())
	}
	veto(s, func() error { return errors.New("bad placement") })
	releases := 0
	if err := a.commit(s, s.deadline, verify, func() error { releases++; return nil }); err != nil || releases != 1 {
		t.Fatalf("authorized commit: %v, releases=%d", err, releases)
	}
	veto(s, verify)
	approved, disconnected := pending()
	approvedID, err := a.issue(approved)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.approve(approvedID, approver); err != nil {
		t.Fatal(err)
	}
	disconnected.Close()
	veto(approved, verify)
	for _, reason := range []string{"expired", "disconnect", "dead-opener", "extra-data"} {
		t.Run(reason, func(t *testing.T) {
			entry, remote := pending()
			id, err := a.issue(entry)
			if err != nil {
				t.Fatal(err)
			}
			switch reason {
			case "expired":
				entry.deadline = time.Now().Add(-time.Second)
			case "disconnect":
				remote.Close()
			case "dead-opener":
				cmd := exec.Command("/usr/bin/true")
				// Pin the real process through observed exit while retaining
				// the otherwise live request socket and exact old pidfd.
				entry.peer.pidfd = personalExitedPidfd(t, cmd)
			case "extra-data":
				if err := personalSend(remote, "replacement"); err != nil {
					t.Fatal(err)
				}
			}
			if err := a.approve(id, approver); err == nil {
				t.Fatalf("accepted %s opener", reason)
			}
			veto(entry, verify)
		})
	}
	s2, _ := pending()
	ticket2, err := a.issue(s2)
	if err != nil {
		t.Fatal(err)
	}
	a.close()
	if err := a.approve(ticket2, approver); err == nil {
		t.Fatal("approval after admission closed")
	}
	veto(s, verify)
}

func personalExitedPidfd(t *testing.T, cmd *exec.Cmd) int {
	t.Helper()
	fd := -1
	cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &fd}
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if fd < 0 {
		t.Skip("kernel lacks spawn-time pidfd")
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

func TestPersonalPlacementAndLookup(t *testing.T) {
	peer, _ := personalTestPeer(t)
	placement, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	var unified string
	for _, line := range strings.SplitAfter(string(placement), "\n") {
		if strings.HasPrefix(line, "0::/") {
			unified = line
			break
		}
	}
	if unified == "" {
		t.Fatal("no unified cgroup membership record")
	}
	if err := checkPersonalPlacement(os.Getpid(), peer.pidfd, unified); err != nil {
		t.Fatal(err)
	}
	if err := checkPersonalPlacement(os.Getpid(), peer.pidfd, "0::/wrong\n"); err == nil {
		t.Error("incorrect initial placement accepted")
	}
	if err := checkPersonalPlacement(os.Getpid(), -1, unified); err == nil {
		t.Error("placement accepted without pidfd")
	}
	for _, target := range []string{"./true", "usr/bin/true", "byway-no-such-test-payload", "/does-not-exist"} {
		for _, root := range []bool{false, true} {
			if path, err := lookupPersonalTarget(target, root); err == nil {
				t.Errorf("unavailable exec target accepted: %s -> %s", target, path)
			}
		}
	}
	tmp := filepath.Join(t.TempDir(), "payload")
	if err := os.WriteFile(tmp, []byte("not an executable format"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := lookupPersonalTarget(tmp, true); err == nil {
		t.Error("root lookup accepted payload through untrusted temporary parent")
	}
	if _, err := lookupPersonalTarget(tmp, false); err != nil {
		t.Errorf("nonroot lookup rejected executable absolute file: %v", err)
	}
}

func TestPersonalUnixRecordsAndExactReap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "record.sock")
	addr := &net.UnixAddr{Name: path, Net: "unixpacket"}
	ln, err := net.ListenUnix("unixpacket", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sender, err := net.DialUnix("unixpacket", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	receiver, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	if err := receiver.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	p, err := getPersonalPeer(receiver, true)
	if err != nil {
		if errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EINVAL) {
			t.Skipf("kernel lacks exact UNIX peers: %v", err)
		}
		t.Fatal(err)
	}
	defer p.close()
	if p.cred.Pid != int32(os.Getpid()) || p.cred.Uid != uint32(os.Geteuid()) {
		t.Fatalf("unexpected connect-time peer: %+v", p.cred)
	}
	args := []string{personalPending, "host", "id", "", "space ; \"", "\U0001F34C"}
	if err := personalSend(sender, args...); err != nil {
		t.Fatal(err)
	}
	if got, err := personalRead(receiver); err != nil || !slices.Equal(got, args) {
		t.Fatalf("argument transfer: %q, %v", got, err)
	}
	invalid := string([]byte{0xff})
	if utf8.ValidString(invalid) || personalArgv([]string{"id", invalid}, false) {
		t.Fatal("invalid UTF-8 would alter argv during encoding")
	}
	if _, err := sender.Write(make([]byte, personalMaxRecord+1)); err != nil {
		t.Fatal(err)
	}
	if _, err := personalRead(receiver); err == nil {
		t.Fatal("truncated packet accepted")
	}
	file, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	body, _ := personalEncode(args)
	if _, _, err := sender.WriteMsgUnix(body, unix.UnixRights(int(file.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := personalRead(receiver); err == nil {
		t.Fatal("ancillary rights accepted")
	}
	if err := p.quiet(); err != nil {
		t.Fatal(err)
	}

	if err := personalWaitFeature(); err != nil {
		t.Skipf("kernel lacks exact waitid: %v", err)
	}
	fd := -1
	cmd := exec.Command("/usr/bin/true")
	cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &fd}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if fd < 0 {
		_ = cmd.Wait()
		t.Skip("kernel lacks spawn-time pidfd")
	}
	_ = cmd.Process.Release()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := personalServer{ctx: ctx, cancel: cancel, fault: make(chan error, 1)}
	select {
	case status := <-server.reap(fd):
		if status.err != nil || status.code != 0 {
			t.Fatalf("exact reap after releasing Go's process handle: %+v", status)
		}
	case <-time.After(time.Second):
		t.Fatal("reap timed out")
	}
}
