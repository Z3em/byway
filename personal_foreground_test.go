package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func personalTestConnPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	a, f, err := personalGate()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	b, err := personalFileConn(f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	for _, c := range []*net.UnixConn{a, b} {
		if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	return a, b
}

func TestPersonalDirectNoticeExchange(t *testing.T) {
	for _, mode := range []string{"ack", "invalid", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			daemon, opener := personalTestConnPair(t)
			peer, err := getPersonalPeer(daemon, true)
			if errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EINVAL) {
				t.Skipf("kernel lacks exact UNIX peers: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer peer.close()
			session := &personalSession{conn: daemon, peer: peer, deadline: time.Now().Add(5 * time.Second)}
			budget := session.deadline
			if mode == "timeout" {
				budget = time.Now().Add(250 * time.Millisecond)
			}
			result := make(chan error, 1)
			go func() { result <- sendPersonalDirectNotice(session, budget) }()
			record, err := personalRead(opener)
			if err != nil || len(record) != 2 || record[0] != personalDirectNotice || record[1] != "4" {
				t.Fatalf("notice %q: %v", record, err)
			}
			var stderr bytes.Buffer
			switch mode {
			case "ack":
				ok, err := personalDirectNoticeAck(record, opener, &stderr)
				if err != nil || !ok || stderr.String() != personalDirectNoticeText+"\n" {
					t.Fatalf("warning %q, acknowledged=%v: %v", &stderr, ok, err)
				}
			case "invalid":
				if err := personalSend(opener, personalDirectAck, "extra"); err != nil {
					t.Fatal(err)
				}
			}
			err = <-result
			if (mode == "ack") != (err == nil) {
				t.Fatalf("unexpected notice result: %v", err)
			}
			var netErr net.Error
			if mode == "timeout" && (!errors.As(err, &netErr) || !netErr.Timeout()) {
				t.Fatalf("unacknowledged notice did not time out: %v", err)
			}
		})
	}
}

func TestPersonalDirectNoticeMustBePrinted(t *testing.T) {
	for _, notice := range [][]string{{personalDirectNotice}, {personalDirectNotice, "3"}} {
		var stderr bytes.Buffer
		ok, err := personalDirectNoticeAck(notice, nil, &stderr)
		if ok || err == nil || stderr.Len() != 0 {
			t.Fatalf("accepted malformed notice %q: %v", notice, err)
		}
	}
	pr, pw := io.Pipe()
	_ = pr.Close()
	defer pw.Close()
	// No connection: the failed warning write must prevent any ack attempt.
	ok, err := personalDirectNoticeAck([]string{personalDirectNotice, "4"}, nil, pw)
	if ok || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("accepted notice without a warning: %v", err)
	}
}

func TestPersonalForegroundAuthority(t *testing.T) {
	account := personalAccount{UID: 1234, GID: 456, Groups: []uint32{456}}
	s := personalServer{account: account, apps: map[string]PersonalApp{
		"app": {Argv: []string{"/usr/bin/true"}, Policy: "host"},
	}}
	user := personalPeer{cred: unix.Ucred{Uid: account.UID, Gid: account.GID}, groups: account.Groups}
	root := personalPeer{cred: unix.Ucred{Uid: 0}}
	for _, tc := range []struct {
		op, normalized string
		args           []string
		foreground     bool
	}{
		{personalConfigured, personalConfigured, []string{"app"}, false},
		{personalConfiguredForeground, personalConfigured, []string{"app"}, true},
		{personalPending, personalPending, []string{"host", "true"}, false},
		{personalPendingForeground, personalPending, []string{"host", "true"}, true},
	} {
		record := append([]string{tc.op}, tc.args...)
		got, err := s.authorize(false, user, record)
		if err != nil || got.op != tc.normalized || got.launch.foreground != tc.foreground {
			t.Fatalf("%s: %+v, %v", tc.op, got, err)
		}
		for _, admin := range []bool{false, true} {
			if _, err := s.authorize(admin, root, record); err == nil {
				t.Fatalf("root accepted %s on admin=%v", tc.op, admin)
			}
		}
	}
	got, err := s.authorize(true, root, []string{personalRoot, "host", "true"})
	if err != nil || got.launch.foreground {
		t.Fatalf("root detached regression: %+v, %v", got, err)
	}
}

func TestPersonalForegroundRights(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields []string
		order  []int
		req    bool
	}{
		{"request", []string{personalConfiguredForeground, "app"}, []int{0, 1, 2}, true},
		{"wrong direction", []string{personalPipeOffer}, []int{1, 0, 2}, false},
		{"duplicate pipe", []string{personalPipeOffer}, []int{0, 1, 1}, false},
		{"unexpected rights", []string{"refused", "no"}, []int{0, 1, 2}, false},
		{"missing right", []string{personalPipeOffer}, []int{0, 1}, false},
		{"too many rights", []string{personalPipeOffer}, []int{0, 1, 2, 0, 1, 2}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			send, recv := personalTestConnPair(t)
			client, child, err := makePersonalStreams()
			if err != nil {
				t.Fatal(err)
			}
			defer client.close()
			defer child.close()
			fds := make([]int, 0, len(tc.order))
			for _, i := range tc.order {
				fds = append(fds, int(client[i].Fd()))
			}
			b, err := personalEncode(tc.fields)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := send.WriteMsgUnix(b, unix.UnixRights(fds...), nil); err != nil {
				t.Fatal(err)
			}
			client.close()
			if tc.req {
				_, err = personalRead(recv)
			} else {
				_, streams, e := receivePersonalStreams(recv)
				streams.close()
				err = e
			}
			if err == nil {
				t.Fatal("invalid rights accepted")
			}
			// A leaked received writer would keep the child's stdin open.
			fdsPoll := []unix.PollFd{{Fd: int32(child[0].Fd()), Events: unix.POLLIN}}
			if n, err := unix.Poll(fdsPoll, 0); err != nil || n != 1 || fdsPoll[0].Revents&unix.POLLHUP == 0 {
				t.Fatalf("stdin writer leaked: %v, %v", fdsPoll, err)
			}
			for _, f := range child[1:] {
				p := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLOUT}}
				if n, err := unix.Poll(p, 0); err != nil || n != 1 || p[0].Revents&unix.POLLERR == 0 {
					t.Fatalf("output reader leaked: %v, %v", p, err)
				}
			}
		})
	}
}

func TestPersonalForegroundStreams(t *testing.T) {
	t.Run("ordinary", func(t *testing.T) { testPersonalForegroundStreams(t, false) })
	t.Run("best-effort-direct", func(t *testing.T) { testPersonalForegroundStreams(t, true) })
}

func testPersonalForegroundStreams(t *testing.T, notice bool) {
	t.Helper()
	daemon, cli := personalTestConnPair(t)
	client, child, err := makePersonalStreams()
	if err != nil {
		t.Fatal(err)
	}
	defer client.close()
	defer child.close()
	input, output, errorOutput := strings.Repeat("stdin", 40_000), strings.Repeat("stdout", 40_000), strings.Repeat("stderr", 40_000)
	work := make(chan error, 1)
	go func() {
		if notice {
			if err := personalSend(daemon, personalDirectNotice, "4"); err != nil {
				work <- err
				return
			}
			ack, err := personalRead(daemon)
			if err != nil || len(ack) != 1 || ack[0] != personalDirectAck {
				work <- errors.Join(errors.New("missing warning acknowledgement before pipe offer"), err)
				return
			}
		}
		if err := sendPersonalStreams(daemon, client); err != nil {
			work <- err
			return
		}
		client.close()
		if err := personalSend(daemon, "foreground-running"); err != nil {
			work <- err
			return
		}
		// Send completion before draining completes.
		if err := personalSend(daemon, "foreground-exit", "27"); err != nil {
			work <- err
			return
		}
	}()
	writes := make(chan error, 2)
	for i, value := range []string{output, errorOutput} {
		go func(i int, value string) {
			defer child[i].Close()
			_, err := io.WriteString(child[i], value)
			writes <- err
		}(i+1, value)
	}
	// Send the simulated completion only after a real stdin read to EOF.
	// The separate output writers may still be copying at that point.
	var gotOut, gotErr bytes.Buffer
	done := make(chan error, 1)
	// The completion sender must not race stdin EOF. Use separate gating
	// here by running the stdin assertion in TestPersonalForegroundStdin.
	go func() {
		done <- runPersonalForeground(context.Background(), cli, strings.NewReader(input), &gotOut, &gotErr)
	}()
	discard := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, child[0])
		close(discard)
	}()
	select {
	case err := <-done:
		wantErr := errorOutput
		if notice {
			wantErr = personalDirectNoticeText + "\n" + wantErr
		}
		if !errors.Is(err, personalExit(27)) || gotOut.String() != output || gotErr.String() != wantErr {
			t.Fatalf("completion %v, stdout=%d stderr=%d", err, gotOut.Len(), gotErr.Len())
		}
	case err := <-work:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("stream copy timed out")
	}
	<-discard
	for range 2 {
		if err := <-writes; err != nil {
			t.Fatal(err)
		}
	}
}

func TestPersonalForegroundStdinAndDisconnect(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		daemon, cli := personalTestConnPair(t)
		client, child, err := makePersonalStreams()
		if err != nil {
			t.Fatal(err)
		}
		defer client.close()
		defer child.close()
		if err := sendPersonalStreams(daemon, client); err != nil {
			t.Fatal(err)
		}
		client.close()
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		defer context.AfterFunc(ctx, func() { _ = cli.Close() })()
		server := personalServer{ctx: context.Background()}
		exit := make(chan personalWaitStatus, 1)
		served := make(chan struct{})
		go func() {
			server.servePersonalExit(daemon, exit)
			close(served)
		}()
		const want = "input including EOF\n"
		var stdin io.Reader = strings.NewReader(want)
		if cancel {
			r, w := io.Pipe()
			defer w.Close()
			stdin = r // blocked caller input must not hold the CLI open
		}
		done := make(chan error, 1)
		go func() { done <- runPersonalForeground(ctx, cli, stdin, io.Discard, io.Discard) }()
		if cancel {
			stop()
		} else {
			got, err := io.ReadAll(child[0])
			if err != nil || string(got) != want {
				t.Fatalf("stdin or EOF lost: %q, %v", got, err)
			}
			child[1].Close()
			child[2].Close()
			exit <- personalWaitStatus{}
		}
		select {
		case <-served:
		case <-time.After(5 * time.Second):
			t.Fatal("daemon kept foreground slot")
		}
		select {
		case err := <-done:
			if !cancel && err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("CLI blocked")
		}
	}
}

func TestPersonalForegroundGateAndExactStatus(t *testing.T) {
	for _, tc := range []struct {
		records [][]string
		status  string
	}{
		{nil, "indeterminate"},
		{[][]string{{"exec-ready"}}, "foreground-running"},
		{[][]string{{"exec-ready"}, {"exec-failed", "format"}}, "exec-failed"},
		{[][]string{{"exec-failed", "lookup"}}, "exec-failed"},
		{[][]string{{"exec-ready"}, {"bad"}}, "indeterminate"},
	} {
		daemon, helper := personalTestConnPair(t)
		for _, r := range tc.records {
			if err := personalSend(helper, r...); err != nil {
				t.Fatal(err)
			}
		}
		helper.Close()
		if got := personalForegroundGate(daemon); got.status != tc.status {
			t.Fatalf("gate %v: got %+v, want %s", tc.records, got, tc.status)
		}
	}
	if err := personalWaitFeature(); err != nil {
		t.Skipf("kernel lacks exact waitid: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := personalServer{ctx: ctx, cancel: cancel, fault: make(chan error, 1)}
	for _, tc := range []struct {
		script string
		code   int
	}{{"exit 0", 0}, {"exit 125", 125}, {"exit 255", 255}, {"kill -TERM $$", 143}, {"kill -KILL $$", 137}} {
		fd := -1
		cmd := exec.Command("/bin/sh", "-c", tc.script)
		cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &fd}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if fd < 0 {
			_ = cmd.Wait()
			t.Skip("spawn-time pidfd unavailable")
		}
		_ = cmd.Process.Release()
		select {
		case got := <-server.reap(fd):
			if got.err != nil || got.code != tc.code {
				t.Fatalf("%s: got %+v, want %d", tc.script, got, tc.code)
			}
		case <-time.After(time.Second):
			t.Fatal("exact reaper blocked")
		}
	}
}
