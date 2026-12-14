package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type personalSession struct {
	op        string
	deadline  time.Time
	peer      personalPeer
	launch    personalLaunch
	approved  chan struct{} // closed only by atomic ticket consumption
	attempted bool          // protected by personalAdmission.mu
	conn      *net.UnixConn
	exit      <-chan personalWaitStatus
}

func (s *personalSession) live() error {
	if !time.Now().Before(s.deadline) {
		return context.DeadlineExceeded
	}
	return s.peer.quiet()
}

type personalAdmission struct {
	ctx     context.Context
	mu      sync.Mutex
	closed  bool
	tickets map[string]*personalSession
}

func (a *personalAdmission) live() error {
	if a.closed {
		return errors.New("personal admission closed")
	}
	return a.ctx.Err()
}

func (a *personalAdmission) issue(s *personalSession) (string, error) {
	if s.op != personalPending || s.approved == nil || s.launch.account.UID == 0 {
		return "", errors.New("ticket requires a nonroot pending host request")
	}
	var raw [personalTicketSize]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	ticket := hex.EncodeToString(raw[:])
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.live(); err != nil {
		return "", err
	}
	if err := s.live(); err != nil {
		return "", err
	}
	if len(a.tickets) >= 16 || a.tickets[ticket] != nil {
		return "", errors.New("pending request capacity reached")
	}
	a.tickets[ticket] = s
	return ticket, nil
}

func (a *personalAdmission) revoke(ticket string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.tickets, ticket)
}

func (a *personalAdmission) approve(ticket string, approver *personalSession) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.live(); err != nil {
		return err
	}
	if approver.peer.cred.Uid != 0 || !personalValidTicket(ticket) {
		return errors.New("invalid or unauthorized approval")
	}
	if err := approver.live(); err != nil {
		return err
	}
	s := a.tickets[ticket]
	if s == nil {
		return errors.New("no live pending request for ticket")
	}
	delete(a.tickets, ticket)
	if err := s.live(); err != nil {
		return err
	}
	close(s.approved)
	return nil
}

func (a *personalAdmission) commit(s *personalSession, deadline time.Time, verify, release func() error) error {
	// Slow inspection does not hold admission during shutdown. The decision
	// and nonblocking write serialize with ticket invalidation.
	started := time.Now()
	if err := verify(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.live(); err != nil {
		return err
	}
	if err := s.live(); err != nil {
		return err
	}
	if s.attempted {
		return errors.New("request already attempted release")
	}
	if s.op == personalPending {
		select {
		case <-s.approved:
		default:
			return errors.New("pending request has not been approved")
		}
	}
	if !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	if time.Since(started) >= 100*time.Millisecond {
		return errors.New("initial placement verification is stale")
	}
	s.attempted = true
	return release()
}

func (a *personalAdmission) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed = true
	clear(a.tickets)
}

type personalEndpoint struct {
	ln   *net.UnixListener
	name string
	stat unix.Stat_t
	mode uint32
}

type personalEndpoints struct {
	dir     *os.File
	sockets []personalEndpoint
}

func openPersonalEndpoints() (*personalEndpoints, error) {
	run, err := personalTrustedOpen("/run", unix.O_PATH|unix.O_DIRECTORY, unix.S_IFDIR)
	if err != nil {
		return nil, err
	}
	defer run.Close()
	if err := unix.Mkdirat(int(run.Fd()), "byway-personal", 0700); err != nil {
		return nil, fmt.Errorf("creating private socket directory (never adopt): %w", err)
	}
	dir, err := personalTrustedOpen(personalRunDir, unix.O_RDONLY|unix.O_DIRECTORY, unix.S_IFDIR)
	if err != nil {
		return nil, fmt.Errorf("cannot anchor new socket directory; inspect residue: %w", err)
	}
	e := &personalEndpoints{dir: dir}
	for _, spec := range []struct {
		path string
		mode uint32
	}{{personalUserSock, 0666}, {personalRootSock, 0600}} {
		ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: spec.path, Net: "unixpacket"})
		if err != nil {
			return nil, errors.Join(err, e.close())
		}
		ln.SetUnlinkOnClose(false)
		ep := personalEndpoint{ln: ln, name: strings.TrimPrefix(spec.path, personalRunDir+"/"), mode: spec.mode}
		if err := unix.Fstatat(int(dir.Fd()), ep.name, &ep.stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			ln.Close()
			return nil, errors.Join(err, e.close())
		}
		e.sockets = append(e.sockets, ep)
		if err := unix.Fchmodat(int(dir.Fd()), ep.name, spec.mode, 0); err != nil {
			return nil, errors.Join(err, e.close())
		}
	}
	if err := unix.Fchmod(int(dir.Fd()), 0755); err != nil {
		return nil, errors.Join(err, e.close())
	}
	if err := e.verify(); err != nil {
		return nil, errors.Join(err, e.close())
	}
	return e, nil
}

func (e *personalEndpoints) verify() error {
	dir, err := personalTrustedOpen(personalRunDir, unix.O_PATH|unix.O_DIRECTORY, unix.S_IFDIR)
	if err != nil {
		return err
	}
	defer dir.Close()
	d, err := dir.Stat()
	if err != nil {
		return err
	}
	anchor, err := e.dir.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(d, anchor) || d.Mode().Perm() != 0755 {
		return errors.New("personal socket directory anchor or permissions changed")
	}
	for _, s := range e.sockets {
		var st unix.Stat_t
		if err := unix.Fstatat(int(e.dir.Fd()), s.name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if st.Dev != s.stat.Dev || st.Ino != s.stat.Ino || st.Uid != 0 || st.Mode != unix.S_IFSOCK|s.mode {
			return errors.New("personal socket anchor or permissions changed")
		}
	}
	return nil
}

func (e *personalEndpoints) close() error {
	var out error
	for _, s := range e.sockets {
		_ = s.ln.Close()
		var st unix.Stat_t
		err := unix.Fstatat(int(e.dir.Fd()), s.name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil && (st.Dev != s.stat.Dev || st.Ino != s.stat.Ino || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFSOCK) {
			err = errors.New("refusing to remove unowned socket")
		}
		if err == nil {
			err = unix.Unlinkat(int(e.dir.Fd()), s.name, 0)
		}
		out = errors.Join(out, err)
	}
	run, err := personalTrustedOpen("/run", unix.O_PATH|unix.O_DIRECTORY, unix.S_IFDIR)
	if err == nil {
		defer run.Close()
		err = personalSameAt(int(run.Fd()), "byway-personal", int(e.dir.Fd()))
		if err == nil {
			err = unix.Unlinkat(int(run.Fd()), "byway-personal", unix.AT_REMOVEDIR)
		}
	}
	return errors.Join(out, err, e.dir.Close())
}

type personalServer struct {
	ctx              context.Context
	cancel           context.CancelFunc
	admission        personalAdmission
	account          personalAccount
	apps             map[string]PersonalApp
	groups           *personalGroups
	direct           personalDirectBackend
	directMu         sync.Mutex
	directGroup      *personalGroup // pinned for the daemon lifetime; never reassigned
	directPrepareErr error
	null             *os.File
	log              *slog.Logger
	fault            chan error
	wg               sync.WaitGroup
}

func runPersonal(ctx context.Context, cfg *ProtectedConfig, log *slog.Logger) (err error) {
	if err := v10PeerFeature(); err != nil {
		return err
	}
	if err := personalWaitFeature(); err != nil {
		return err
	}
	a, err := resolvePersonalAccount(cfg.Account)
	if err != nil {
		return err
	}
	safeClose := true
	var direct personalDirectBackend
	if cfg.DirectFixture {
		if newPersonalDirectFixture == nil {
			return errPersonalDirectUnavailable
		}
		direct, err = newPersonalDirectFixture()
	} else if cfg.Direct != nil {
		direct, err = openPersonalDirect(*cfg.Direct)
	}
	if cfg.DirectFixture || cfg.Direct != nil {
		if err != nil {
			return err
		}
		defer func() {
			if safeClose {
				err = errors.Join(err, direct.close())
			}
		}()
	}
	g, err := newPersonalGroups()
	if err != nil {
		return err
	}
	defer func() {
		if safeClose {
			err = errors.Join(err, g.close())
		}
	}()
	null, err := openPersonalNull()
	if err != nil {
		return err
	}
	defer func() {
		if safeClose {
			err = errors.Join(err, null.Close())
		}
	}()
	e, err := openPersonalEndpoints()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &personalServer{
		ctx: ctx, cancel: cancel, account: a, apps: cfg.Apps, groups: g, direct: direct, null: null, log: log,
		fault:     make(chan error, 1),
		admission: personalAdmission{ctx: ctx, tickets: make(map[string]*personalSession)},
	}
	for i, ep := range e.sockets {
		s.wg.Add(1)
		go s.accept(ep, i == 1)
	}
	profile := "host"
	if cfg.Direct != nil {
		profile = fmt.Sprintf("host and IPv4 direct v%d", cfg.Direct.Version)
	} else if direct != nil {
		profile = "host and disposable direct fixture"
	}
	log.Info("personal daemon ready", "policy", profile, "account", a.Name)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-ticker.C:
			var directErr error
			if direct != nil {
				directErr = direct.verify()
			}
			if healthErr := errors.Join(e.verify(), g.sweep(false), directErr); healthErr != nil {
				s.fail(healthErr)
			}
		}
	}
	s.admission.close()
	cancel()
	err = e.close()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		safeClose = false // still referenced; process exit closes descriptions
		err = errors.Join(err, errors.New("shutdown incomplete; retaining cgroups, launch outcomes may be indeterminate"))
	}
	select {
	case fault := <-s.fault:
		err = errors.Join(err, fault)
	default:
	}
	return err
}

func (s *personalServer) fail(err error) {
	select {
	case s.fault <- err:
	default:
	}
	s.cancel()
}

func (s *personalServer) accept(ep personalEndpoint, admin bool) {
	defer s.wg.Done()
	slots := make(chan struct{}, 16)
	for s.ctx.Err() == nil {
		conn, err := ep.ln.AcceptUnix()
		if err != nil {
			if s.ctx.Err() == nil {
				s.fail(err)
			}
			return
		}
		select {
		case slots <- struct{}{}:
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() { <-slots }()
				defer conn.Close()
				stop := context.AfterFunc(s.ctx, func() { _ = conn.SetDeadline(time.Now()) })
				defer stop()
				s.serve(conn, admin)
			}()
		default:
			conn.Close()
		}
	}
}

type personalRequest struct {
	op, ticket string
	launch     personalLaunch
}

func (s *personalServer) authorize(admin bool, peer personalPeer, req []string) (personalRequest, error) {
	denied := errors.New("request refused on this authority channel")
	if len(req) == 0 {
		return personalRequest{}, denied
	}
	if admin {
		if peer.cred.Uid != 0 {
			return personalRequest{}, denied
		}
		switch {
		case req[0] == personalApproval && len(req) == 2 && personalValidTicket(req[1]):
			return personalRequest{op: personalApproval, ticket: req[1]}, nil
		case req[0] == personalRoot && len(req) >= 3 && personalArgv(req[2:], false):
			if err := checkPersonalLaunchPolicy(req[1]); err != nil {
				return personalRequest{}, err
			}
			return personalRequest{op: personalRoot, launch: personalLaunch{
				argv: slices.Clone(req[2:]), account: personalAccount{Name: "root", Home: "/root"},
			}}, nil
		}
		return personalRequest{}, denied
	}
	a := s.account
	if peer.cred.Uid == 0 || peer.cred.Uid != a.UID || peer.cred.Gid != a.GID || !slices.Equal(peer.groups, a.Groups) {
		return personalRequest{}, denied
	}
	op := req[0]
	foreground := true
	switch op {
	case personalConfiguredForeground:
		op = personalConfigured
	case personalPendingForeground:
		op = personalPending
	default:
		foreground = false
	}
	switch {
	case op == personalConfigured && len(req) >= 2 && personalKey.MatchString(req[1]):
		app, ok := s.apps[req[1]]
		if !ok {
			break
		}
		var argv []string
		trusted := false
		valid := false
		switch {
		case app.Program != "":
			argv = append([]string{app.Program}, req[2:]...)
			valid = personalArgv(argv, true)
			trusted = true
		case len(req) == 2:
			argv = slices.Clone(app.Argv)
			valid = personalArgv(argv, true)
		}
		if !valid {
			break
		}
		if err := checkPersonalLaunchPolicy(app.Policy); err != nil && !(app.Policy == "direct" && s.direct != nil) {
			return personalRequest{}, err
		}
		return personalRequest{op: personalConfigured, launch: personalLaunch{argv: argv, account: a, policy: app.Policy, foreground: foreground, trusted: trusted}}, nil
	case op == personalPending && len(req) >= 3 && personalArgv(req[2:], false):
		if err := checkPersonalLaunchPolicy(req[1]); err != nil {
			return personalRequest{}, err
		}
		return personalRequest{op: personalPending, launch: personalLaunch{argv: slices.Clone(req[2:]), account: a, foreground: foreground}}, nil
	}
	return personalRequest{}, denied
}

func (s *personalServer) serve(conn *net.UnixConn, admin bool) {
	initial := time.Now().Add(2 * time.Second)
	if err := conn.SetDeadline(initial); err != nil {
		return
	}
	peer, err := getPersonalPeer(conn, !admin)
	if err != nil {
		_ = personalSend(conn, "refused", err.Error())
		return
	}
	defer peer.close()
	fields, err := personalRead(conn)
	if err != nil {
		return
	}
	req, err := s.authorize(admin, peer, fields)
	if err != nil {
		_ = personalSend(conn, "refused", err.Error())
		return
	}
	timeout := 5 * time.Second
	if req.op == personalPending {
		timeout = personalBudget
	}
	session := &personalSession{op: req.op, peer: peer, deadline: time.Now().Add(timeout), launch: req.launch, conn: conn}
	if err := session.live(); err != nil || s.ctx.Err() != nil {
		return
	}
	if req.op == personalApproval {
		if err := s.admission.approve(req.ticket, session); err != nil {
			_ = personalSend(conn, "refused", err.Error())
		} else {
			_ = personalSend(conn, "approved")
		}
		return
	}
	if req.op == personalPending {
		session.approved = make(chan struct{})
		ticket, err := s.admission.issue(session)
		if err != nil {
			_ = personalSend(conn, "refused", err.Error())
			return
		}
		defer s.admission.revoke(ticket)
		if err := personalSend(conn, "ticket", ticket); err != nil {
			return
		}
		if err := s.awaitApproval(session); err != nil {
			_ = conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			_ = personalSend(conn, "refused", err.Error())
			return
		}
	}
	result := s.launch(session, session.launch)
	if result.status == "foreground-running" {
		s.servePersonalExit(conn, session.exit)
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	if err := personalSend(conn, result.status, result.detail); err != nil && result.status != "refused" {
		s.log.Warn("launch reply lost; requester outcome indeterminate", "daemon_status", result.status)
	}
}

func (s *personalServer) servePersonalExit(conn *net.UnixConn, exit <-chan personalWaitStatus) {
	if err := conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		return
	}
	if err := personalSend(conn, "foreground-running"); err != nil {
		return
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return
	}
	disconnected := make(chan struct{})
	go func() {
		// No messages are allowed after admission. EOF (or unexpected data)
		// frees the request slot; the independent exact reaper remains.
		_, _ = personalRead(conn)
		close(disconnected)
	}()
	select {
	case <-s.ctx.Done():
	case <-disconnected:
	case status := <-exit:
		_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		if status.err != nil {
			_ = personalSend(conn, "indeterminate", "released, could not verify exit")
		} else {
			_ = personalSend(conn, "foreground-exit", strconv.Itoa(status.code))
		}
	}
}

func (s *personalServer) awaitApproval(session *personalSession) error {
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if err := session.live(); err != nil {
			return err
		}
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-session.approved:
			return s.ctx.Err()
		case <-tick.C:
		}
	}
}

func encodePersonalAccount(a personalAccount) (string, error) {
	b, err := json.Marshal(a)
	return string(b), err
}

func decodePersonalAccount(record string, a *personalAccount) error {
	if err := json.Unmarshal([]byte(record), a); err != nil {
		return err
	}
	if a.UID == 0 {
		if a.GID != 0 || len(a.Groups) != 0 || a.Name != "root" || a.Home != "/root" {
			return errors.New("invalid root helper credentials")
		}
		return nil
	}
	badID := func(id uint32) bool { return id == 0 || id == ^uint32(0) }
	if badID(a.UID) || badID(a.GID) || !personalKey.MatchString(a.Name) || !strings.HasPrefix(a.Home, "/") ||
		len(a.Home) > 512 || strings.ContainsRune(a.Home, 0) || len(a.Groups) > 256 ||
		!slices.Equal(a.Groups, normalizedPersonalGroups(a.Groups, a.GID)) || slices.ContainsFunc(a.Groups, badID) {
		return errors.New("invalid nonroot helper credentials")
	}
	return nil
}

func personalWaitFeature() error {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return fmt.Errorf("exact reaping preflight: %w", err)
	}
	defer unix.Close(fd)
	var info unix.Siginfo
	// Our own pidfd is valid and cannot name a child of this process.
	if err := unix.Waitid(unix.P_PIDFD, fd, &info, unix.WEXITED|unix.WNOHANG, nil); err != unix.ECHILD {
		return fmt.Errorf("exact reaping unsupported: %v", err)
	}
	return nil
}

func openPersonalNull() (*os.File, error) {
	fd, err := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR || st.Uid != 0 ||
		unix.Major(uint64(st.Rdev)) != 1 || unix.Minor(uint64(st.Rdev)) != 3 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("unverified detached stdio device: %v", err)
	}
	return os.NewFile(uintptr(fd), "/dev/null"), nil
}
