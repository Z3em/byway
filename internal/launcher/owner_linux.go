package launcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/dkartachov/byway/internal/config"
	"github.com/dkartachov/byway/internal/routing"
)

type owner struct {
	g               config.GuestProfile
	ledger          issuanceRecord
	ledgerPath      string
	lastRecord      []byte
	recordFile      recordFileID
	cgroup          int
	pinsDir         bool
	classifier      socketClassifier
	supervisor      int
	leases          []routeLease
	mu              sync.Mutex
	current         routing.Report
	epoch, until    uint64
	dirty           bool
	witnessSequence uint64
	witnessLost     bool
	uplinkEpoch     uint64
	history         map[uint32]bool
	otherLeases     []routeLease
	otherUntil      uint64
	uncertain       bool
}

func checkedMount(path string, magic int64) (int, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, e
	}
	var fs unix.Statfs_t
	_, err := config.CheckFile(fd, unix.S_IFDIR)
	if err == nil {
		err = unix.Fstatfs(fd, &fs)
	}
	if err == nil && fs.Type != magic {
		err = fmt.Errorf("unexpected filesystem at %s", path)
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func (o *owner) evidence() (routing.Inventory, []routing.RouteObject, error) {
	w, err := o.witness(witnessPacket{Kind: "barrier"})
	if err != nil {
		return routing.Inventory{}, nil, err
	}
	return o.liveEvidence(w)
}

func (o *owner) liveEvidence(w witnessPacket) (routing.Inventory, []routing.RouteObject, error) {
	e := routing.ReadInventory()
	if e.Boot != o.ledger.Boot || e.Namespace != o.ledger.NetworkNamespace {
		return e, nil, fmt.Errorf("owner boot or network namespace changed")
	}
	var found []routing.RouteObject
	var err error
	if o.ledger.Version == 3 {
		all := append([]routing.RouteObject(nil), o.ledger.Installed...)
		if o.ledger.Other != nil {
			all = append(all, o.ledger.Other.Installed...)
		}
		deleted := make(map[uint32][2]bool)
		for _, s := range o.g.Selections {
			deleted[s.Policy.Table] = w.SlotDeleted[s.Slot]
		}
		e, found, err = routing.SubtractSlots(e, all, deleted)
	} else {
		e, found, err = routing.SubtractLive(e, o.ledger.Installed, w.Deleted)
	}
	if err != nil {
		return e, nil, err
	}
	// Even during cleanup, a competing rule, table user or exact mark
	// occupying a reserved slot invalidates the ownership boundary.
	if err = o.checkVacancy(e); err != nil {
		return e, nil, err
	}
	return e, found, routing.VerifyLeaseRoutes(found)
}

func (o *owner) checkVacancy(e routing.Inventory) error {
	if !routing.ResourcesVacant(o.g.Policy, e) {
		return fmt.Errorf("foreign occupancy of reserved resources")
	}
	for _, s := range o.g.Selections {
		if !routing.ResourcesVacant(s.Policy, e) {
			return fmt.Errorf("foreign occupancy of selection %q resources", s.Name)
		}
	}
	return nil
}

func parseUnifiedCgroup(data []byte) (string, error) {
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return "", fmt.Errorf("cgroup file is not newline-terminated")
	}
	for _, b := range data {
		if b >= 0x80 || (b < 0x20 && b != '\n') || b == 0x7f {
			return "", fmt.Errorf("non-ASCII or control byte in cgroup file")
		}
	}
	var unified string
	var seen bool
	for _, line := range strings.Split(string(data[:len(data)-1]), "\n") {
		if line == "" {
			return "", fmt.Errorf("empty cgroup line")
		}
		fields := strings.SplitN(line, ":", 3)
		if len(fields) != 3 {
			return "", fmt.Errorf("invalid cgroup line")
		}
		hierarchy, controllers, path := fields[0], fields[1], fields[2]
		if !canonicalHierarchy(hierarchy) {
			return "", fmt.Errorf("invalid cgroup hierarchy")
		}
		if path == "" || path[0] != '/' {
			return "", fmt.Errorf("invalid cgroup path")
		}
		// Hybrid legacy v1 lines do not alter unified placement, but
		// hierarchy 0 must be unique and its path must be exact.
		if hierarchy == "0" {
			if controllers != "" {
				return "", fmt.Errorf("unified cgroup has controllers")
			}
			if seen {
				return "", fmt.Errorf("duplicate unified cgroup entry")
			}
			unified, seen = path, true
			continue
		}
		// Legacy entries still require a plausible nonempty controller list.
		if controllers == "" {
			return "", fmt.Errorf("legacy cgroup missing controllers")
		}
		for i := 0; i < len(controllers); i++ {
			if controllers[i] <= ' ' {
				return "", fmt.Errorf("invalid legacy cgroup controllers")
			}
		}
	}
	if !seen {
		return "", fmt.Errorf("missing unified cgroup entry")
	}
	return unified, nil
}

func validChildCgroup(data []byte) bool {
	path, err := parseUnifiedCgroup(data)
	return err == nil && path == "/byway-guest"
}

func canonicalHierarchy(s string) bool {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}

func (o *owner) checkCgroup() error {
	var held, named unix.Stat_t
	if unix.Fstat(o.cgroup, &held) != nil || unix.Lstat(guestCgroup, &named) != nil ||
		named.Mode&unix.S_IFMT != unix.S_IFDIR || named.Uid != 0 || named.Mode&0022 != 0 ||
		uint64(held.Dev) != o.ledger.CgroupDev || held.Ino != o.ledger.CgroupInode ||
		held.Dev != named.Dev || held.Ino != named.Ino {
		return fmt.Errorf("owned cgroup identity mismatch")
	}
	return nil
}

func (o *owner) checkPinDir() error {
	if !o.pinsDir {
		return fmt.Errorf("pin directory not established")
	}
	var st unix.Stat_t
	if unix.Lstat(guestPins, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 ||
		st.Mode&0777 != 0700 || uint64(st.Dev) != o.ledger.PinsDev || st.Ino != o.ledger.PinsInode {
		return fmt.Errorf("owned pin directory mismatch")
	}
	files, err := os.ReadDir(guestPins)
	if err != nil {
		return err
	}
	for _, f := range files {
		ok := f.Name() == "mark" && o.classifier.mapPinned || f.Name() == "socket" && o.classifier.linkPinned
		for _, leases := range [][]routeLease{o.leases, o.otherLeases} {
			for _, l := range leases {
				ok = ok || f.Name() == l.Name+"_map" || f.Name() == l.Name+"_prog"
			}
		}
		if !ok || !f.Type().IsRegular() {
			return fmt.Errorf("unexpected pin directory object")
		}
	}
	return nil
}

func (o *owner) verifyProtection() error {
	return o.verifyProtectionMark(o.ledger.Policy.Mark)
}

func (o *owner) verifyProtectionMark(mark uint32) error {
	if err := o.verifyRecord(); err != nil {
		return err
	}
	g, err := config.LoadGuest()
	if err != nil || !reflect.DeepEqual(g, o.g) {
		return fmt.Errorf("guest config changed")
	}
	if err = o.checkCgroup(); err != nil {
		return err
	}
	if err = o.checkPinDir(); err != nil {
		return err
	}
	if err = o.classifier.verify(o.cgroup, o.ledger.CgroupInode, mark); err != nil {
		return err
	}
	for _, leases := range [][]routeLease{o.leases, o.otherLeases} {
		for _, l := range leases {
			if err = l.verify(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o *owner) prepare(ctx context.Context) error {
	cg, err := checkedMount(cgroupRoot, unix.CGROUP2_SUPER_MAGIC)
	if err != nil {
		return err
	}
	defer unix.Close(cg)
	pin, err := checkedMount(bpfRoot, int64(unix.BPF_FS_MAGIC))
	if err != nil {
		return err
	}
	defer unix.Close(pin)
	for _, path := range []string{guestCgroup, guestPins} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("occupied or uninspectable path %s", path)
		}
	}
	if err = querySocketHook(cg, 0); err != nil {
		return err
	}
	e := routing.ReadInventory()
	if e.Boot != "" && e.Namespace != "" {
		o.ledger.Boot, o.ledger.NetworkNamespace = e.Boot, e.Namespace
		if err = o.readHistory(""); err != nil {
			return err
		}
	}
	if o.g.Initial != "" {
		if err = o.checkVacancy(e); err != nil {
			return err
		}
	}
	scope := o.foreignScope()
	if err = routing.CheckForeignScoped(o.g.Policy, e, scope); err != nil {
		return err
	}
	initial, _ := o.selection(o.g.Initial)
	p := o.planGeneration(routeGeneration{Policy: o.g.Policy, Selection: initial.Name}, e)
	if p.Decision != "propose" && !p.CanWaitForUplink() {
		return fmt.Errorf("guest planner refused; review `byway --plan %s`", p.Policy)
	}
	o.ledger = issuanceRecord{Version: 2, Boot: e.Boot, NetworkNamespace: e.Namespace, UID: o.g.UID, GID: o.g.GID,
		routeGeneration: routeGeneration{Policy: o.g.Policy, Acceptance: o.g.Policy.Accept, Selection: initial.Name, Slot: initial.Slot}}
	if initial.Name != "" {
		o.ledger.Version, o.ledger.InitialMark = 3, initial.Policy.Mark
		o.ledger.Snapshot = guestSnapshot(o.g)
		o.ledger.Issued = []uint32{initial.Policy.Mark}
	}
	if err = o.issuePath(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = o.record("preparing", "issue reservation; create protected cgroup"); err != nil {
		return fmt.Errorf("guest reservation not issued; do not remove ledger: %w", err)
	}
	if err = unix.Mkdir(guestCgroup, 0755); err != nil {
		return err
	}
	o.cgroup, err = checkedMount(guestCgroup, unix.CGROUP2_SUPER_MAGIC)
	if err != nil {
		return err
	}
	var st unix.Stat_t
	if err = unix.Fstat(o.cgroup, &st); err != nil {
		return err
	}
	o.ledger.CgroupDev, o.ledger.CgroupInode = uint64(st.Dev), st.Ino
	if err = o.record("preparing", "create pin directory and prepare map/program"); err != nil {
		return err
	}
	if err = unix.Mkdir(guestPins, 0700); err != nil {
		return err
	}
	o.pinsDir = true
	if err = unix.Lstat(guestPins, &st); err != nil {
		return err
	}
	o.ledger.PinsDev, o.ledger.PinsInode = uint64(st.Dev), st.Ino
	if err = o.checkPinDir(); err != nil {
		return err
	}
	if err = o.record("preparing", "pin directory created; prepare and pin map"); err != nil {
		return err
	}
	if err = o.classifier.prepare(o.g.Policy.Mark, o.ledger.Version == 3); err != nil {
		return err
	}
	if err = o.record("preparing", "attach and pin classifier"); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = o.classifier.attach(o.cgroup, o.ledger.CgroupInode); err != nil {
		return err
	}
	if err = o.record("active", "classifier attached; no route generation"); err != nil {
		return err
	}
	return o.reconcile(ctx)
}

func (o *owner) quiescent() error {
	if err := o.checkCgroup(); err != nil {
		return err
	}
	b, err := os.ReadFile(guestCgroup + "/cgroup.events")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if line == "populated 0" {
			return nil
		}
	}
	return fmt.Errorf("cgroup is not quiescent")
}

func (o *owner) cleanup() error {
	if err := o.revoke(); err != nil {
		return err
	}
	if err := o.verifyRecord(); err != nil {
		return err
	}
	if o.uncertain || o.ledger.Other != nil {
		return fmt.Errorf("switch transaction not fully retired")
	}
	if err := o.quiescent(); err != nil {
		return err
	}
	if o.pinsDir {
		if err := o.checkPinDir(); err != nil {
			return err
		}
	}
	if err := o.classifier.verifyPins(o.ledger.CgroupInode); err != nil {
		return err
	}
	if o.classifier.linkPinned {
		if err := o.classifier.verify(o.cgroup, o.ledger.CgroupInode, o.ledger.Policy.Mark); err != nil {
			return err
		}
	}
	if err := o.retireRoutes(); err != nil {
		return err
	}
	var err error
	if err = o.record("retiring", "remove verified classifier pins and cgroup"); err != nil {
		return err
	}
	if err = o.classifier.unpin(o.ledger.CgroupInode); err != nil {
		return err
	}
	if o.pinsDir {
		if err = os.Remove(guestPins); err != nil {
			return err
		}
	}
	if err = o.quiescent(); err != nil {
		return err
	}
	if err = unix.Rmdir(guestCgroup); err != nil {
		return err
	}
	return o.record("retired", "cleanup verified; reservation remains issued")
}

func (o *owner) exactChild(broker, pid, pidfd int, groups []uint32) bool {
	if !pidfdMatches(pidfd, pid) || !sameNamespaces(pid) ||
		!sameObject("/proc/self/exe", procID(pid, "exe")) || !procCredentials(pid, o.g.UID, o.g.GID, true, groups) {
		return false
	}
	s, e := os.ReadFile(procID(pid, "status"))
	if e != nil || strings.Join(procField(string(s), "PPid"), " ") != strconv.Itoa(broker) {
		return false
	}
	c, e := os.ReadFile(procID(pid, "cgroup"))
	if e != nil {
		return false
	}
	if !validChildCgroup(c) {
		return false
	}
	p, e := os.ReadFile(guestCgroup + "/cgroup.procs")
	if e != nil || o.checkCgroup() != nil {
		return false
	}
	for _, entry := range strings.Fields(string(p)) {
		if entry == strconv.Itoa(pid) {
			return pidfdMatches(pidfd, pid)
		}
	}
	return false
}

func (o *owner) admit(ctx context.Context, conn int) error {
	broker, err := verifyPeer(conn, 0, 0, true)
	if err != nil {
		return err
	}
	req, _, err := recvPacket(conn, 0, admitTimeout)
	if err != nil {
		return err
	}
	switch req.Kind {
	case "status", "switch":
		// verifyPeer has already bound the root UID/GID, executable and
		// namespaces to the kernel-authenticated peer.
		return o.control(ctx, conn, req)
	case "offer":
	default:
		return fmt.Errorf("unexpected owner request")
	}
	authority := launchAuthority(o.g)
	if req.Snapshot != authority {
		return fmt.Errorf("broker and owner guest profiles differ")
	}
	if err = checkLaunchAuthority(authority); err != nil {
		return err
	}
	if err = sendPacket(conn, packet{Kind: "cgroup", Snapshot: authority}, o.cgroup); err != nil {
		return err
	}
	child, fds, err := expectPacket(conn, "child", 3, admitTimeout)
	if err != nil {
		return err
	}
	defer closeFDs(fds)
	_, groups, err := verifyPeerGroups(fds[2], o.g.UID, o.g.GID, false, o.g.PreserveGroups)
	if err != nil || !o.exactChild(broker, child.PID, fds[0], groups) {
		return fmt.Errorf("exact child placement or credentials not verified")
	}
	o.mu.Lock()
	err = o.reconcile(ctx)
	var p routing.Report
	var revision uint64
	if err == nil {
		p, revision, err = o.admission()
	}
	o.mu.Unlock()
	if err != nil {
		return err
	}
	if err = sendPacket(conn, packet{Kind: "verified", Report: &p}); err != nil {
		return err
	}
	if _, _, err = expectPacket(conn, "release", 0, admitTimeout); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err = o.reconcile(ctx); err != nil {
		return err
	}
	// Reporting can block. An app removed or rebound during that interval
	// must not be released using the broker's earlier authorization.
	apps, err := config.LoadApps()
	if err != nil {
		return err
	}
	a, ok := apps[child.App]
	if !ok || !a.Direct() || !a.Allows(o.g.UID) || a.Path() != child.Target {
		return fmt.Errorf("direct app authorization changed before release")
	}
	if err = config.ValidateTarget(a.Path()); err != nil {
		return err
	}
	if _, now, err := o.admission(); err != nil || now != revision {
		return fmt.Errorf("verified policy changed or expired before release: %v", err)
	}
	if err = checkLaunchAuthority(authority); err != nil {
		return err
	}
	_, liveGroups, err := verifyPeerGroups(fds[2], o.g.UID, o.g.GID, false, o.g.PreserveGroups)
	if !pendingConnection(conn) || !pendingConnection(fds[2]) || ctx.Err() != nil ||
		err != nil || !slices.Equal(groups, liveGroups) || !o.exactChild(broker, child.PID, fds[0], liveGroups) {
		return fmt.Errorf("child or launch channels lost before release")
	}
	if ctx.Err() != nil || !pidfdMatches(fds[0], child.PID) || !pendingConnection(conn) || !pendingConnection(fds[2]) ||
		!validDeadline(o.until) {
		return fmt.Errorf("child or launch channels lost at release")
	}
	// The owner, not the broker or CLI, performs the one-shot release
	// while this synchronous admission still owns the policy transaction.
	if err = sendPacket(fds[1], packet{Kind: "go", Groups: liveGroups}); err != nil {
		return err
	}
	return sendPacket(conn, packet{Kind: "released"})
}

func runOwnerChild() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("invalid internal owner invocation")
	}
	if err := adminGuest(); err != nil {
		return err
	}
	g, err := config.LoadGuest()
	if err != nil {
		return err
	}
	const supervisor = 3
	peer, err := unix.GetsockoptUcred(supervisor, unix.SOL_SOCKET, unix.SO_PEERCRED)
	var death int32
	_, _, e := unix.Syscall6(unix.SYS_PRCTL, unix.PR_GET_PDEATHSIG, uintptr(unsafe.Pointer(&death)), 0, 0, 0, 0)
	if err != nil || e != 0 || death != int32(unix.SIGKILL) || peer.Uid != 0 || int(peer.Pid) != os.Getppid() ||
		!sameObject("/proc/self/exe", procID(int(peer.Pid), "exe")) {
		return fmt.Errorf("internal owner requires inherited supervisor")
	}
	ctx, stop := signal.NotifyContext(context.Background(), unix.SIGTERM, unix.SIGINT)
	defer stop()
	o := owner{g: g, cgroup: -1, classifier: emptyBPF(), supervisor: supervisor}
	defer func() {
		for _, leases := range [][]routeLease{o.leases, o.otherLeases} {
			for _, l := range leases {
				l.close()
			}
		}
		o.classifier.close()
		if o.cgroup >= 0 {
			unix.Close(o.cgroup)
		}
	}()
	w, err := o.witness(witnessPacket{Kind: "hello"})
	if err != nil {
		return err
	}
	if w.Checkpoint.Revision != 0 {
		if w.Socket.Ino != 0 {
			if got, e := currentSocket(); e != nil || got != w.Socket {
				return fmt.Errorf("supervised listener identity changed: %v", e)
			}
		}
		if err = o.recover(ctx, w); err != nil {
			return fmt.Errorf("supervised adoption refused: %w", err)
		}
	} else if err = o.prepare(ctx); err != nil {
		if len(o.lastRecord) != 0 {
			if e := o.cleanup(); e != nil {
				return fmt.Errorf("preparation failed: %v; cleanup refused or incomplete: %w; discard guest overlay", err, e)
			}
			return fmt.Errorf("preparation failed; verified owned staging removed (issuance retained): %w", err)
		}
		return err
	}
	// Only the worker listens; a dead worker never leaves an accepting
	// backlog in the supervisor while it is stopped.
	ln, err := o.listener(w.Socket)
	if err != nil {
		if e := o.cleanup(); e != nil {
			return fmt.Errorf("owner listener failed: %v; cleanup incomplete: %w", err, e)
		}
		return err
	}
	defer unix.Close(ln)
	fmt.Fprintln(os.Stderr, "byway: owner guest ready")
	return o.serve(ctx, ln)
}

func (o *owner) serve(ctx context.Context, ln int) error {
	defer func() { _ = o.revoke() }()
	watch, err := routing.Watch()
	if err != nil {
		return err
	}
	defer unix.Close(watch)
	done := make(chan struct{}, 1)
	conn := -1
	closeAdmission := func() {
		if conn >= 0 {
			_ = unix.Shutdown(conn, unix.SHUT_RDWR)
			<-done
			unix.Close(conn)
			conn = -1
		}
	}
	defer closeAdmission()
	next := time.Now().Add(250 * time.Millisecond)
	var lastError string
	for ctx.Err() == nil {
		if conn >= 0 {
			select {
			case <-done:
				unix.Close(conn)
				conn = -1
			default:
			}
		}
		listen := ln
		if conn >= 0 {
			listen = -1
		}
		p := []unix.PollFd{{Fd: int32(listen), Events: unix.POLLIN}, {Fd: int32(watch), Events: unix.POLLIN}}
		_, e := unix.Poll(p, 25)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return fmt.Errorf("owner listener stopped; state retained: %w", e)
		}
		if p[1].Revents != 0 || !time.Now().Before(next) {
			if e = routing.DrainWatch(watch, nil); e != nil {
				return e
			}
			next = time.Now().Add(250 * time.Millisecond)
			o.mu.Lock()
			if o.ledger.Phase == "switch-retiring" && !o.uncertain {
				e = o.retryCleanup(ctx)
			} else {
				e = o.reconcile(ctx)
			}
			o.mu.Unlock()
			if e != nil && ctx.Err() == nil && e.Error() != lastError {
				lastError = e.Error()
				fmt.Fprintf(os.Stderr, "byway: owner guest reconciliation: %v\n", e)
			} else if e == nil {
				lastError = ""
			}
		}
		if ctx.Err() != nil || p[0].Revents&unix.POLLIN == 0 {
			continue
		}
		conn, e = acceptDaemon(ln)
		if e == unix.EAGAIN || e == unix.EINTR {
			continue
		}
		if e != nil {
			return fmt.Errorf("owner listener stopped; state retained: %w", e)
		}
		go func(fd int) {
			if e := o.admit(ctx, fd); e != nil {
				_ = sendPacket(fd, packet{Kind: "error", Error: e.Error()})
			}
			done <- struct{}{}
		}(conn)
	}
	closeAdmission()
	if o.ledger.Phase == "switch-retiring" && !o.uncertain {
		// Retirement does not open a new policy. Keep the final selected
		// policy bounded during verified withdrawal of the inactive slot.
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = o.retryCleanup(shutdown)
		cancel()
		if err != nil {
			return fmt.Errorf("owner shutdown incomplete: %w; discard guest overlay", err)
		}
	}
	if err = o.cleanup(); err != nil {
		return fmt.Errorf("owner shutdown incomplete: %w; discard guest overlay", err)
	}
	fmt.Fprintln(os.Stderr, "byway: owner guest retired (issuance retained)")
	return nil
}
