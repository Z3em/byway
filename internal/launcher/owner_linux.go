package launcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"reflect"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/dkartachov/byway/internal/config"
	"github.com/dkartachov/byway/internal/routing"
)

type owner struct {
	g          config.GuestProfile
	ledger     issuanceRecord
	ledgerPath string
	lastRecord []byte
	cgroup     int
	pinsDir    bool
	classifier socketClassifier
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
	e := routing.ReadInventory()
	if e.Boot != o.ledger.Boot || e.Namespace != o.ledger.NetworkNamespace {
		return e, nil, fmt.Errorf("owner boot or network namespace changed")
	}
	e, found, err := routing.SubtractOwned(e, o.ledger.Installed)
	if err != nil {
		return e, nil, err
	}
	// Even during cleanup, a competing rule, table user or exact mark
	// occupying a reserved slot invalidates the ownership boundary.
	if !routing.ResourcesVacant(o.g.Policy, e) {
		return e, nil, fmt.Errorf("foreign occupancy of reserved resources")
	}
	return e, found, nil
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
		if !(f.Name() == "mark" && o.classifier.mapPinned || f.Name() == "socket" && o.classifier.linkPinned) ||
			!f.Type().IsRegular() {
			return fmt.Errorf("unexpected pin directory object")
		}
	}
	return nil
}

func (o *owner) verifyRouting() (routing.Report, error) {
	e, _, err := o.evidence()
	if err != nil {
		return routing.Report{}, err
	}
	if err = routing.CheckForeign(o.g.Policy, e); err != nil {
		return routing.Report{}, err
	}
	p := routing.Plan("guest", o.g.Policy, e)
	if p.Decision != "propose" || !reflect.DeepEqual(p, o.ledger.Baseline) {
		return p, fmt.Errorf("live foreign evidence or family decision changed")
	}
	return p, nil
}

func (o *owner) verify() (routing.Report, error) {
	if err := o.verifyRecord(); err != nil {
		return routing.Report{}, err
	}
	g, err := config.LoadGuest()
	if err != nil || !reflect.DeepEqual(g, o.g) {
		return routing.Report{}, fmt.Errorf("guest config changed")
	}
	p, err := o.verifyRouting()
	if err != nil {
		return p, err
	}
	if err = o.checkCgroup(); err != nil {
		return routing.Report{}, err
	}
	if err = o.checkPinDir(); err != nil {
		return routing.Report{}, err
	}
	if err = o.classifier.verify(o.cgroup, o.ledger.CgroupInode, o.g.Policy.Mark); err != nil {
		return routing.Report{}, err
	}
	// The planner evaluates the foreign inventory, not ownership. Report those
	// assumptions separately from the verified state of our own objects.
	p.Decision, p.Authority, p.Ownership, p.Resources.State = "verified", "owner", "verified", "owned"
	return p, nil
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
	if err = routing.CheckForeign(o.g.Policy, e); err != nil {
		return err
	}
	p := routing.Plan("guest", o.g.Policy, e)
	if p.Decision != "propose" {
		return fmt.Errorf("guest planner refused; review `byway --plan guest`")
	}
	o.ledger = issuanceRecord{Version: 1, Boot: e.Boot, NetworkNamespace: e.Namespace, UID: o.g.UID, GID: o.g.GID,
		Policy: o.g.Policy, Baseline: p, Desired: routing.DesiredObjects(o.g.Policy, p)}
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
	if err = o.classifier.prepare(o.g.Policy.Mark); err != nil {
		return err
	}
	for i, r := range o.ledger.Desired {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = o.record("preparing", fmt.Sprintf("exclusive add object %d", i)); err != nil {
			return err
		}
		if err = r.Mutate(true); err != nil {
			return routing.ObjectError("add", r, err)
		}
		o.ledger.Installed = append(o.ledger.Installed, r)
		if err = o.record("preparing", fmt.Sprintf("acknowledged add object %d", i)); err != nil {
			return err
		}
	}
	e, seen, err := o.evidence()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(routing.Plan("guest", o.g.Policy, e), p) {
		return fmt.Errorf("foreign evidence changed during staging")
	}
	o.ledger.Installed = seen
	if err = o.record("preparing", "routing readback; attach and pin classifier"); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = o.classifier.attach(o.cgroup, o.ledger.CgroupInode); err != nil {
		return err
	}
	if _, err = o.verify(); err != nil {
		return err
	}
	return o.record("active", "verified initial classifier and routing")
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
	if err := o.verifyRecord(); err != nil {
		return err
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
		if err := o.classifier.verify(o.cgroup, o.ledger.CgroupInode, o.g.Policy.Mark); err != nil {
			return err
		}
	}
	_, seen, err := o.evidence()
	if err != nil {
		return err
	}
	o.ledger.Installed = seen
	for _, kind := range []string{"selector", "exception", "throw", "route"} {
		for i := 0; i < len(o.ledger.Installed); {
			r := o.ledger.Installed[i]
			if r.Kind != kind {
				i++
				continue
			}
			if err = o.record("retiring", fmt.Sprintf("remove verified %s family %d", kind, r.Family)); err != nil {
				return err
			}
			if err = r.Mutate(false); err != nil {
				return routing.ObjectError("delete", r, err)
			}
			o.ledger.Installed = append(o.ledger.Installed[:i], o.ledger.Installed[i+1:]...)
			if _, _, err = o.evidence(); err != nil {
				return err
			}
			if err = o.record("retiring", "removal verified"); err != nil {
				return err
			}
		}
	}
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

func (o *owner) exactChild(broker, pid, pidfd int) bool {
	if !pidfdMatches(pidfd, pid) || !sameNamespaces(pid) ||
		!sameObject("/proc/self/exe", procID(pid, "exe")) || !procCredentials(pid, o.g.UID, o.g.GID, true) {
		return false
	}
	s, e := os.ReadFile(procID(pid, "status"))
	if e != nil || strings.Join(procField(string(s), "PPid"), " ") != strconv.Itoa(broker) {
		return false
	}
	c, e := os.ReadFile(procID(pid, "cgroup"))
	if e != nil || string(c) != "0::/byway-guest\n" {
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
	if _, _, err = expectPacket(conn, "offer", 0, admitTimeout); err != nil {
		return err
	}
	if err = sendPacket(conn, packet{Kind: "cgroup"}, o.cgroup); err != nil {
		return err
	}
	child, fds, err := expectPacket(conn, "child", 3, admitTimeout)
	if err != nil {
		return err
	}
	defer closeFDs(fds)
	if !o.exactChild(broker, child.PID, fds[0]) {
		return fmt.Errorf("exact child placement or credentials not verified")
	}
	p, err := o.verify()
	if err != nil {
		return err
	}
	if err = sendPacket(conn, packet{Kind: "verified", Report: &p}); err != nil {
		return err
	}
	if _, _, err = expectPacket(conn, "release", 0, admitTimeout); err != nil {
		return err
	}
	if _, err = o.verify(); err != nil {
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
	if !pendingConnection(conn) || !pendingConnection(fds[2]) || ctx.Err() != nil ||
		!o.exactChild(broker, child.PID, fds[0]) {
		return fmt.Errorf("child or launch channels lost before release")
	}
	// The owner, not the broker or CLI, performs the one-shot release
	// while this synchronous admission still owns the policy transaction.
	if err = sendPacket(fds[1], packet{Kind: "go"}); err != nil {
		return err
	}
	return sendPacket(conn, packet{Kind: "released"})
}

func runOwner() error {
	if err := adminGuest(); err != nil {
		return err
	}
	g, err := config.LoadGuest()
	if err != nil {
		return err
	}
	lock, err := daemonLock(runtimeDir + "/owner.lock")
	if err != nil {
		return err
	}
	defer unix.Close(lock)
	ctx, stop := signal.NotifyContext(context.Background(), unix.SIGTERM, unix.SIGINT)
	defer stop()
	o := owner{g: g, cgroup: -1, classifier: emptyBPF()}
	defer func() {
		o.classifier.close()
		if o.cgroup >= 0 {
			unix.Close(o.cgroup)
		}
	}()
	if err = o.prepare(ctx); err != nil {
		if len(o.lastRecord) != 0 {
			if e := o.cleanup(); e != nil {
				return fmt.Errorf("preparation failed: %v; cleanup refused or incomplete: %w; discard guest overlay", err, e)
			}
			return fmt.Errorf("preparation failed; verified owned staging removed (issuance retained): %w", err)
		}
		return err
	}
	ln, err := listenDaemon(ownerSock, 0600)
	if err != nil {
		if e := o.cleanup(); e != nil {
			return fmt.Errorf("owner listener failed: %v; cleanup incomplete: %w", err, e)
		}
		return err
	}
	defer unix.Unlink(ownerSock)
	defer unix.Close(ln)
	fmt.Fprintln(os.Stderr, "byway: owner guest ready")
	for ctx.Err() == nil {
		p := []unix.PollFd{{Fd: int32(ln), Events: unix.POLLIN}}
		n, e := unix.Poll(p, 250)
		if e == unix.EINTR || n == 0 && e == nil {
			continue
		}
		if e != nil {
			return fmt.Errorf("owner listener stopped; state retained: %w", e)
		}
		conn, e := acceptDaemon(ln)
		if e == unix.EAGAIN || e == unix.EINTR {
			continue
		}
		if e != nil {
			return fmt.Errorf("owner listener stopped; state retained: %w", e)
		}
		if e = o.admit(ctx, conn); e != nil {
			_ = sendPacket(conn, packet{Kind: "error", Error: e.Error()})
		}
		unix.Close(conn)
	}
	if err = o.cleanup(); err != nil {
		return fmt.Errorf("owner shutdown incomplete: %w; discard guest overlay", err)
	}
	fmt.Fprintln(os.Stderr, "byway: owner guest retired (issuance retained)")
	return nil
}
