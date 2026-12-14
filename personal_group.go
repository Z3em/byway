package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const personalGroupBase = "byway-personal"

type personalGroups struct {
	root, base int
	mu         sync.Mutex
	owned      map[string]*personalGroup
}

type personalGroup struct {
	name   string
	fd     int
	busy   bool // protected by personalGroups.mu
	retain bool // a persistent classifier refers to this exact group
}

var errPersonalGroupIntegrity = errors.New("owned cgroup integrity lost")

func newPersonalGroups() (*personalGroups, error) {
	flags := unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_RDONLY
	root, err := unix.Open(cgroupRoot, flags, 0)
	if err != nil {
		return nil, err
	}
	g := &personalGroups{root: root, base: -1, owned: make(map[string]*personalGroup)}
	if err := personalCgroupFD(root); err != nil {
		unix.Close(root)
		return nil, err
	}
	if err := unix.Mkdirat(root, personalGroupBase, 0755); err != nil {
		unix.Close(root)
		return nil, fmt.Errorf("creating private cgroup parent (never adopt): %w", err)
	}
	g.base, err = unix.Openat(root, personalGroupBase, flags, 0)
	if err != nil {
		unix.Close(root)
		return nil, fmt.Errorf("cannot anchor new cgroup parent; inspect residue: %w", err)
	}
	if err := g.verifyBase(); err != nil {
		unix.Close(g.base)
		unix.Close(root)
		return nil, fmt.Errorf("new cgroup parent not verifiable; inspect residue: %w", err)
	}
	return g, nil
}

func personalCgroupFD(fd int) error {
	if err := personalOwned(fd, unix.S_IFDIR); err != nil {
		return err
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return err
	}
	if fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return errors.New("private placement requires cgroup v2")
	}
	return nil
}

func personalSameAt(parent int, name string, fd int) error {
	var anchor, current unix.Stat_t
	if err := unix.Fstat(fd, &anchor); err != nil {
		return err
	}
	if err := unix.Fstatat(parent, name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if anchor.Dev != current.Dev || anchor.Ino != current.Ino {
		return errors.New("anchored object no longer owns its pathname")
	}
	return nil
}

func (g *personalGroups) verifyBase() error {
	if err := personalCgroupFD(g.base); err != nil {
		return err
	}
	var root unix.Stat_t
	if err := unix.Stat(cgroupRoot, &root); err != nil {
		return err
	}
	var anchor unix.Stat_t
	if err := unix.Fstat(g.root, &anchor); err != nil {
		return err
	}
	if root.Dev != anchor.Dev || root.Ino != anchor.Ino {
		return errors.New("cgroup root anchor changed")
	}
	if err := personalSameAt(g.root, personalGroupBase, g.base); err != nil {
		return err
	}
	return errors.Join(verifyPersonalControl(g.root), verifyPersonalControl(g.base))
}

func (g *personalGroups) verify(p *personalGroup) error {
	if err := g.verifyBase(); err != nil {
		return err
	}
	if err := personalCgroupFD(p.fd); err != nil {
		return err
	}
	if err := personalSameAt(g.base, p.name, p.fd); err != nil {
		return err
	}
	if err := verifyPersonalControl(p.fd); err != nil {
		return err
	}
	fd, err := unix.Openat(p.fd, "cgroup.type", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var b [32]byte
	n, err := unix.Read(fd, b[:])
	if err != nil || string(b[:n]) != "domain\n" {
		return fmt.Errorf("private launch cgroup is not an ordinary domain: %v", err)
	}
	return nil
}

func verifyPersonalControl(dir int) error {
	for _, file := range []string{"cgroup.procs", "cgroup.threads", "cgroup.subtree_control"} {
		fd, err := unix.Openat(dir, file, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		err = personalOwned(fd, unix.S_IFREG)
		unix.Close(fd)
		if err != nil {
			return err
		}
	}
	return nil
}

func (g *personalGroups) create() (*personalGroup, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.owned) >= 32 {
		return nil, errors.New("private launch cgroup capacity reached")
	}
	if err := g.verifyBase(); err != nil {
		return nil, errors.Join(errPersonalGroupIntegrity, err)
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	name := hex.EncodeToString(b[:])
	if err := unix.Mkdirat(g.base, name, 0755); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(g.base, name, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_RDONLY, 0)
	if err != nil {
		return nil, errors.Join(errPersonalGroupIntegrity, fmt.Errorf("cannot anchor new launch cgroup; inspect residue: %w", err))
	}
	p := &personalGroup{name: name, fd: fd, busy: true}
	g.owned[name] = p
	return p, nil
}

func (g *personalGroups) idle(p *personalGroup) {
	g.mu.Lock()
	defer g.mu.Unlock()
	p.busy = false
}

func (p *personalGroup) cleanupVeto(stopping bool) (bool, error) {
	if p.retain {
		if stopping {
			return true, fmt.Errorf("retaining classifier-owned cgroup %s: socket quiescence not established", p.name)
		}
		return true, nil
	}
	return p.busy, nil
}

func (g *personalGroups) sweep(stopping bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	var result error
	if err := g.verifyBase(); err != nil {
		return err
	}
	for name, p := range g.owned {
		if veto, err := p.cleanupVeto(stopping); veto {
			result = errors.Join(result, err)
			continue
		}
		if err := personalSameAt(g.base, p.name, p.fd); err != nil {
			result = errors.Join(result, err)
			continue
		}
		// The kernel, not an earlier population readback, decides whether
		// the owned group is empty. Never signal or move a released app.
		err := unix.Unlinkat(g.base, p.name, unix.AT_REMOVEDIR)
		switch {
		case err == nil:
			_ = unix.Close(p.fd)
			delete(g.owned, name)
		case !stopping && (errors.Is(err, unix.EBUSY) || errors.Is(err, unix.ENOTEMPTY)):
		default:
			result = errors.Join(result, fmt.Errorf("retaining cgroup %s: %w", name, err))
		}
	}
	return result
}

func (g *personalGroups) close() error {
	err := g.sweep(true)
	if err == nil {
		err = unix.Unlinkat(g.root, personalGroupBase, unix.AT_REMOVEDIR)
	}
	for _, p := range g.owned {
		unix.Close(p.fd)
	}
	unix.Close(g.base)
	unix.Close(g.root)
	return err
}

func (p *personalGroup) procRecord() string { return "0::/" + personalGroupBase + "/" + p.name + "\n" }

// On hybrid systems proc also lists legacy hierarchies. Only the single
// unified record proves placement in our verified cgroup v2 mount.
func personalPlacementMatches(record, expected string) bool {
	if !strings.HasPrefix(expected, "0::/") || !strings.HasSuffix(record, "\n") {
		return false
	}
	found := false
	for _, line := range strings.Split(strings.TrimSuffix(record, "\n"), "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) != 3 || !strings.HasPrefix(fields[2], "/") {
			return false
		}
		hierarchy, err := strconv.ParseUint(fields[0], 10, 32)
		if err != nil {
			return false
		}
		if hierarchy == 0 {
			if found || line+"\n" != expected {
				return false
			}
			found = true
		} else if fields[1] == "" {
			return false
		}
	}
	return found
}

func checkPersonalPlacement(pid int, pidfd int, expected string) error {
	if err := v10CheckPidfd(pidfd); err != nil {
		return err
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return fmt.Errorf("reading initial cgroup placement: %w", err)
	}
	if !personalPlacementMatches(string(b), expected) {
		return errors.New("initial unified cgroup placement not verified")
	}
	// A numeric path is only read while bracketed by the spawn pidfd, never
	// used for authority if the exact child has exited or for signaling.
	return v10CheckPidfd(pidfd)
}

func validPersonalPlacement(record string) bool {
	name, ok := strings.CutPrefix(record, "0::/"+personalGroupBase+"/")
	if !ok || len(name) != 33 || name[32] != '\n' {
		return false
	}
	_, err := hex.DecodeString(name[:32])
	return err == nil
}
