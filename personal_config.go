package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	personalMaxRecord   = 16384
	personalMaxArgv     = 64
	personalMaxArgBytes = 6000
	personalPath        = "/usr/bin:/bin"
)

var personalKey = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$`)

func personalArgv(argv []string, absolute bool) bool {
	if len(argv) == 0 || len(argv) > personalMaxArgv || argv[0] == "" ||
		(strings.Contains(argv[0], "/") && !filepath.IsAbs(argv[0])) ||
		(absolute && !filepath.IsAbs(argv[0])) {
		return false
	}
	size := 0
	for _, s := range argv {
		size += len(s)
		if size > personalMaxArgBytes || strings.ContainsRune(s, 0) || !utf8.ValidString(s) {
			return false
		}
	}
	wire, err := json.Marshal(argv)
	return err == nil && len(wire) <= personalMaxRecord-personalMaxArgBytes
}

// personalTailArgs reports whether caller-supplied invocation arguments for a
// configured program are bounded literal UTF-8 strings safe to JSON-encode
// without alteration. The program itself occupies argv[0], so the tail is
// argv[1:]. The daemon re-validates the full argv on the wire; this only
// rejects inputs that would otherwise be rewritten during encoding.
func personalTailArgs(tail []string) bool {
	if len(tail)+1 > personalMaxArgv {
		return false
	}
	size := 0
	for _, s := range tail {
		size += len(s)
		if size > personalMaxArgBytes || strings.ContainsRune(s, 0) || !utf8.ValidString(s) {
			return false
		}
	}
	return true
}

func (p *ProtectedConfig) validatePersonal() error {
	if p.DirectFixture && newPersonalDirectFixture == nil {
		return errPersonalDirectUnavailable
	}
	if !personalKey.MatchString(p.Account) || len(p.Apps) == 0 || len(p.Apps) > 128 {
		return fmt.Errorf("personal protected mode requires one account and 1–128 configured apps")
	}
	if p.Direct != nil {
		if err := p.Direct.validate(); err != nil {
			return err
		}
	}
	hasDirect := false
	for k, app := range p.Apps {
		if !personalKey.MatchString(k) {
			return fmt.Errorf("personal app %q requires a valid key", k)
		}
		switch {
		case app.Program != "":
			if app.Argv != nil {
				return fmt.Errorf("personal app %q: program and argv are mutually exclusive", k)
			}
			if err := validatePersonalProgram(app.Program); err != nil {
				return fmt.Errorf("personal app %q: %w", k, err)
			}
		case personalArgv(app.Argv, true):
		default:
			return fmt.Errorf("personal app %q requires a valid fixed argv or an absolute program", k)
		}
		hasDirect = hasDirect || app.Policy == "direct"
		if err := checkPersonalLaunchPolicy(app.Policy); err != nil && !((p.DirectFixture || p.Direct != nil) && app.Policy == "direct") {
			return fmt.Errorf("personal app %q: %w", k, err)
		}
	}
	if p.Direct != nil && !hasDirect {
		return fmt.Errorf("direct profile requires at least one configured direct app")
	}
	return nil
}

// validatePersonalProgram verifies that a configured program is a canonical,
// admin-controlled executable reached only through admin-controlled parents.
// It reuses the root path chain applied at launch, but does not pin an inode;
// the launch-time resolution re-verifies the exact path it execs.
func validatePersonalProgram(program string) error {
	if !filepath.IsAbs(program) {
		return errors.New("program must be an absolute path")
	}
	if filepath.Clean(program) != program {
		return errors.New("program path must be canonical before resolving symlinks")
	}
	if _, err := personalRootTarget(program, 0); err != nil {
		return fmt.Errorf("program is not an admin-controlled executable: %w", err)
	}
	return nil
}

func directIPv4(text string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(text)
	return ip, err == nil && ip.Is4() && ip.IsGlobalUnicast() && ip.As4()[0] != 0 && ip.As4()[0] < 240
}

func (p PersonalDirectConfig) validate() error {
	switch p.Version {
	case 1:
		// Explicit pins: the administrator names the uplink, the on-link
		// gateway, and the provisioned dedicated source. This is unchanged.
	case 2:
		// Discovery: gateway and dedicated_source become optional pins. The
		// uplink name still must be able to carry the IFA_LABEL marker that
		// designates the dedicated source.
	case 3:
		// Shared-IP discovery: the interface name only. The single ordinary
		// primary IPv4 and its existing on-link default gateway are
		// discovered and pinned; there is no dedicated /32, label, or pin.
	case 4:
		// Best-effort shared-IP: the same interface-only discovery and
		// pinned source/gateway as v3, but with relaxed firewall admission.
		// Launch authorization, placement, and the useful guards are
		// unchanged; only the blanket foreign-firewall rejection is relaxed.
	default:
		return fmt.Errorf("unsupported personal direct profile version %d (want 1, 2, 3, or 4)", p.Version)
	}
	if !personalKey.MatchString(p.Interface) || len(p.Interface) >= unix.IFNAMSIZ || p.Interface == "lo" {
		return fmt.Errorf("direct profile requires an explicit uplink interface name")
	}
	if p.Version == 1 {
		src, srcOK := directIPv4(p.DedicatedSource)
		gw, gwOK := directIPv4(p.Gateway)
		if !srcOK || !gwOK || src == gw {
			return fmt.Errorf("direct profile requires distinct unicast IPv4 gateway and dedicated_source")
		}
		return nil
	}
	if p.Version == 3 || p.Version == 4 {
		if p.Gateway != "" || p.DedicatedSource != "" {
			return fmt.Errorf("direct profile v%d is shared-IP and takes only an interface (gateway and dedicated_source are discovered)", p.Version)
		}
		return nil
	}
	if err := directSourceLabelOK(p.Interface); err != nil {
		return err
	}
	var gw, src netip.Addr
	if p.Gateway != "" {
		var ok bool
		if gw, ok = directIPv4(p.Gateway); !ok {
			return fmt.Errorf("direct profile v2 gateway pin must be a unicast IPv4 address")
		}
	}
	if p.DedicatedSource != "" {
		var ok bool
		if src, ok = directIPv4(p.DedicatedSource); !ok {
			return fmt.Errorf("direct profile v2 dedicated_source pin must be a unicast IPv4 address")
		}
	}
	if p.Gateway != "" && p.DedicatedSource != "" && gw == src {
		return fmt.Errorf("direct profile requires distinct unicast IPv4 gateway and dedicated_source")
	}
	return nil
}

// Walk from the actual root without following symlinks. Each parent must be
// admin-controlled before using it as a lookup anchor.
func personalTrustedOpen(path string, leafFlags int, typ uint32) (*os.File, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	flags := unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := personalOwned(fd, unix.S_IFDIR); err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		nextFlags, nextType := flags, uint32(unix.S_IFDIR)
		last := i == len(parts)-1
		if last {
			nextFlags, nextType = leafFlags|unix.O_NOFOLLOW|unix.O_CLOEXEC, typ
		}
		next, err := unix.Openat(fd, part, nextFlags, 0)
		if err != nil {
			return nil, err
		}
		_ = unix.Close(fd)
		fd = next
		if err := personalOwned(fd, nextType); err != nil {
			return nil, err
		}
	}
	f := os.NewFile(uintptr(fd), path)
	fd = -1
	return f, nil
}

func personalOwned(fd int, typ uint32) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != 0 || st.Mode&0022 != 0 || st.Mode&unix.S_IFMT != typ {
		return fmt.Errorf("object is not admin-controlled (mode %#o, uid %d)", st.Mode, st.Uid)
	}
	return nil
}

func loadPersonalConfig(path string) (*ProtectedConfig, error) {
	f, err := personalTrustedOpen(path, unix.O_RDONLY|unix.O_NONBLOCK, unix.S_IFREG)
	if err != nil {
		return nil, fmt.Errorf("opening trusted personal config: %w", err)
	}
	defer f.Close()
	const max = 256 << 10
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(data) > max {
		return nil, fmt.Errorf("cannot read bounded trusted personal config: %v", err)
	}
	cfg, err := decodeConfig(strings.NewReader(string(data)))
	if err != nil {
		return nil, err
	}
	if cfg.Protected == nil || cfg.Protected.Account == "" {
		return nil, fmt.Errorf("trusted config no longer selects personal protected mode")
	}
	return cfg.Protected, nil
}

type personalAccount struct {
	UID, GID uint32
	Groups   []uint32
	Name     string
	Home     string
}

func personalID(text string) (uint32, error) {
	id, err := strconv.ParseUint(text, 10, 32)
	if err != nil || id == 0 || id == (1<<32)-1 {
		return 0, fmt.Errorf("invalid nonroot account or group ID")
	}
	return uint32(id), nil
}

func resolvePersonalAccount(name string) (personalAccount, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return personalAccount{}, err
	}
	uid, err := personalID(u.Uid)
	if err != nil {
		return personalAccount{}, err
	}
	gid, err := personalID(u.Gid)
	if err != nil {
		return personalAccount{}, err
	}
	groups, err := u.GroupIds()
	if err != nil || len(groups) > 256 || !filepath.IsAbs(u.HomeDir) ||
		len(u.HomeDir) > 512 || strings.ContainsRune(u.HomeDir, 0) || !utf8.ValidString(u.HomeDir) || u.Username != name {
		return personalAccount{}, fmt.Errorf("cannot resolve a bounded, canonical desktop account: %v", err)
	}
	a := personalAccount{UID: uid, GID: gid, Name: name, Home: u.HomeDir}
	for _, text := range groups {
		id, err := personalID(text)
		if err != nil {
			return personalAccount{}, err
		}
		a.Groups = append(a.Groups, id)
	}
	a.Groups = normalizedPersonalGroups(a.Groups, gid)
	return a, nil
}

func normalizedPersonalGroups(groups []uint32, primary uint32) []uint32 {
	sorted := slices.Clone(groups)
	slices.Sort(sorted)
	return slices.DeleteFunc(slices.Compact(sorted), func(g uint32) bool { return g == primary })
}
