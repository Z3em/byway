package main

import (
	"encoding/json"
	"fmt"
	"io"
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
	personalMaxRecord = 16384
	personalMaxArgv   = 64
	personalPath      = "/usr/bin:/bin"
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
		if size > 6000 || strings.ContainsRune(s, 0) || !utf8.ValidString(s) {
			return false
		}
	}
	wire, err := json.Marshal(argv)
	return err == nil && len(wire) <= personalMaxRecord-6000
}

func (p *ProtectedConfig) validatePersonal() error {
	if !personalKey.MatchString(p.Account) || len(p.Apps) == 0 || len(p.Apps) > 128 {
		return fmt.Errorf("personal protected mode requires one account and 1–128 configured apps")
	}
	for k, app := range p.Apps {
		if !personalKey.MatchString(k) || app.Policy != "host" || !personalArgv(app.Argv, true) {
			return fmt.Errorf("personal app %q requires a valid key, bounded absolute argv and policy=\"host\"", k)
		}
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
