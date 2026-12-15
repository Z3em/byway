package config

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
)

const (
	AppsPath  = "/etc/byway/config.toml"
	maxConfig = 64 * 1024
)

type app struct {
	path   string
	uids   map[uint32]bool
	direct bool
}

func LoadApps() (map[string]app, error) {
	data, err := readTrustedConfig(AppsPath)
	if err != nil {
		return nil, err
	}
	return parseConfig(data)
}

func (a app) Allows(uid uint32) bool { return a.uids[uid] }
func (a app) Path() string           { return a.path }
func (a app) Direct() bool           { return a.direct }

func readTrustedConfig(path string) (string, error) {
	fd, err := OpenTrusted(path)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	return readConfig(f)
}

func readConfig(f *os.File) (string, error) {
	data, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	return string(data), err
}

func parseConfig(data string) (map[string]app, error) {
	if len(data) > maxConfig {
		return nil, fmt.Errorf("config exceeds %d bytes", maxConfig)
	}
	if !utf8.ValidString(data) {
		return nil, fmt.Errorf("config is not UTF-8")
	}
	// Decode into maps so schema keys must match exactly (including case).
	var doc map[string]any
	if _, err := toml.Decode(data, &doc); err != nil {
		return nil, err
	}
	version, ok := doc["version"].(int64)
	if !ok || version != 1 || len(doc) != 2 {
		return nil, fmt.Errorf("expected version = 1 and apps")
	}
	tables, ok := doc["apps"].(map[string]any)
	if !ok || len(tables) == 0 {
		return nil, fmt.Errorf("expected at least one app table")
	}
	apps := make(map[string]app, len(tables))
	for name, value := range tables {
		table, ok := value.(map[string]any)
		if !ok || name == "" || strings.HasPrefix(name, "-") || strings.ContainsRune(name, 0) {
			return nil, fmt.Errorf("invalid app table %q", name)
		}
		path, ok := table["path"].(string)
		if !ok || !CanonicalPath(path) {
			return nil, fmt.Errorf("app %q requires a canonical absolute path", name)
		}
		policy, _ := table["policy"].(string)
		profile, _ := table["profile"].(string)
		direct := policy == "direct" && profile == "guest" && len(table) == 4
		if !direct && (policy != "host" || len(table) != 3) {
			return nil, fmt.Errorf("app %q requires host or direct with profile guest", name)
		}
		list, ok := table["uids"].([]any)
		if !ok || len(list) == 0 {
			return nil, fmt.Errorf("app %q requires a nonempty UID list", name)
		}
		uids := make(map[uint32]bool, len(list))
		for _, raw := range list {
			// Linux reserves (uid_t)-1.
			n, ok := raw.(int64)
			if !ok || n <= 0 || n >= (1<<32)-1 || uids[uint32(n)] {
				return nil, fmt.Errorf("app %q has an invalid or duplicate UID", name)
			}
			uids[uint32(n)] = true
		}
		apps[name] = app{path: path, uids: uids, direct: direct}
	}
	return apps, nil
}

const guestConfigPath = "/etc/byway/guest.toml"

type GuestProfile struct {
	UID, GID       uint32
	Policy         DirectPolicy
	Initial        string
	Selections     []Selection
	V3             bool `json:"-"`
	PreserveGroups bool `json:"-"`
	Desktop        bool `json:"-"`
}

type Selection struct {
	Name   string
	Policy DirectPolicy
	Slot   int
}

func LoadGuest() (GuestProfile, error) {
	data, err := readTrustedConfig(guestConfigPath)
	if err != nil {
		return GuestProfile{}, err
	}
	return parseGuestWithPolicies(data, LoadPolicies)
}

func parseGuest(data string) (GuestProfile, error) {
	return parseGuestWithPolicies(data, nil)
}

func parseGuestWithPolicies(data string, load func() (map[string]DirectPolicy, error)) (g GuestProfile, err error) {
	if len(data) > maxConfig || !utf8.ValidString(data) {
		return g, fmt.Errorf("invalid guest config size or encoding")
	}
	var m map[string]any
	if _, err := toml.Decode(data, &m); err != nil {
		return g, err
	}
	uid, uok := Uint32(m["uid"])
	gid, gok := Uint32(m["gid"])
	if (m["version"] != int64(1) && m["version"] != int64(2) && m["version"] != int64(3)) || m["reserved"] != true ||
		!uok || !gok || uid == 0 || gid == 0 || uid == ^uint32(0) || gid == ^uint32(0) {
		return g, fmt.Errorf("guest requires version 1, 2 or 3, explicit reservation and non-root uid/gid")
	}
	g.UID, g.GID = uid, gid
	version := m["version"]
	for _, k := range []string{"version", "reserved", "uid", "gid"} {
		delete(m, k)
	}
	if version == int64(2) || version == int64(3) {
		g.V3 = version == int64(3)
		if g.V3 {
			for _, opt := range []struct {
				key, value string
				enable     *bool
			}{{"supplementary_groups", "preserve", &g.PreserveGroups}, {"environment", "desktop", &g.Desktop}} {
				if v, present := m[opt.key]; present {
					if v != opt.value {
						return g, fmt.Errorf("unsupported guest %s", opt.key)
					}
					*opt.enable = true
					delete(m, opt.key)
				}
			}
		}
		initial, _ := m["initial"].(string)
		names, _ := m["selections"].([]any)
		if load == nil || !g.V3 && (uid != 65534 || gid != 65534) || len(m) != 2 || !ValidPolicyName(initial) || len(names) < 2 || len(names) > 64 {
			return g, fmt.Errorf("invalid named guest profile")
		}
		policies, err := load()
		if err != nil {
			return g, err
		}
		return resolveGuest(g, initial, names, policies)
	}
	for k := range m {
		if !strings.Contains(" interface mark table priorities accept accept_scope ", " "+k+" ") {
			return g, fmt.Errorf("unsupported guest policy setting")
		}
	}
	p, err := parsePolicy(m)
	g.Policy = p
	return g, err
}

func resolveGuest(g GuestProfile, initial string, names []any, policies map[string]DirectPolicy) (GuestProfile, error) {
	type slot struct {
		table      uint32
		priorities [3]uint32
	}
	var slots []slot
	marks := make(map[uint32]bool)
	g.Initial = initial
	blockSet := false
	for _, entry := range names {
		name, _ := entry.(string)
		p, ok := policies[name]
		if !ok || p.Mark == 0 || marks[p.Mark] || p.AcceptScope != 2 || len(p.Accept) == 0 || len(p.Overrides) != 0 || len(p.Split) != 0 {
			return GuestProfile{}, fmt.Errorf("invalid or duplicate guest selection %q", name)
		}
		if len(g.Selections) == 0 {
			blockSet = p.BlockUnavailable
		} else if p.BlockUnavailable != blockSet {
			return GuestProfile{}, fmt.Errorf("guest selections mix ambient and blocked missing-family semantics")
		}
		marks[p.Mark] = true
		s := slot{p.Table, p.Priorities}
		i := 0
		for ; i < len(slots) && slots[i] != s; i++ {
			if slots[i].table == s.table {
				return GuestProfile{}, fmt.Errorf("guest slots share a table")
			}
			for _, a := range slots[i].priorities {
				for _, b := range s.priorities {
					if a == b {
						return GuestProfile{}, fmt.Errorf("guest slots share a priority")
					}
				}
			}
		}
		if i == len(slots) {
			slots = append(slots, s)
		}
		g.Selections = append(g.Selections, Selection{name, p, i})
		if name == initial {
			g.Policy = p
		}
	}
	if g.Policy.Mark == 0 || len(slots) != 2 {
		return GuestProfile{}, fmt.Errorf("guest requires a listed initial selection and exactly two routing slots")
	}
	return g, nil
}

func LoadPolicies() (map[string]DirectPolicy, error) {
	const path = "/etc/byway/policies.toml"
	fd, err := OpenTrusted(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	data, err := readConfig(f)
	if err != nil {
		return nil, err
	}
	policies, err := parsePolicies(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return policies, nil
}

// Direct-routing policy schema shared by profiles and named plans.

type SplitDefault struct {
	Table    uint32
	Device   string
	Prefixes [2]string
}

type DirectPolicy struct {
	Interface        string
	Mark, Table      uint32
	Priorities       [3]uint32
	Overrides        []string
	Split            []SplitDefault
	AcceptScope      uint32            `json:",omitempty"`
	Accept           map[string]string `json:"-"`
	BlockUnavailable bool              `json:",omitempty"`
}

var (
	policyName      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,62}$`)
	deviceName      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)
	acceptID        = regexp.MustCompile(`^[a-z][a-z0-9.-]{0,127}$`)
	fingerprintText = regexp.MustCompile(`^(v2-)?[0-9a-f]{64}$`)
)

func Uint32(v any) (uint32, bool) {
	n, ok := v.(int64)
	return uint32(n), ok && n >= 0 && n <= 0xffffffff
}

func ValidPolicyName(name string) bool { return policyName.MatchString(name) }

func policyPrefix(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	return p, err == nil && p.Bits() > 0 && p == p.Masked() && !p.Addr().Is4In6() && p.String() == s
}

func parsePolicies(data string) (map[string]DirectPolicy, error) {
	if len(data) > maxConfig || !utf8.ValidString(data) {
		return nil, fmt.Errorf("invalid policy file size or encoding")
	}
	var doc map[string]any
	if _, err := toml.Decode(data, &doc); err != nil {
		return nil, err
	}
	tables, ok := doc["policies"].(map[string]any)
	version, vok := doc["version"].(int64)
	if !ok || len(tables) == 0 || len(doc) != 2 || !vok || version != 1 && version != 2 {
		return nil, fmt.Errorf("expected version = 1 or 2 and nonempty policies")
	}
	out := make(map[string]DirectPolicy)
	for name, raw := range tables {
		m, ok := raw.(map[string]any)
		if !ok || !ValidPolicyName(name) {
			return nil, fmt.Errorf("invalid policy table %q", name)
		}
		p, err := parsePolicy(m)
		if err != nil {
			return nil, fmt.Errorf("policy %q: %w", name, err)
		}
		if version == 2 {
			p.BlockUnavailable = true
		}
		out[name] = p
	}
	return out, nil
}

func parsePolicy(m map[string]any) (p DirectPolicy, err error) {
	p.Interface, _ = m["interface"].(string)
	var markOK, tableOK bool
	p.Mark, markOK = Uint32(m["mark"])
	p.Table, tableOK = Uint32(m["table"])
	priorities, _ := m["priorities"].([]any)
	if !deviceName.MatchString(p.Interface) || !markOK || p.Mark == 0 || !tableOK || !UsableTable(p.Table) || len(priorities) != 3 {
		return p, fmt.Errorf("requires interface, nonzero mark, non-reserved table and three priorities")
	}
	for i, v := range priorities {
		n, ok := Uint32(v)
		if !ok || n == 0 || n >= 32766 || (i > 0 && n != p.Priorities[i-1]+1) {
			return p, fmt.Errorf("priorities must be consecutive, greater than 0 and below 32766")
		}
		p.Priorities[i] = n
	}
	for k, v := range m {
		switch k {
		case "interface", "mark", "table", "priorities":
		case "overrides":
			a, ok := v.([]any)
			if !ok {
				return p, fmt.Errorf("overrides must be an array")
			}
			for _, item := range a {
				s, _ := item.(string)
				if _, ok := policyPrefix(s); !ok || slices.Contains(p.Overrides, s) {
					return p, fmt.Errorf("invalid or duplicate exact override %q", s)
				}
				p.Overrides = append(p.Overrides, s)
			}
			slices.Sort(p.Overrides)
		case "split":
			a, ok := v.([]map[string]any)
			if !ok || len(a) > 2 {
				return p, fmt.Errorf("split requires array-of-tables, at most one per family")
			}
			for _, m := range a {
				t, ok := Uint32(m["table"])
				d, _ := m["device"].(string)
				pair, _ := m["prefixes"].([]any)
				if len(m) != 3 || !ok || t == p.Table || (t != 254 && !UsableTable(t)) ||
					!deviceName.MatchString(d) || d == p.Interface || len(pair) != 2 {
					return p, fmt.Errorf("invalid split declaration")
				}
				x, _ := pair[0].(string)
				y, _ := pair[1].(string)
				if y < x {
					x, y = y, x
				}
				if !((x == "0.0.0.0/1" && y == "128.0.0.0/1") || (x == "8000::/1" && y == "::/1")) ||
					(len(p.Split) > 0 && strings.Contains(p.Split[0].Prefixes[0], ":") == strings.Contains(x, ":")) {
					return p, fmt.Errorf("split prefixes must be exact complementary /1s, one pair per family")
				}
				p.Split = append(p.Split, SplitDefault{t, d, [2]string{x, y}})
			}
			slices.SortFunc(p.Split, func(a, b SplitDefault) int { return strings.Compare(a.Prefixes[0], b.Prefixes[0]) })
		case "accept_scope":
			n, ok := Uint32(v)
			if !ok || n != 2 {
				return p, fmt.Errorf("accept_scope must be 2 when specified")
			}
			p.AcceptScope = n
		case "accept":
			a, ok := v.(map[string]any)
			if !ok {
				return p, fmt.Errorf("accept must be a table")
			}
			p.Accept = make(map[string]string)
			for id, v := range a {
				s, _ := v.(string)
				if !acceptID.MatchString(id) || !fingerprintText.MatchString(s) {
					return p, fmt.Errorf("invalid acceptance ID or fingerprint")
				}
				p.Accept[id] = s
			}
		default:
			return p, fmt.Errorf("unknown key %q", k)
		}
	}
	for _, s := range p.Accept {
		if strings.HasPrefix(s, "v2-") && p.AcceptScope != 2 {
			return p, fmt.Errorf("v2 acceptance requires accept_scope = 2")
		}
	}
	return p, nil
}

func UsableTable(n uint32) bool { return n > 0 && (n < 253 || n > 255) }
