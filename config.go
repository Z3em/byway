package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
)

const (
	configPath = "/etc/byway/config.toml"
	maxConfig  = 64 * 1024
)

type app struct {
	path   string
	uids   map[uint32]bool
	direct bool
}

func loadConfig() (map[string]app, error) {
	fd, err := openTrusted(configPath)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), configPath)
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil {
		return nil, err
	}
	return parseConfig(string(data))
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
		if !ok || !canonicalPath(path) {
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
