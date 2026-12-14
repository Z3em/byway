package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/fsnotify/fsnotify"
)

type Config struct {
	Interface string           `toml:"interface"`
	Reconcile Duration         `toml:"reconcile"`
	Apps      []string         `toml:"apps"`
	M1        *M1Config        `toml:"m1"`
	Protected *ProtectedConfig `toml:"protected"`
}

// ProtectedConfig selects either the fixed offline direct preset or the
// personal host launch profile, exclusively and at startup only.
type ProtectedConfig struct {
	UID           uint32                 `toml:"uid"`
	GID           uint32                 `toml:"gid"`
	Preset        string                 `toml:"preset"`
	Account       string                 `toml:"account"`
	Apps          map[string]PersonalApp `toml:"apps"`
	DirectFixture bool                   `toml:"direct_fixture"`
	Direct        *PersonalDirectConfig  `toml:"direct"`
}

type PersonalDirectConfig struct {
	Version         int    `toml:"version"`
	Interface       string `toml:"interface"`
	Gateway         string `toml:"gateway"`
	DedicatedSource string `toml:"dedicated_source"`
}

type PersonalApp struct {
	Argv    []string `toml:"argv"`
	Program string   `toml:"program"`
	Policy  string   `toml:"policy"`
}

// Duration wraps time.Duration for TOML unmarshaling.
type Duration struct {
	time.Duration
}

func (d *Duration) UnmarshalText(text []byte) error {
	var err error
	d.Duration, err = time.ParseDuration(string(text))
	return err
}

func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return decodeConfig(f)
}

func decodeConfig(r io.Reader) (*Config, error) {
	var cfg Config
	md, err := toml.NewDecoder(r).Decode(&cfg)
	if err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if cfg.Protected != nil {
		// Check presence, not effective values: an empty legacy app list,
		// zero interval, or empty M1 table still makes this a mixed file.
		for _, key := range []string{"interface", "apps", "reconcile", "m1"} {
			if md.IsDefined(key) {
				return nil, fmt.Errorf("protected mode cannot be combined with %s", key)
			}
		}
		if keys := md.Undecoded(); len(keys) != 0 {
			return nil, fmt.Errorf("unknown protected configuration keys: %v", keys)
		}
		if md.IsDefined("protected", "account") || md.IsDefined("protected", "apps") || md.IsDefined("protected", "direct_fixture") || md.IsDefined("protected", "direct") {
			if md.IsDefined("protected", "direct_fixture") && md.IsDefined("protected", "direct") {
				return nil, fmt.Errorf("direct profile and historical fixture are mutually exclusive")
			}
			for _, key := range []string{"uid", "gid", "preset"} {
				if md.IsDefined("protected", key) {
					return nil, fmt.Errorf("personal protected mode cannot include offline %s", key)
				}
			}
			for key, app := range cfg.Protected.Apps {
				if md.IsDefined("protected", "apps", key, "program") && app.Program == "" {
					return nil, fmt.Errorf("personal app %q requires a nonempty program path", key)
				}
			}
			if err := cfg.Protected.validatePersonal(); err != nil {
				return nil, err
			}
			return &cfg, nil
		}
		if p := cfg.Protected; p.UID != 1000 || p.GID != 1000 || p.Preset != "direct" {
			return nil, fmt.Errorf("protected mode requires uid=1000, gid=1000 and preset=\"direct\"")
		}
		return &cfg, nil
	}
	if cfg.Interface == "" {
		return nil, fmt.Errorf("interface is required")
	}
	if len(cfg.Apps) == 0 {
		return nil, fmt.Errorf("at least one app is required")
	}
	for i, app := range cfg.Apps {
		if app == "" {
			return nil, fmt.Errorf("apps[%d]: path is required", i)
		}
		if !filepath.IsAbs(app) {
			return nil, fmt.Errorf("apps[%d]: path must be absolute: %s", i, app)
		}
		// Resolve symlinks so paths match /proc/PID/exe (which returns the real path).
		resolved, err := filepath.EvalSymlinks(app)
		if err != nil {
			return nil, fmt.Errorf("apps[%d]: resolving path %s: %w", i, app, err)
		}
		cfg.Apps[i] = resolved
	}
	if cfg.Reconcile.Duration == 0 {
		cfg.Reconcile.Duration = 5 * time.Second
	}
	if cfg.M1 != nil {
		if keys := md.Undecoded(); len(keys) != 0 {
			return nil, fmt.Errorf("unknown M1 configuration keys: %v", keys)
		}
		if err := cfg.M1.validate(cfg.Reconcile.Duration); err != nil {
			return nil, err
		}
	}
	return &cfg, nil
}

// WatchConfig watches the config file for changes and sends new configs on the returned channel.
// The channel is never closed; it becomes unreachable when ctx is cancelled.
func WatchConfig(ctx context.Context, path string, logger *slog.Logger) <-chan *Config {
	ch := make(chan *Config, 1)

	go func() {
		watcher, err := fsnotify.NewWatcher()
		if err != nil {
			logger.Error("creating config watcher", "err", err)
			return
		}
		defer watcher.Close()

		// Watch the directory (not the file) to handle editors that
		// write to a temp file and rename.
		dir := filepath.Dir(path)
		if err := watcher.Add(dir); err != nil {
			logger.Error("watching config directory", "dir", dir, "err", err)
			return
		}

		base := filepath.Base(path)
		var debounce *time.Timer

		for {
			select {
			case <-ctx.Done():
				if debounce != nil {
					debounce.Stop()
				}
				return
			case event, ok := <-watcher.Events:
				if !ok {
					return
				}
				if filepath.Base(event.Name) != base {
					continue
				}
				if !event.Has(fsnotify.Write) && !event.Has(fsnotify.Create) {
					continue
				}
				if debounce != nil {
					debounce.Stop()
				}
				debounce = time.AfterFunc(100*time.Millisecond, func() {
					if ctx.Err() != nil {
						return
					}
					cfg, err := LoadConfig(path)
					if err != nil {
						logger.Error("reloading config", "err", err)
						return
					}
					logger.Info("config reloaded")
					select {
					case ch <- cfg:
					default:
					}
				})
			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}
				logger.Warn("config watcher error", "err", err)
			}
		}
	}()

	return ch
}
