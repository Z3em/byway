package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const fixedGrant = "[protected]\nuid=1000\ngid=1000\npreset='direct'\n"

func writeStartupConfig(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "byway.toml")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func startupLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestProtectedConfig(t *testing.T) {
	tests := []struct {
		name, data string
		protected  bool
		valid      bool
	}{
		{"default_off", "interface='example'\napps=['/']\nlegacy_unknown=true\n", false, true},
		{"fixed_grant", fixedGrant, true, true},
		{"no_legacy_interface", "interface=''\n" + fixedGrant, false, false},
		{"no_legacy_apps", "apps=[]\n" + fixedGrant, false, false},
		{"no_legacy_reconcile", "reconcile='0s'\n" + fixedGrant, false, false},
		{"no_m1", fixedGrant + "[m1]\n", false, false},
		{"no_unknown", fixedGrant + "command='/bin/true'\n", false, false},
		{"no_unknown_top_level", "extra=true\n" + fixedGrant, false, false},
		{"no_empty_grant", "[protected]\n", false, false},
		{"no_scalar_grant", "protected=false\n", false, false},
		{"no_duplicate_id", fixedGrant + "uid=1000\n", false, false},
		{"no_duplicate_section", fixedGrant + "[protected]\n", false, false},
		{"no_array_grant", "[[protected]]\nuid=1000\ngid=1000\npreset='direct'\n", false, false},
		{"no_string_id", "[protected]\nuid='1000'\ngid=1000\npreset='direct'\n", false, false},
		{"no_wrong_id", "[protected]\nuid=1001\ngid=1000\npreset='direct'\n", false, false},
		{"no_wrong_group", "[protected]\nuid=1000\ngid=0\npreset='direct'\n", false, false},
		{"no_wrong_preset", "[protected]\nuid=1000\ngid=1000\npreset='host'\n", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := LoadConfig(writeStartupConfig(t, tt.data))
			if (err == nil) != tt.valid {
				t.Fatalf("config=%+v err=%v, expected valid=%v", cfg, err, tt.valid)
			}
			if err == nil && (cfg.Protected != nil) != tt.protected {
				t.Fatalf("unexpected protected selection: %+v", cfg)
			}
		})
	}
}

func TestProtectedReloadRefused(t *testing.T) {
	next, err := LoadConfig(writeStartupConfig(t, fixedGrant))
	if err != nil {
		t.Fatal(err)
	}
	legacy := &Config{Interface: "example"}
	d := NewDaemon("", startupLogger())
	d.config = legacy
	// No routing or process-monitor object: returning past the rejection
	// would enter the legacy mutation path and fail the test.
	d.handleConfigChange(next)
	if d.config != legacy {
		t.Fatal("legacy configuration changed")
	}
	old := &Config{M1: &M1Config{}}
	sameM1 := &Config{M1: old.M1, Protected: next.Protected}
	if err := m1Reload(old, sameM1); err == nil {
		t.Fatal("M1 accepted protected mode on reload")
	}
}

func TestDaemonRunRejectsMixedConfig(t *testing.T) {
	d := NewDaemon(writeStartupConfig(t, "interface='example'\n"+fixedGrant), startupLogger())
	err := d.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "loading config: protected mode cannot be combined with interface") {
		t.Fatalf("mixed config reached mode startup: %v", err)
	}
	if d.config != nil {
		t.Fatal("mixed config was installed")
	}
}

func TestStartupInterlockAndProtectedRefusal(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	acquire := func() (func() error, error) {
		f, err := os.Open(root)
		if err != nil {
			return nil, err
		}
		return flockDaemonRoot(f)
	}
	first, err := acquire()
	if err != nil {
		t.Fatal(err)
	}
	held := true
	defer func() {
		if held {
			_ = first()
		}
	}()
	d := NewDaemon("", startupLogger())
	protected := &Config{Protected: &ProtectedConfig{UID: 1000, GID: 1000, Preset: "direct"}}
	for _, cfg := range []*Config{{}, {M1: &M1Config{}}, protected} {
		if err := d.runLocked(ctx, cfg, acquire); !errors.Is(err, unix.EWOULDBLOCK) {
			t.Fatalf("candidate bypassed interlock: cfg=%+v err=%v", cfg, err)
		}
	}
	if err := first(); err != nil {
		t.Fatal(err)
	}
	held = false
	if err := d.runLocked(ctx, protected, acquire); err == nil || !strings.Contains(err.Error(), "fixed root-owned amd64 offline medium") {
		t.Fatalf("protected must refuse outside the fixed medium: %v", err)
	}
	if d.config != nil || d.nft != nil || d.route != nil || d.procmon != nil || d.reconciler != nil {
		t.Fatal("protected failure initialized legacy state")
	}
	reacquired, err := acquire()
	if err != nil {
		t.Fatalf("protected failure leaked startup lock: %v", err)
	}
	if err := reacquired(); err != nil {
		t.Fatal(err)
	}
}

func TestStartupCancellationReleasesInterlock(t *testing.T) {
	d := NewDaemon("", startupLogger())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	released := false
	err := d.runLocked(ctx, &Config{}, func() (func() error, error) {
		cancel()
		return func() error { released = true; return nil }, nil
	})
	if !errors.Is(err, context.Canceled) || !released || d.config != nil {
		t.Fatalf("canceled startup dispatched or did not unlock: err=%v released=%v", err, released)
	}
}
