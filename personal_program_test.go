package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

func TestPersonalProgramConfig(t *testing.T) {
	const valid = `
[protected]
account = "desktop"
[protected.apps.app]
program = "/usr/bin/true"
policy = "host"
`
	cfg, err := decodeConfig(strings.NewReader(valid))
	if err != nil || cfg.Protected.Apps["app"].Program != "/usr/bin/true" || cfg.Protected.Apps["app"].Argv != nil {
		t.Fatalf("program config: %+v, %v", cfg, err)
	}
	for name, invalid := range map[string]string{
		"mutually exclusive": `
[protected]
account = "desktop"
[protected.apps.app]
program = "/usr/bin/true"
argv = ["/usr/bin/true"]
policy = "host"
`,
		"empty argv plus program": `
[protected]
account = "desktop"
[protected.apps.app]
program = "/usr/bin/true"
argv = []
policy = "host"
`,
		"empty program plus argv": `
[protected]
account = "desktop"
[protected.apps.app]
program = ""
argv = ["/usr/bin/true"]
policy = "host"
`,
		"relative program":       strings.Replace(valid, `program = "/usr/bin/true"`, `program = "usr/bin/true"`, 1),
		"non-canonical program":  strings.Replace(valid, `program = "/usr/bin/true"`, `program = "/usr/bin/../bin/true"`, 1),
		"trailing slash program": strings.Replace(valid, `program = "/usr/bin/true"`, `program = "/usr/bin/true/"`, 1),
		"neither argv nor program": `
[protected]
account = "desktop"
[protected.apps.app]
policy = "host"
`,
	} {
		if _, err := decodeConfig(strings.NewReader(invalid)); err == nil {
			t.Errorf("accepted invalid program config (%s): %s", name, invalid)
		}
	}
	// A program outside the admin-controlled chain is rejected at config load.
	untrusted := filepath.Join(t.TempDir(), "prog")
	if err := os.WriteFile(untrusted, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	cfgText := strings.Replace(valid, `program = "/usr/bin/true"`, `program = "`+untrusted+`"`, 1)
	if _, err := decodeConfig(strings.NewReader(cfgText)); err == nil {
		t.Error("accepted non-admin-controlled program path")
	}
}

func TestPersonalTailArgs(t *testing.T) {
	valid := []string{"", "space ; $(not executed) *", "--", "--detach", "--flag=1", "u-\U0001F34C"}
	if !personalTailArgs(nil) || !personalTailArgs(valid) {
		t.Fatal("literal tail rejected")
	}
	invalidUTF8 := string([]byte{0xff})
	if utf8.ValidString(invalidUTF8) || personalTailArgs([]string{invalidUTF8}) {
		t.Fatal("invalid UTF-8 accepted as a literal tail")
	}
	if personalTailArgs([]string{"a\x00b"}) {
		t.Fatal("NUL accepted as a literal tail")
	}
	if personalTailArgs(make([]string, 64)) {
		t.Fatal("tail exceeding the executable-plus-argv bound accepted")
	}
	if personalTailArgs(make([]string, 63)) == false {
		t.Fatal("maximal bounded tail rejected")
	}
	oversized := make([]string, 2)
	oversized[0] = strings.Repeat("x", personalMaxArgBytes+1)
	if personalTailArgs(oversized) {
		t.Fatal("oversized literal tail accepted")
	}
}

func TestPersonalProgramAuthority(t *testing.T) {
	s := personalServer{
		account: personalAccount{UID: 1200, GID: 1300, Groups: []uint32{1400}},
		apps: map[string]PersonalApp{
			"fixed":   {Policy: "host", Argv: []string{"/usr/bin/true", "fixed"}},
			"program": {Policy: "host", Program: "/usr/bin/true"},
		},
	}
	user := personalPeer{cred: unix.Ucred{Uid: 1200, Gid: 1300}, groups: []uint32{1400}}
	root := personalPeer{cred: unix.Ucred{Uid: 0}}
	for _, tt := range []struct {
		peer    personalPeer
		req     []string
		wantOp  string
		wantArg []string
		trusted bool
	}{
		{user, []string{personalConfigured, "fixed"}, personalConfigured, []string{"/usr/bin/true", "fixed"}, false},
		{user, []string{personalConfigured, "fixed", "extra"}, "", nil, false},
		{user, []string{personalConfigured, "program"}, personalConfigured, []string{"/usr/bin/true"}, true},
		{user, []string{personalConfigured, "program", "a", "--", "--detach"}, personalConfigured, []string{"/usr/bin/true", "a", "--", "--detach"}, true},
		{user, []string{personalConfiguredForeground, "program", "a"}, personalConfigured, []string{"/usr/bin/true", "a"}, true},
		{user, []string{personalConfigured, "program", string([]byte{0xff})}, "", nil, false},
		{user, []string{personalConfigured, "unknown"}, "", nil, false},
		{root, []string{personalConfigured, "program"}, "", nil, false},
	} {
		r, err := s.authorize(false, tt.peer, tt.req)
		if r.op != tt.wantOp || (err == nil) != (tt.wantOp != "") || r.launch.trusted != tt.trusted ||
			!slices.Equal(r.launch.argv, tt.wantArg) {
			t.Errorf("req=%v got op=%q argv=%q trusted=%v err=%v", tt.req, r.op, r.launch.argv, r.launch.trusted, err)
		}
	}
	// The configured program tail must not mutate the caller's record.
	tail := []string{personalConfigured, "program", "before"}
	got, err := s.authorize(false, user, tail)
	if err != nil || !slices.Equal(got.launch.argv, []string{"/usr/bin/true", "before"}) {
		t.Fatalf("program tail: %+v, %v", got, err)
	}
	tail[2] = "after"
	if !slices.Equal(got.launch.argv, []string{"/usr/bin/true", "before"}) {
		t.Fatal("program argv aliased the caller's record")
	}
	// 64 tail arguments exceed the executable-plus-argv bound.
	overflow := append([]string{personalConfigured, "program"}, make([]string, 64)...)
	if r, err := s.authorize(false, user, overflow); err == nil || r.op != "" {
		t.Fatal("oversized program tail accepted")
	}
}

func TestPersonalProgramTrust(t *testing.T) {
	if err := validatePersonalProgram("/usr/bin/true"); err != nil {
		t.Fatalf("canonical admin-controlled program rejected: %v", err)
	}
	for _, program := range []string{"usr/bin/true", "/usr/bin/../bin/true", "/usr/bin/true/"} {
		if err := validatePersonalProgram(program); err == nil {
			t.Errorf("non-canonical program accepted: %s", program)
		}
	}
	untrusted := filepath.Join(t.TempDir(), "prog")
	if err := os.WriteFile(untrusted, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := validatePersonalProgram(untrusted); err == nil {
		t.Error("non-admin-controlled program accepted")
	}
	if path, err := lookupPersonalTarget("/usr/bin/true", true); err != nil || path != "/usr/bin/true" {
		t.Errorf("trusted lookup: %q, %v", path, err)
	}
	if _, err := lookupPersonalTarget(untrusted, true); err == nil {
		t.Error("trusted lookup accepted a non-admin-controlled executable")
	}
}

func TestPersonalCLIProgramTail(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("CLI tail parsing is a nonroot configured-launch path")
	}
	// A valid literal tail is parsed into the configured-launch request
	// verbatim rather than being rejected as a usage error; the daemon
	// would receive it as argv[1:].
	request, path, foreground, err := personalCLIRequest([]string{"app", "a", "--", "--detach"}, false)
	if err != nil || !slices.Equal(request, []string{personalConfigured, "app", "a", "--", "--detach"}) ||
		path != personalUserSock || !foreground {
		t.Fatalf("valid program tail: request=%q path=%q foreground=%v err=%v", request, path, foreground, err)
	}
	// Invalid UTF-8 is rejected before the JSON rewrite could alter it.
	if _, _, _, err := personalCLIRequest([]string{"app", string([]byte{0xff})}, false); err == nil ||
		!strings.Contains(err.Error(), "usage: byway APP") {
		t.Fatalf("invalid UTF-8 tail was not rejected before encoding: %v", err)
	}
}
