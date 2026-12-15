package config

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestConfig(t *testing.T) {
	const good = "version = 1\n[apps.echo]\npath = '/usr/bin/echo'\npolicy = 'host'\nuids = [65534]\n"
	apps, err := parseConfig(good)
	if err != nil || apps["echo"].path != "/usr/bin/echo" || !apps["echo"].uids[65534] || apps["echo"].uids[65533] {
		t.Fatalf("parseConfig = %+v, %v", apps, err)
	}
	for name, input := range map[string]string{
		"legacy":        "interface='eth0'\napps=['/usr/bin/echo']",
		"unknown root":  "extra = 1\n" + good,
		"duplicate key": "version = 1\n" + good,
		"duplicate app": good + "[apps.echo]\n",
		"unknown key":   good + "extra = 1\n",
		"wrong case":    strings.Replace(good, "policy", "POLICY", 1),
		"missing key":   strings.Replace(good, "policy = 'host'\n", "", 1),
		"missing app":   "version = 1",
		"wrong version": strings.Replace(good, "version = 1", "version = 2", 1),
		"direct":        strings.Replace(good, "'host'", "'direct'", 1),
		"policy array":  strings.Replace(good, "'host'", "['host']", 1),
		"root uid":      strings.Replace(good, "65534", "0", 1),
		"negative uid":  strings.Replace(good, "65534", "-1", 1),
		"reserved uid":  strings.Replace(good, "65534", "4294967295", 1),
		"duplicate uid": strings.Replace(good, "65534", "65534, 65534", 1),
		"string uid":    strings.Replace(good, "65534", "'65534'", 1),
		"empty uids":    strings.Replace(good, "65534", "", 1),
		"relative path": strings.Replace(good, "/usr/bin/echo", "usr/bin/echo", 1),
		"dirty path":    strings.Replace(good, "/usr/bin/echo", "/usr/bin/../bin/echo", 1),
		"malformed":     strings.Replace(good, "[65534]", "[65534", 1),
		"invalid UTF-8": good + "# \xff",
		"too large":     good + strings.Repeat(" ", maxConfig),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseConfig(input); err == nil {
				t.Fatal("accepted invalid config")
			}
		})
	}
}

func TestGuestReservationAndBinding(t *testing.T) {
	b, err := os.ReadFile("../../example-guest.toml")
	if err != nil {
		t.Fatal(err)
	}
	g, err := parseGuest(string(b))
	if err != nil || g.UID != 65534 || g.GID != 65534 || g.Policy.Mark != 0xb701 {
		t.Fatalf("%+v %v", g, err)
	}
	for _, bad := range []string{
		strings.Replace(string(b), "reserved = true", "reserved = false", 1),
		strings.Replace(string(b), "uid = 65534", "uid = 0", 1),
		strings.Replace(string(b), "gid = 65534", "gid = 4294967295", 1),
		strings.Replace(string(b), "[accept]", "overrides = []\n[accept]", 1),
		strings.Replace(string(b), "[accept]", "[split]", 1),
	} {
		if _, err := parseGuest(bad); err == nil {
			t.Fatalf("accepted invalid guest profile: %s", bad)
		}
	}
	good := "version=1\n[apps.a]\npath='/usr/bin/grep'\nuids=[65534]\npolicy='direct'\nprofile='guest'\n"
	a, err := parseConfig(good)
	if err != nil || !a["a"].direct {
		t.Fatalf("direct binding refused: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(good, "'guest'", "'default'", 1),
		strings.Replace(good, "profile='guest'", "other='guest'", 1),
		strings.Replace(good, "'direct'", "'host'", 1),
	} {
		if _, err := parseConfig(bad); err == nil {
			t.Fatalf("accepted invalid app binding: %s", bad)
		}
	}
}

func TestELF(t *testing.T) {
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	if err := validateELF(self); err != nil {
		t.Fatalf("rejected native test binary: %v", err)
	}
	if err := validateELF(bytes.NewReader([]byte("#!/bin/sh\nexit 0\n"))); err == nil {
		t.Fatal("accepted script")
	}
}

func TestGuestV3Authority(t *testing.T) {
	p := DirectPolicy{Mark: 101, Table: 101, Priorities: [3]uint32{100, 101, 102},
		AcceptScope: 2, Accept: map[string]string{"fixture": strings.Repeat("a", 64)}}
	q := p
	q.Mark, q.Table, q.Priorities = 202, 202, [3]uint32{200, 201, 202}
	load := func() (map[string]DirectPolicy, error) { return map[string]DirectPolicy{"a": p, "b": q}, nil }
	base := "version=3\nreserved=true\nuid=1234\ngid=1235\ninitial='a'\nselections=['a','b']\n"
	for _, flags := range []string{"", "supplementary_groups='preserve'\n", "environment='desktop'\n",
		"supplementary_groups='preserve'\nenvironment='desktop'\n"} {
		g, err := parseGuestWithPolicies(base+flags, load)
		if err != nil || !g.V3 || g.UID != 1234 || g.GID != 1235 || g.Policy.Mark != 101 ||
			g.PreserveGroups != strings.Contains(flags, "preserve") || g.Desktop != strings.Contains(flags, "desktop") {
			t.Fatalf("parse v3: %+v, %v", g, err)
		}
	}
	v2 := strings.NewReplacer("version=3", "version=2", "1234", "65534", "1235", "65534").Replace(base)
	if g, err := parseGuestWithPolicies(v2, load); err != nil || g.V3 || g.Desktop || g.PreserveGroups {
		t.Fatalf("legacy v2: %+v, %v", g, err)
	}
	for _, bad := range []string{
		v2 + "environment='desktop'\n", v2 + "supplementary_groups='preserve'\n",
		strings.Replace(base, "version=3", "version=2", 1),
		strings.Replace(base, "uid=1234", "uid=0", 1),
		strings.Replace(base, "gid=1235", "gid=4294967295", 1),
		base + "supplementary_groups=[1234]\n", base + "environment=true\n", base + "Environment='desktop'\n",
		base + "environment='inherit'\n", base + "supplementary_groups='strict'\n", base + "extra=true\n",
	} {
		if _, err := parseGuestWithPolicies(bad, load); err == nil {
			t.Fatal("accepted invalid authority")
		}
	}
}

func TestPolicyFile(t *testing.T) {
	b, err := os.ReadFile("../../example-policies.toml")
	if err != nil {
		t.Fatal(err)
	}
	base := string(b)
	legacy, err := parsePolicies(base)
	if err != nil || legacy["guest"].BlockUnavailable {
		t.Fatalf("legacy policy semantics changed: %+v %v", legacy, err)
	}
	blocked, err := parsePolicies(strings.Replace(base, "version = 1", "version = 2", 1))
	if err != nil || !blocked["guest"].BlockUnavailable {
		t.Fatalf("version 2 did not enable blocking: %+v %v", blocked, err)
	}
	if _, err := parsePolicies(base + `
[[policies.guest.split]]
table = 254
device = "vpn"
prefixes = ["128.0.0.0/1","0.0.0.0/1"]
[policies.guest.accept]
socket-writers = "` + strings.Repeat("a", 64) + `"`); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(base, "version = 1", "version = 3", 1),
		strings.Replace(base, "interface =", "Interface =", 1),
		strings.Replace(base, "overrides = []", `overrides = ["203.0.113.2/24"]`, 1),
		strings.Replace(base, "17071", "17771", 1),
		strings.Replace(base, "707", "254", 1),
		strings.Replace(base, "707", "4294968003", 1),
		strings.Replace(base, "0xb701", "0x10000b701", 1),
		strings.Replace(base, "0xb701", "-1", 1),
		base + "\n[policies.guest.accept]\nsocket-writers = \"invalid\"\n",
		base + "\n[[policies.guest.split]]\ntable=254\ndevice=\"vpn\"\nprefixes=[\"128.0.0.0/1\",\"192.0.0.0/2\"]\n",
	} {
		if _, err := parsePolicies(bad); err == nil {
			t.Fatalf("accepted invalid file: %s", bad)
		}
	}
}
