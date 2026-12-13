package main

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestArgs(t *testing.T) {
	args := []string{"", "; echo hi", "--detach", "--status-fd", "1"}
	got, err := parseArgs(append([]string{"--status-fd", "9", "--detach", "echo"}, args...))
	if err != nil || !reflect.DeepEqual(got, invocation{true, 9, "echo", args}) {
		t.Fatalf("parseArgs = %+v, %v", got, err)
	}
	for _, args := range [][]string{
		nil, {""}, {"--"}, {"--detach", "--detach", "echo"},
		{"--status-fd"}, {"--status-fd", "2", "echo"}, {"--status-fd", "2147483648", "echo"},
		{"--status-fd", "3", "--status-fd", "4", "echo"}, {"--unknown", "echo"},
	} {
		if _, err := parseArgs(args); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
}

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

func TestStatus(t *testing.T) {
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[1])
	closed := false
	defer func() {
		if !closed {
			unix.Close(pipe[0])
		}
	}()
	if err := inheritedStatus(pipe[1]); err == nil {
		t.Fatal("accepted a CLOEXEC descriptor")
	}
	for _, fd := range pipe {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := inheritedStatus(pipe[0]); err == nil {
		t.Fatal("accepted the read end")
	}
	if err := inheritedStatus(pipe[1]); err != nil {
		t.Fatal(err)
	}
	if err := reportHost(pipe[1]); err != nil {
		t.Fatal(err)
	}
	var b [64]byte
	n, err := unix.Read(pipe[0], b[:])
	if err != nil || string(b[:n]) != "byway: policy host\n" {
		t.Fatalf("status: %d bytes, %v", n, err)
	}
	unix.Close(pipe[0])
	closed = true
	if err := reportHost(pipe[1]); !errors.Is(err, unix.EPIPE) {
		t.Fatalf("broken pipe: %v", err)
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
