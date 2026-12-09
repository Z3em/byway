//go:build byway_dualstack_fixture && byway_ipv6_evidence_fixture

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dkartachov/byway/testdata/guest/launchv7"
	"golang.org/x/sys/unix"
)

func dsLaunchV8() bool { return os.Getenv("BYWAY_DUALSTACK_PHASE") == "launch-v8" }

func dsLaunchVersion() string {
	if dsLaunchV8() {
		return "V8"
	}
	return "V7"
}

func dsV8Members(data, group string, controller, holder int) bool {
	if group != "control" {
		return (group == "direct" || group == "host") && data == ""
	}
	want := []string{strconv.Itoa(controller)}
	if holder > 1 {
		want = append(want, strconv.Itoa(holder))
	}
	got := strings.Fields(data)
	slices.Sort(got) // cgroup.procs has no ordering guarantee
	slices.Sort(want)
	return slices.Equal(got, want)
}

func dsV8OrdinaryExit(err error) error {
	var exit *exec.ExitError
	if err == nil {
		return errors.New("v8 ordinary workflow exited before HTTP audit")
	}
	if !errors.As(err, &exit) {
		return errors.New("v8 ordinary workflow wait failed")
	}
	return dsV8OrdinaryStatus(exit.ExitCode())
}

func dsV8OrdinaryStatus(code int) error {
	where := map[int]string{
		-1: "signal", 100: "real/effective/saved UID", 101: "filesystem UID",
		102: "real/effective/saved GID", 103: "filesystem GID",
		104: "supplementary groups", 105: "no-new-privileges",
		106: "capget syscall", 107: "effective/inheritable/permitted capabilities",
		108: "capability bounding set", 109: "ambient capabilities",
		110: "null-device reference", 111: "null stdio",
		112: "descriptor directory open or unexpected FD", 113: "descriptor record format",
		114: "unexpected descriptor entry", 115: "descriptor entry count",
		116: "cgroup membership open or unexpected FD", 117: "cgroup membership read",
		118: "cgroup membership prefix", 119: "fixed profile", 121: "cgroup membership leaf",
		125: "body or status verification", 126: "setpriv or workflow exec",
		127: "dialog, guest runtime loader, or setpriv exec", 230: "native output or child setup",
		231: "guest curl path or ELF interpreter absent", 232: "guest curl exec failed",
		233: "curl signalled", 234: "native curl deadline",
		235: "monotonic clock", 236: "native fork", 237: "native child wait",
		238: "native exact-child kill", 239: "native exact-child reap deadline",
		240: "descriptor directory read", 241: "descriptor directory exhaustion",
		242: "descriptor directory close", 243: "cgroup membership close",
	}[code]
	if code > 130 && code < 230 {
		return fmt.Errorf("v8 ordinary workflow curl exit=%d", code-130)
	}
	if where == "" {
		where = "unclassified (including possible setpriv failure)"
	}
	return fmt.Errorf("v8 ordinary workflow exit=%d stage=%s", code, where)
}

func dsV8Image(pid int, path string) bool {
	running, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	image, e2 := os.Stat(path)
	return err == nil && e2 == nil && os.SameFile(running, image)
}

func dsV8NoHTTP(parent int) error {
	if !dsV8Image(parent, launchv7.Probe) {
		return errors.New("missing timely v8 peer request evidence (workflow image not observable)")
	}
	children := fmt.Sprintf("/proc/%d/task/%d/children", parent, parent)
	b, err := os.ReadFile(children)
	child, parse := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || parse != nil || child <= 1 || !dsV8Image(child, "/usr/bin/curl") {
		return errors.New("missing timely v8 peer request evidence (workflow observed, exact curl child not observable)")
	}
	return errors.New("missing timely v8 peer request evidence (workflow and curl child observed)")
}

var dsV8Endpoint = netip.MustParseAddrPort("192.0.2.99:39666")

func dsV8ProcAddress(s string) (netip.AddrPort, error) {
	addr, port, ok := strings.Cut(s, ":")
	a, e1 := strconv.ParseUint(addr, 16, 32)
	p, e2 := strconv.ParseUint(port, 16, 16)
	if !ok || len(addr) != 8 || len(port) != 4 || e1 != nil || e2 != nil || p == 0 {
		return netip.AddrPort{}, errors.New("invalid v8 proc TCP endpoint")
	}
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], uint32(a))
	return netip.AddrPortFrom(netip.AddrFrom4(b), uint16(p)), nil
}

func dsV8Original(table, inode string) (dsV8Tuple, error) {
	var tuple dsV8Tuple
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[9] != inode {
			continue
		}
		src, e1 := dsV8ProcAddress(f[1])
		dst, e2 := dsV8ProcAddress(f[2])
		if f[3] != "01" || f[7] != "1000" || tuple.src.IsValid() || e1 != nil || e2 != nil || dst != dsV8Endpoint ||
			(src.Addr().String() != "198.51.100.2" && src.Addr().String() != "203.0.113.2") {
			return dsV8Tuple{}, errors.New("invalid or ambiguous v8 TCP row for curl inode")
		}
		tuple = dsV8Tuple{src, dst}
	}
	if !tuple.src.IsValid() {
		return dsV8Tuple{}, errors.New("v8 established TCP row missing for curl inode")
	}
	return tuple, nil
}

type dsV8Socket struct{ fd, inode string }

func dsV8CurlSocket(proc string) (dsV8Socket, dsV8Tuple, error) {
	bad := errors.New("v8 expected exactly one curl socket FD")
	var socket dsV8Socket
	fds, err := os.ReadDir(proc + "/fd")
	if err != nil {
		return socket, dsV8Tuple{}, err
	}
	for _, fd := range fds {
		link, err := os.Readlink(proc + "/fd/" + fd.Name())
		if err != nil {
			return socket, dsV8Tuple{}, err
		}
		if !strings.HasPrefix(link, "socket:") {
			continue
		}
		inode, ok := strings.CutPrefix(link, "socket:[")
		inode, end := strings.CutSuffix(inode, "]")
		n, parse := strconv.ParseUint(inode, 10, 64)
		if socket.fd != "" || !ok || !end || parse != nil || n == 0 {
			return socket, dsV8Tuple{}, bad
		}
		socket = dsV8Socket{fd.Name(), inode}
	}
	if socket.fd == "" {
		return socket, dsV8Tuple{}, bad
	}
	table, err := os.ReadFile(proc + "/net/tcp")
	if err != nil {
		return socket, dsV8Tuple{}, err
	}
	tuple, err := dsV8Original(string(table), socket.inode)
	return socket, tuple, err
}

func dsV8Namespace(ns *os.File, proc string) bool {
	fixture, e1 := ns.Stat()
	child, e2 := os.Stat(proc + "/ns/net")
	controller, e3 := os.Stat("/proc/self/ns/net")
	outer, e4 := os.Stat("/proc/self/fd/3") // checked outer namespace anchor
	return e1 == nil && e2 == nil && e3 == nil && e4 == nil &&
		os.SameFile(fixture, child) && os.SameFile(fixture, controller) && !os.SameFile(fixture, outer)
}

// The peer has read the complete request but cannot reply until this audit
// succeeds. Work comes from the independently checked root-owned directory.
func dsV8Audit(ctx context.Context, parent int, cg, caseName string, verify func(), exited func() error) error {
	work, err := dsLossWork()
	if err != nil {
		return err
	}
	dev, src, group := "hostpolp", "198.51.100.2", "control"
	if caseName == "shortcut" {
		dev, src, group = "directp", "203.0.113.2", "direct"
	}
	want := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta("V8 event=http case="+caseName+
		" device="+dev+" source="+src+" sport=") + `([1-9][0-9]{0,4}) destination=192\.0\.2\.99:39666 request=exact$`)
	bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var sport uint64
	for bounded.Err() == nil {
		if exited != nil {
			if err := exited(); err != nil {
				return err
			}
		}
		verify()
		log, err := os.ReadFile(filepath.Join(work, "peer.log"))
		if err != nil {
			return err
		}
		matches := want.FindAllSubmatch(log, -1)
		if len(matches) > 1 {
			return errors.New("duplicate v8 HTTP observation")
		}
		if len(matches) == 1 {
			sport, err = strconv.ParseUint(string(matches[0][1]), 10, 16)
			if err != nil {
				return err
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if sport == 0 || bounded.Err() != nil {
		if exited != nil {
			if err := exited(); err != nil {
				return err
			}
		}
		return dsV8NoHTTP(parent)
	}
	children := fmt.Sprintf("/proc/%d/task/%d/children", parent, parent)
	if !dsV8Image(parent, launchv7.Probe) {
		return errors.New("v8 workflow parent image differs from media slot")
	}
	before, err := os.ReadFile(children)
	if err != nil {
		return err
	}
	child, err := strconv.Atoi(strings.TrimSpace(string(before)))
	if err != nil || child <= 1 || child == parent {
		return errors.New("v8 expected one exact workflow child")
	}
	pidfd, err := unix.PidfdOpen(child, 0)
	if err != nil {
		return err
	}
	defer unix.Close(pidfd)
	proc := fmt.Sprintf("/proc/%d", child)
	exe, err := os.Stat(proc + "/exe")
	curl, e2 := os.Stat("/usr/bin/curl")
	if err != nil || e2 != nil || !os.SameFile(exe, curl) {
		return errors.New("live workflow child is not guest curl")
	}
	member, err := os.ReadFile(proc + "/cgroup")
	status, e2 := os.ReadFile(proc + "/status")
	if err != nil || e2 != nil || string(member) != "0::"+strings.TrimPrefix(cg, "/sys/fs/cgroup")+"/"+group+"\n" {
		return errors.New("v8 curl placement unavailable or incorrect")
	}
	fields := map[string]string{}
	for _, row := range strings.Split(string(status), "\n") {
		k, v, ok := strings.Cut(row, ":")
		if ok {
			fields[k] = strings.Join(strings.Fields(v), " ")
		}
	}
	for k, want := range map[string]string{
		"PPid": strconv.Itoa(parent), "Uid": "1000 1000 1000 1000", "Gid": "1000 1000 1000 1000",
		"Groups": "", "CapInh": "0000000000000000", "CapPrm": "0000000000000000",
		"CapEff": "0000000000000000", "CapBnd": "0000000000000000",
		"CapAmb": "0000000000000000", "NoNewPrivs": "1",
	} {
		if got, ok := fields[k]; !ok || got != want {
			return fmt.Errorf("v8 curl unexpected %s", k)
		}
	}
	ns, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return err
	}
	defer ns.Close()
	if !dsV8Namespace(ns, proc) {
		return errors.New("v8 curl not in the verified fixture namespace")
	}
	socket, original, err := dsV8CurlSocket(proc)
	if err != nil {
		return err
	}
	wire := dsV8Tuple{netip.AddrPortFrom(netip.MustParseAddr(src), uint16(sport)), dsV8Endpoint}
	method := "equality"
	if caseName == "shortcut" {
		method = "conntrack-zone0"
		if err := dsV8Conntrack(bounded, ns, original, wire); err != nil {
			return err
		}
	} else if original != wire {
		return errors.New("ordinary v8 curl tuple differs from peer tuple")
	}
	socket2, original2, evidence := dsV8CurlSocket(proc)
	after, err := os.ReadFile(children)
	member2, memberErr := os.ReadFile(proc + "/cgroup")
	live, pollErr := unix.Poll([]unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}, 0)
	if evidence != nil || socket != socket2 || original != original2 || err != nil || string(before) != string(after) ||
		memberErr != nil || string(member) != string(member2) || !dsV8Image(child, "/usr/bin/curl") || !dsV8Namespace(ns, proc) ||
		pollErr != nil || live != 0 || bounded.Err() != nil {
		return errors.New("v8 curl/socket not stable through audit")
	}
	fmt.Printf("V8 event=curl case=%s parent=%d pid=%d original=%s->%s wire=%s->%s correlation=%s placement=%s dropped=true\n",
		caseName, parent, child, original.src, original.dst, wire.src, wire.dst, method, group)
	return os.WriteFile(filepath.Join(work, "curl-"+caseName), []byte("audited\n"), 0600)
}

func TestDualStackV8OwnedMembership(t *testing.T) {
	for _, row := range []struct {
		group, procs string
		holder       int
		want         bool
	}{
		{"control", "42\n43\n", 43, true},
		{"control", "43\n42\n", 43, true},
		{"control", "42\n", 0, true},
		{"control", "42\n", 43, false},
		{"control", "42\n43\n44\n", 43, false},
		{"control", "42\n44\n", 43, false},
		{"direct", "43\n", 43, false},
		{"host", "44\n", 43, false},
		{"direct", "", 43, true},
	} {
		if got := dsV8Members(row.procs, row.group, 42, row.holder); got != row.want {
			t.Errorf("%+v: got %t", row, got)
		}
	}
}

func TestDualStackV8FailureStages(t *testing.T) {
	for code, want := range map[int]string{
		100: "real/effective/saved UID", 109: "ambient capabilities",
		112: "descriptor directory open", 118: "cgroup membership prefix",
		121: "cgroup membership leaf", 137: "curl exit=7", 231: "ELF interpreter",
		236: "native fork", 239: "native exact-child reap deadline",
	} {
		if got := dsV8OrdinaryStatus(code).Error(); !strings.Contains(got, want) {
			t.Errorf("status %d: %s", code, got)
		}
	}
}

func TestDualStackV8TCPEvidence(t *testing.T) {
	const local, remote = "026433C6:A001", "630200C0:9AF2"
	const row = "0: " + local + " " + remote + " 01 0:0 00:0 0 1000 0 12345"
	if got, err := dsV8Original(row, "12345"); err != nil || got.src.String() != "198.51.100.2:40961" || got.dst != dsV8Endpoint {
		t.Fatalf("valid tuple: %v, %v", got, err)
	}
	for _, bad := range []string{"", row + "\n" + row, strings.Replace(row, " 01 ", " 02 ", 1),
		strings.Replace(row, " 1000 ", " 0 ", 1), strings.Replace(row, "12345", "0", 1),
		strings.Replace(row, local, "0100007F:A001", 1), strings.Replace(row, remote, "630200C0:9AF3", 1)} {
		if _, err := dsV8Original(bad, "12345"); err == nil {
			t.Errorf("accepted incorrect or ambiguous evidence: %q", bad)
		}
	}
}
