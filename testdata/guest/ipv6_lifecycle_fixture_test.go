//go:build byway_ipv6_lifecycle_fixture

package main

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// This offline fixture invokes the real M1 policy transaction exactly once.
// It deliberately does not run process discovery, config watching or a monitor.
func TestIPv6LifecycleFixtureM1(t *testing.T) {
	if os.Getenv("BYWAY_IPV6_M1_FIXTURE") != "1" {
		t.Skip("started only by the offline IPv6 lifecycle fixture")
	}
	if os.Geteuid() != 0 || os.Getenv("BYWAY_IPV6_LAB") != "disposable-qemu" {
		t.Fatal("requires explicit disposable guest opt-in and root")
	}
	vm, err := exec.Command("systemd-detect-virt", "--vm").Output()
	if v := strings.TrimSpace(string(vm)); err != nil || (v != "qemu" && v != "kvm") {
		t.Fatal("QEMU/KVM required")
	}
	outer, e1 := os.Readlink("/proc/self/fd/3")
	current, e2 := os.Readlink("/proc/self/ns/net")
	if e1 != nil || e2 != nil || !strings.HasPrefix(outer, "net:[") || current == outer {
		t.Fatal("missing distinct outer network namespace on fd 3")
	}
	app := os.Getenv("BYWAY_IPV6_FIXTURE_APP")
	if !regexp.MustCompile(`^/sys/fs/cgroup/byway-ipv6-lab\.[[:alnum:]]{6}/app$`).MatchString(app) {
		t.Fatal("invalid fixture cgroup")
	}
	group, err := os.Open(app)
	if err != nil {
		t.Fatal(err)
	}
	defer group.Close()
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(group.Fd()), &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Fatal("requires cgroup v2", err)
	}
	if membership, err := os.ReadFile("/proc/self/cgroup"); err != nil ||
		strings.TrimSpace(string(membership)) != "0::"+strings.TrimSuffix(strings.TrimPrefix(app, "/sys/fs/cgroup"), "/app")+"/control" {
		t.Fatal("driver is not in the fixture control group", err)
	}
	info, err := group.Stat()
	if err != nil {
		t.Fatal(err)
	}
	p := &m1Policy{cfg: &Config{Interface: "direct", M1: &M1Config{
		Priority: 217, Table: 1717, Mark: 0x100, Mask: 0x300,
		Passthrough: []string{"192.0.2.100/32"},
	}}, enroll: m1Socket(info.Sys().(*syscall.Stat_t).Ino)}
	// Production owns a level-1 group. Match the same real socket-cgroup
	// expression at level 2 here, under the fixture-owned parent.
	p.enroll[0].(*expr.Socket).Level = 2
	defer func() {
		if err := p.stop(); err != nil {
			t.Errorf("M1 fixture cleanup: %v", err)
		} else {
			fmt.Println("LIFECYCLE M1 unpublished")
		}
	}()
	if err := p.reconcile(); err != nil {
		t.Fatal(err)
	}
	fmt.Println("LIFECYCLE M1 published IPv4 routing and nft with socket cgroup enrollment")

	ns := os.NewFile(3, "outer-netns")
	defer ns.Close()
	previous := make(map[string][2]uint64)
	for _, phase := range []string{"lifecycle", "wireguard", "automatic-expiry"} {
		child := exec.Command("./loader", app, "./run.sh", phase)
		child.ExtraFiles = []*os.File{ns}
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Run(); err != nil {
			t.Fatalf("%s: %v", phase, err)
		}

		if err := p.nft.raw.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"output", "postrouting"} {
			rules, err := p.nft.conn.GetRules(p.nft.table, &nftables.Chain{Name: name, Table: p.nft.table})
			if err != nil {
				t.Fatal(err)
			}
			var counts []uint64
			for _, rule := range rules {
				for _, e := range rule.Exprs {
					if counter, ok := e.(*expr.Counter); ok {
						counts = append(counts, counter.Packets)
					}
				}
			}
			before := previous[name]
			if len(counts) != 2 || counts[0] <= before[0] || counts[1] <= before[1] {
				t.Fatalf("M1 %s %s did not exercise both TCP and UDP: before=%v after=%v", phase, name, before, counts)
			}
			previous[name] = [2]uint64{counts[0], counts[1]}
			fmt.Printf("LIFECYCLE M1 %s TCP/UDP packet counters=%v phase=%s delta=[%d %d]\n",
				name, counts, phase, counts[0]-before[0], counts[1]-before[1])
		}
	}
}
