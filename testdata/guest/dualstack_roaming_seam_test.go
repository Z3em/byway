//go:build linux && amd64 && byway_dualstack_fixture && byway_ipv6_evidence_fixture && byway_roaming_seam

package main

// Post-prepare seam: reproduces the exact dsRoamRun crash window
// (verify(both,neither) -> set6 del -> verify(only4,neither) -> start4)
// outside the QEMU guest, in a disposable unprivileged user/network namespace.
// Only dsRoamHookCount (the cgroup2/BPF effective query) is stubbed to (0,nil)
// because the namespace has no cgroup2 mount; everything else — netlink
// link/addr/route/rule dumps, nft publication with the socket-cgroup enroll
// expression, the IPv6 evidence stage, RouteGet, the pidfd observer poll, and
// the cgroup file identity checks — runs for real.
//
// The seam is run by scripts/dualstack/roaming-seam.sh with
// BYWAY_DUALSTACK_ROAMING_SEAM=1, after setup_dualstack_network has built the
// direct/hostpol veth pair in a fresh netns.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	nl "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestRoamingSeamPostPrepare(t *testing.T) {
	if os.Getenv("BYWAY_DUALSTACK_ROAMING_SEAM") != "1" {
		t.Skip("roaming seam namespace runner only")
	}
	// Same namespace guard as the mechanical smoke.
	for fd, kind := range []string{"net", "user"} {
		outer, e1 := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd+3))
		current, e2 := os.Readlink("/proc/self/ns/" + kind)
		if e1 != nil || e2 != nil || !strings.HasPrefix(outer, kind+":[") || outer == current {
			t.Fatal("requires distinct user and network namespaces")
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ip := func(args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		b, err := exec.CommandContext(ctx, "/usr/sbin/ip", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("ip %v: %w: %s", args, err, b)
		}
		return nil
	}

	cfg := dsConfig()
	must(cfg.validate(time.Second))

	// Synthesize the guest's cgroup/observer inputs. Regular directories with
	// the same names and 0644 cgroup.procs placeholders satisfy the identity
	// checks; the BPF hook-count query is stubbed below (no cgroup2 mount).
	root := t.TempDir()
	for _, name := range []string{"direct", "control"} {
		if err := os.Mkdir(root+"/"+name, 0755); err != nil {
			t.Fatal(err)
		}
	}
	// Match the exact guest modes regardless of the caller's umask.
	for _, g := range []string{root, root + "/direct", root + "/control"} {
		if err := os.Chmod(g, 0755); err != nil {
			t.Fatal(err)
		}
		procs := g + "/cgroup.procs"
		if err := os.WriteFile(procs, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(procs, 0644); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(root + "/direct")
	must(err)
	group, err := os.Open(root + "/direct")
	must(err)
	defer group.Close()

	// A real, live observer so the pidfd poll path runs for real.
	observer := exec.Command("/bin/sleep", "60")
	must(observer.Start())
	defer func() { _ = observer.Process.Kill(); _ = observer.Wait() }()
	observerFD, err := unix.PidfdOpen(observer.Process.Pid, 0)
	must(err)
	defer unix.Close(observerFD)

	index := func() int {
		dl, err := netlink.LinkByName("direct")
		must(err)
		return dl.Attrs().Index
	}()
	t.Logf("seam: index=%d observer=%d", index, observer.Process.Pid)

	live := func(fd int) {
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
		must(err)
		if n != 0 {
			t.Fatal("seam: observer exited")
		}
	}
	authority := func() {
		live(observerFD)
		for _, path := range []string{root, root + "/direct", root + "/control"} {
			st, err := os.Lstat(path)
			must(err)
			sys := st.Sys().(*syscall.Stat_t)
			if !st.IsDir() || sys.Uid != 0 || sys.Gid != 0 || st.Mode().Perm()&0022 != 0 {
				t.Fatalf("seam: group not protected: %s isDir=%t uid=%d gid=%d mode=%o", path, st.IsDir(), sys.Uid, sys.Gid, st.Mode().Perm())
			}
			if path == root+"/direct" && !os.SameFile(info, st) {
				t.Fatal("seam: direct group replaced")
			}
			procs, err := os.Lstat(path + "/cgroup.procs")
			must(err)
			psys := procs.Sys().(*syscall.Stat_t)
			if psys.Uid != 0 || psys.Gid != 0 || procs.Mode().Perm() != 0644 {
				t.Fatalf("seam: placement file not protected: %s", path)
			}
		}
	}

	for iter := 0; iter < 20; iter++ {
		t.Logf("seam: iteration %d begin", iter)
		func() {
			dl, err := netlink.LinkByName("direct")
			must(err)
			if dl.Attrs().Index != index {
				t.Fatalf("seam: direct link replaced: %d != %d", dl.Attrs().Index, index)
			}
			p := &m1Policy{cfg: &Config{Interface: "direct", M1: cfg},
				enroll: m1Socket(info.Sys().(*syscall.Stat_t).Ino)}
			p.enroll[0].(*expr.Socket).Level = 2
			s := evStage{plan: dsIPv6Plan(uint32(index))}

			topology := func(want4, want6 bool) {
				dl2, err := netlink.LinkByName("direct")
				must(err)
				var found [2]bool
				for i, family := range []int{unix.AF_INET, unix.AF_INET6} {
					addrs, err := netlink.AddrList(dl2, family)
					must(err)
					want := [...]string{"203.0.113.2/24", "2001:db8:10::2/64"}[i]
					for _, ad := range addrs {
						if ad.IP.IsLinkLocalUnicast() && family == unix.AF_INET6 {
							continue
						}
						if !found[i] && ad.IPNet != nil && ad.IPNet.String() == want {
							found[i] = true
						}
					}
				}
				if found[0] != want4 || found[1] != want6 {
					t.Fatalf("seam: topology v4=%t v6=%t want v4=%t v6=%t", found[0], found[1], want4, want6)
				}
			}
			policy4 := func(on bool) error {
				routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{}, netlink.RT_FILTER_TABLE)
				if err != nil {
					return err
				}
				rules, err := m1ReadRules()
				if err != nil {
					return err
				}
				rule, _, rerr := m1Rules(*cfg, rules, on)
				route, terr := m1Table(*cfg, routes, p.route)
				if err := errors.Join(rerr, terr); err != nil {
					return err
				}
				if rule != on || route != on {
					return errors.New("seam: unexpected M1 reservation readback")
				}
				return nil
			}
			nft4 := func(on bool) error {
				n, err := nftables.New(nftables.WithSockOptions(func(c *nl.Conn) error {
					return c.SetDeadline(time.Now().Add(time.Second))
				}))
				if err != nil {
					return err
				}
				current := ""
				if on {
					current = p.nft.table.Name
				}
				return m1NFTConflict(n, current)
			}
			verify := func(wantTopo4, wantTopo6 bool, effects [2]bool) {
				now := time.Now()
				authority()
				topology(wantTopo4, wantTopo6)
				must(policy4(effects[0]))
				must(nft4(effects[0]))
				if effects[0] {
					active, ready, err := p.check()
					must(err)
					if !ready || !reflect.DeepEqual(active, p.active) {
						t.Fatal("seam: M1 active topology drift")
					}
				}
				must(s.check(effects[1], effects[1]))
				// dsRoamHookCount stubbed to (0,nil): no cgroup2 in the ns.
				if effects[1] {
					t.Fatal("seam: IPv6 effect requested without a hook")
				}
				for i, dst := range []string{dsTarget4.String(), dsTarget6.Addr().String()} {
					path, err := netlink.RouteGet(net.ParseIP(dst))
					must(err)
					wantSrc := [...]string{"198.51.100.2", "2001:db8:20::2"}[i]
					if len(path) != 1 || m1IP(path[0].Src).String() != wantSrc || path[0].LinkIndex == index {
						t.Fatalf("seam: host path drift for %s", dst)
					}
				}
				authority()
				if time.Since(now) >= time.Second {
					t.Fatal("seam: roaming evidence expired")
				}
			}

			t.Logf("seam: verify(both,neither)")
			verify(true, true, [2]bool{false, false})

			t.Logf("seam: set6 del")
			must(ip("-6", "addr", "del", "2001:db8:10::2/64", "dev", "direct", "nodad"))

			t.Logf("seam: verify(only4,neither)")
			verify(true, false, [2]bool{false, false})

			t.Logf("seam: start4 reconcile")
			must(p.reconcile())
			t.Logf("seam: start4 witness")
			must(dsWitness(p))
			t.Logf("seam: start4 done")

			// Containment in the real defer order.
			must(p.stop())

			// Restore the IPv6 source that set6("del") removed so the next
			// iteration starts from the same both-ready topology.
			must(ip("-6", "addr", "add", "2001:db8:10::2/64", "dev", "direct", "nodad"))
		}()
		t.Logf("seam: iteration %d complete", iter)
	}
}
