package main

// Prototype fixture only. This never installs a privileged launcher and does
// not start the M1 executable-based enrollment or reconciliation writers.
import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

const m2TestArg = "-test.run=^TestM2GuestChild$"

func m2CheckGuest(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Fatal("run the fixture with sudo inside the disposable VM")
	}
	kind, err := exec.Command("systemd-detect-virt", "--vm").Output()
	if err != nil || (strings.TrimSpace(string(kind)) != "qemu" && strings.TrimSpace(string(kind)) != "kvm") {
		t.Fatal("refusing to create cgroups outside a QEMU/KVM guest")
	}
	var fs unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Fatal("the fixture needs unified cgroup v2")
	}
	for _, k := range []string{"BYWAY_M2_UID", "BYWAY_M2_GID"} {
		n, err := strconv.ParseUint(os.Getenv(k), 10, 32)
		if err != nil || n == 0 {
			t.Fatalf("the payload requires a non-root desktop identity (%s)", k)
		}
	}
}

func m2CgroupName(name string) bool {
	return strings.HasPrefix(name, "/byway-m2-test-") && filepath.Base(name) == strings.TrimPrefix(name, "/")
}

func m2CheckGroup(t *testing.T, want string) {
	t.Helper()
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || !m2CgroupName(want) || strings.TrimSpace(string(b)) != "0::"+want {
		t.Fatalf("expected cgroup %s, got %q: %v", want, b, err)
	}
}

func m2Move(t *testing.T, want string) {
	t.Helper()
	if os.Geteuid() != 0 || !m2CgroupName(want) {
		t.Fatal("invalid fixture self-move")
	}
	// Writing zero moves the calling process, not a supplied numeric PID.
	path := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(want, "/"), "cgroup.procs")
	if err := os.WriteFile(path, []byte("0\n"), 0); err != nil {
		t.Fatalf("self-move refused before payload: %v", err)
	}
	m2CheckGroup(t, want)
}

func m2Env(mode string, extra ...string) []string {
	out := []string{"PATH=/usr/bin:/bin", "BYWAY_M2_MODE=" + mode}
	for _, k := range []string{"BYWAY_M2_UID", "BYWAY_M2_GID", "BYWAY_M2_DIRECT", "BYWAY_M2_DEFAULT", "BYWAY_M2_PROTO", "BYWAY_M1_NS_PARENT"} {
		v := os.Getenv(k)
		for _, replacement := range extra {
			if strings.HasPrefix(replacement, k+"=") {
				v = strings.TrimPrefix(replacement, k+"=")
			}
		}
		out = append(out, k+"="+v)
	}
	return append(out, "BYWAY_M2_PID="+strconv.Itoa(os.Getpid()))
}

func m2Setpriv(t *testing.T, bin string) (string, []string) {
	t.Helper()
	path, err := exec.LookPath("setpriv")
	if err != nil {
		t.Fatal("setpriv from util-linux is required")
	}
	return path, []string{"--reuid", os.Getenv("BYWAY_M2_UID"), "--regid", os.Getenv("BYWAY_M2_GID"),
		"--init-groups", "--no-new-privs", "--inh-caps=-all", "--ambient-caps=-all",
		"--bounding-set=-all", bin, m2TestArg}
}

func m2CheckCredentials(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"Uid:": os.Getenv("BYWAY_M2_UID"), "Gid:": os.Getenv("BYWAY_M2_GID"),
		"CapPrm:": "0000000000000000", "CapEff:": "0000000000000000",
		"CapAmb:": "0000000000000000", "CapBnd:": "0000000000000000", "NoNewPrivs:": "1",
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if v, ok := want[fields[0]]; ok {
			for _, observed := range fields[1:] {
				if observed != v {
					t.Fatalf("unexpected payload credentials: %s", fields[0])
				}
			}
			delete(want, fields[0])
		}
	}
	if len(want) != 0 || os.Geteuid() == 0 {
		t.Fatal("unprivileged payload identity not established")
	}
}

func m2Run(t *testing.T, path string, args, env []string) string {
	t.Helper()
	cmd := exec.Command(path, args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("prototype subprocess: %v\n%s", err, out)
	}
	return string(out)
}

func TestM2GuestChild(t *testing.T) {
	mode := os.Getenv("BYWAY_M2_MODE")
	if mode == "" {
		t.Skip("started by guest fixture")
	}
	nsCheck(t, os.Getenv("BYWAY_M1_NS_PARENT"))
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	direct, host := os.Getenv("BYWAY_M2_DIRECT"), os.Getenv("BYWAY_M2_DEFAULT")
	switch mode {
	case "parent":
		m2Move(t, direct)
		setpriv, args := m2Setpriv(t, bin)
		for _, proto := range []string{"tcp4", "udp4", "unconnected"} {
			proto := "BYWAY_M2_PROTO=" + proto
			m2Run(t, setpriv, args, m2Env("direct", proto))
			m2Run(t, bin, []string{m2TestArg}, m2Env("helper", proto))
			m2CheckGroup(t, direct)
			m2Run(t, setpriv, args, m2Env("direct", proto))
			fmt.Printf("M2 %s: first socket and descendant used host policy; parent direct before and after\n", strings.TrimPrefix(proto, "BYWAY_M2_PROTO="))
		}
		cmd := exec.Command(bin, m2TestArg)
		cmd.Env = m2Env("helper", "BYWAY_M2_DEFAULT="+host+"-absent")
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "self-move refused before payload") {
			t.Fatalf("bad destination was not refused: %v\n%s", err, out)
		}
		m2CheckGroup(t, direct)
		fmt.Println("M2 failed placement refused before payload")
	case "helper":
		m2CheckGroup(t, direct)
		m2Move(t, host)
		setpriv, args := m2Setpriv(t, bin)
		if err := syscall.Exec(setpriv, append([]string{setpriv}, args...), m2Env("payload")); err != nil {
			t.Fatal(err)
		}
	case "direct", "payload", "descendant":
		m2CheckCredentials(t)
		group, source := host, "10.77.2.2"
		if mode == "direct" {
			group, source = direct, "10.77.1.2"
		}
		if mode == "payload" && strconv.Itoa(os.Getpid()) != os.Getenv("BYWAY_M2_PID") {
			t.Fatal("launch handoff changed the helper PID")
		}
		m2CheckGroup(t, group)
		proto := os.Getenv("BYWAY_M2_PROTO")
		if proto != "tcp4" && proto != "udp4" && proto != "unconnected" {
			t.Fatal("fixture protocol missing")
		}
		nsProbe(t, proto, "198.18.0.1:53", 0, "", source)
		if mode == "payload" {
			m2Run(t, bin, []string{m2TestArg}, m2Env("descendant"))
		}
	default:
		t.Fatal("unknown guest fixture mode")
	}
}

func m2GuestFixture(t *testing.T) {
	m2CheckGuest(t)
	nsCheck(t, os.Getenv("BYWAY_M1_NS_PARENT"))
	prefix := "/byway-m2-test-" + strconv.Itoa(os.Getpid())
	direct, host := prefix+"-direct", prefix+"-default"
	var cgroupID uint64
	for _, name := range []string{direct, host} {
		path := filepath.Join("/sys/fs/cgroup", name[1:])
		if err := os.Mkdir(path, 0755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := unix.Rmdir(path); err != nil {
				t.Errorf("remove empty fixture cgroup: %v", err)
			}
		})
		if name == direct {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			cgroupID = info.Sys().(*syscall.Stat_t).Ino
		}
	}
	p := nsM1Policy()
	p.enroll = m1Socket(cgroupID)
	t.Cleanup(func() {
		if err := p.stop(); err != nil {
			t.Error(err)
		}
	})
	if err := p.reconcile(); err != nil {
		t.Fatal(err)
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out := m2Run(t, bin, []string{m2TestArg}, m2Env("parent", "BYWAY_M2_DIRECT="+direct, "BYWAY_M2_DEFAULT="+host))
	t.Log("\n" + out)
}
