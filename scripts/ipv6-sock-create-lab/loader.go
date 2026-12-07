//go:build linux && amd64

// Fixed Linux/amd64 loader for the disposable lab; no external Go modules.
package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	sysBPF     = 321 // Linux amd64 only
	sockCreate = 2   // BPF_CGROUP_INET_SOCK_CREATE
	cgroup2    = 0x63677270
	labMark    = 0x10000
	vpnMark    = 0xca6c
	otherMark  = 0x20
)

type insn struct {
	code, regs uint8 // low nibble = dst, high nibble = src on amd64
	off        int16
	imm        int32
}

func bpf(cmd uintptr, attr unsafe.Pointer, size uintptr) (int, error) {
	fd, _, errno := syscall.Syscall(sysBPF, cmd, uintptr(attr), size)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

// program is a fixed fixture, not a configurable loader. Prefix/suffix
// writers are synthetic stores in this same program, not separate hooks.
// Linux struct bpf_sock has family at offset 4 and mark at offset 16.
func program(phase string) ([]insn, error) {
	var prefix, suffix []insn
	store := func(mark int32) []insn {
		return []insn{
			{0xb7, 0x02, 0, mark}, // r2 = mark
			{0x63, 0x21, 16, 0},   // *(u32 *)(r1 + 16) = r2
		}
	}
	readMark := insn{0x61, 0x12, 16, 0} // r2 = *(u32 *)(r1 + 16)
	switch phase {
	case "baseline", "lifecycle", "wireguard", "automatic-expiry":
	case "seed-exact":
		prefix = store(vpnMark)
	case "seed-other":
		prefix = store(otherMark)
	case "replace":
		suffix = store(vpnMark)
	case "merge":
		suffix = []insn{
			readMark,
			{0x44, 0x02, 0, vpnMark}, // w2 |= exact VPN mark
			{0x63, 0x21, 16, 0},      // *(u32 *)(r1 + 16) = r2
		}
	default:
		return nil, fmt.Errorf("invalid fixture phase %q", phase)
	}
	guard := append([]insn{
		readMark,
		{0x55, 0x02, 2, 0}, // if r2 != 0 skip the two instructions that set the mark
	}, store(labMark)...)
	// AF_INET6 includes sockets used for mapped IPv4. Skip all mark logic
	// for other families; in particular, never set marks on AF_INET.
	code := []insn{
		{0x61, 0x12, 4, 0}, // r2 = *(u32 *)(r1 + 4)
		{0x55, 0x02, int16(len(prefix) + len(guard) + len(suffix)), 10},
	}
	code = append(code, prefix...)
	code = append(code, guard...)
	code = append(code, suffix...)
	return append(code, insn{0xb7, 0x00, 0, 1}, insn{0x95, 0x00, 0, 0}), nil
}

// Only the separate BYWAY_M2_EGRESS ISO build sets this. That binary
// cannot select the original lab's arbitrary callback/phase arguments.
var fixedEgress string

// Only the BYWAY_DUALSTACK ISO sets this. This variant runs no callback.
var fixedDualStack string

func run() error {
	wantArgs := 4
	if fixedEgress == "yes" || fixedDualStack == "yes" {
		wantArgs = 2
	}
	if len(os.Args) != wantArgs || os.Geteuid() != 0 || os.Getenv("BYWAY_IPV6_LAB") != "disposable-qemu" {
		return fmt.Errorf("only run via run.sh in the disposable root QEMU lab")
	}
	vm, err := exec.Command("systemd-detect-virt", "--vm").Output()
	if err != nil || (strings.TrimSpace(string(vm)) != "qemu" && strings.TrimSpace(string(vm)) != "kvm") {
		return fmt.Errorf("requires QEMU/KVM detection")
	}
	outer, e1 := os.Readlink("/proc/self/fd/3")
	current, e2 := os.Readlink("/proc/self/ns/net")
	if e1 != nil || e2 != nil || !strings.HasPrefix(outer, "net:[") || outer == current {
		return fmt.Errorf("missing distinct outer network namespace on fd 3")
	}
	var cg, callback, phase, pattern string
	if fixedEgress == "yes" || fixedDualStack == "yes" {
		if os.Args[0] != "/mnt/loader" {
			return fmt.Errorf("requires the fixed egress CD entry point")
		}
		mount, err := exec.Command("/usr/bin/findmnt", "-rn", "-M", "/mnt", "-t", "iso9660", "-o", "OPTIONS").Output()
		if err != nil || !strings.Contains(","+strings.TrimSpace(string(mount))+",", ",ro,") {
			return fmt.Errorf("requires read-only ISO at /mnt")
		}
		cg, callback, phase = os.Args[1], "/mnt/inner.sh", "baseline"
		pattern = `^/sys/fs/cgroup/byway-m2-egress\.[[:alnum:]]{8}/direct$`
		if fixedDualStack == "yes" {
			pattern = `^/sys/fs/cgroup/byway-dualstack\.[[:alnum:]]{8}/direct$`
		}
	} else {
		cg, callback, phase = os.Args[1], os.Args[2], os.Args[3]
		pattern = `^/sys/fs/cgroup/byway-ipv6-lab\.[[:alnum:]]{6}/app$`
	}
	if !regexp.MustCompile(pattern).MatchString(cg) {
		return fmt.Errorf("invalid fixture cgroup path")
	}
	group, err := os.Open(cg)
	if err != nil {
		return err
	}
	defer group.Close()
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(int(group.Fd()), &fs); err != nil || fs.Type != cgroup2 {
		return fmt.Errorf("requires cgroup v2: type=%#x err=%v", fs.Type, err)
	}

	code, err := program(phase)
	if err != nil {
		return err
	}
	license := [...]byte{'G', 'P', 'L', 0}
	log := make([]byte, 65536)
	var pinned runtime.Pinner
	pinned.Pin(&code[0])
	pinned.Pin(&license)
	pinned.Pin(&log[0])
	defer pinned.Unpin()
	attr := struct {
		progType, count  uint32
		insns, license   uint64
		logLevel, logLen uint32
		log              uint64
		version, flags   uint32
		name             [16]byte
		ifindex, attach  uint32
	}{
		progType: 9, // BPF_PROG_TYPE_CGROUP_SOCK
		count:    uint32(len(code)), insns: uint64(uintptr(unsafe.Pointer(&code[0]))),
		license:  uint64(uintptr(unsafe.Pointer(&license[0]))),
		logLevel: 1, logLen: uint32(len(log)), log: uint64(uintptr(unsafe.Pointer(&log[0]))),
		attach: sockCreate,
	}
	prog, err := bpf(5, unsafe.Pointer(&attr), unsafe.Sizeof(attr)) // BPF_PROG_LOAD
	if err != nil {
		return fmt.Errorf("BPF_PROG_LOAD: %w\n%s", err, strings.TrimRight(string(log), "\x00"))
	}
	defer syscall.Close(prog)
	linkAttr := [4]uint32{uint32(prog), uint32(group.Fd()), sockCreate, 0}
	link, err := bpf(28, unsafe.Pointer(&linkAttr), unsafe.Sizeof(linkAttr)) // BPF_LINK_CREATE
	if err != nil {
		return fmt.Errorf("BPF_LINK_CREATE: %w", err)
	}
	syscall.CloseOnExec(link)
	syscall.CloseOnExec(prog)
	if fixedDualStack == "yes" {
		fmt.Println("DUALSTACK_LINK_READY")
		// The driver keeps the write end of the pipe, never the link FD.
		// EOF (including driver death) closes only this unpinned link.
		_, readErr := os.Stdin.Read(make([]byte, 1))
		closeErr := syscall.Close(link)
		if readErr != io.EOF || closeErr != nil {
			return fmt.Errorf("link lifetime: read=%v close=%v", readErr, closeErr)
		}
		return nil
	}
	if fixedEgress == "yes" {
		fmt.Printf("M2_EGRESS event=hook state=attached profile=direct group=%s\n", cg)
	} else {
		fmt.Printf("attached unpinned socket-create link phase=%s\n", phase)
	}
	child := exec.Command("bash", callback, "attached", cg, phase)
	child.Stdout, child.Stderr = os.Stdout, os.Stderr
	child.ExtraFiles = []*os.File{os.NewFile(3, "outer-netns")}
	childErr := child.Run()
	closeErr := syscall.Close(link) // only this fixture's attachment
	if childErr != nil || closeErr != nil {
		return fmt.Errorf("attached phase: %v; link close: %v", childErr, closeErr)
	}
	if fixedEgress == "yes" {
		fmt.Printf("M2_EGRESS event=hook state=closed profile=direct group=%s\n", cg)
	} else {
		fmt.Printf("closed fixture link phase=%s\n", phase)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
