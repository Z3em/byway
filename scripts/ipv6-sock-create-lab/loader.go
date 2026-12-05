//go:build linux && amd64

// Fixed Linux/amd64 loader for the disposable lab; no external Go modules.
package main

import (
	"fmt"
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

func run() error {
	if len(os.Args) != 3 || os.Geteuid() != 0 || os.Getenv("BYWAY_IPV6_LAB") != "disposable-qemu" {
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
	cg := os.Args[1]
	if !regexp.MustCompile(`^/sys/fs/cgroup/byway-ipv6-lab\.[[:alnum:]]{6}/app$`).MatchString(cg) {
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

	// struct bpf_sock: family at 4, mark at 16. AF_INET6 includes
	// sockets used for mapped IPv4; preserve all existing mark bits.
	code := [...]insn{
		{0x61, 0x12, 4, 0},       // r2 = *(u32 *)(r1 + 4)
		{0x55, 0x02, 3, 10},      // if r2 != AF_INET6 skip mark write
		{0x61, 0x12, 16, 0},      // r2 = *(u32 *)(r1 + 16)
		{0x44, 0x02, 0, 0x10000}, // w2 |= fixture bit
		{0x63, 0x21, 16, 0},      // *(u32 *)(r1 + 16) = r2
		{0xb7, 0x00, 0, 1},       // return allow
		{0x95, 0x00, 0, 0},
	}
	license := [...]byte{'G', 'P', 'L', 0}
	log := make([]byte, 65536)
	var pinned runtime.Pinner
	pinned.Pin(&code)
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
	fmt.Println("attached unpinned socket-create link")
	child := exec.Command("bash", os.Args[2], "attached", cg)
	child.Stdout, child.Stderr = os.Stdout, os.Stderr
	child.ExtraFiles = []*os.File{os.NewFile(3, "outer-netns")}
	childErr := child.Run()
	closeErr := syscall.Close(link) // only this fixture's attachment
	if childErr != nil || closeErr != nil {
		return fmt.Errorf("attached phase: %v; link close: %v", childErr, closeErr)
	}
	fmt.Println("closed fixture link")
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
