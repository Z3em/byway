package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const protectedSockCreate = unix.BPF_CGROUP_INET_SOCK_CREATE

type protectedInsn struct {
	code, regs uint8
	off        int16
	imm        int32
}

// The v3 loader's baseline program only. No selectable phases, callback,
// pinning, or external holder. AF_INET6 includes mapped IPv4.
var protectedProgram = [...]protectedInsn{
	{0x61, 0x12, 4, 0},              // family
	{0x55, 0x02, 4, unix.AF_INET6},  // skip to allow if not AF_INET6
	{0x61, 0x12, 16, 0},             // existing socket mark
	{0x55, 0x02, 2, 0},              // preserve every nonzero mark
	{0xb7, 0x02, 0, protectedMark6}, // r2 = mark
	{0x63, 0x21, 16, 0},             // store mark
	{0xb7, 0x00, 0, 1},              // allow
	{0x95, 0x00, 0, 0},              // exit
}

func protectedBPF(cmd uintptr, attr unsafe.Pointer, size uintptr) (int, error) {
	fd, _, errno := unix.Syscall(unix.SYS_BPF, cmd, uintptr(attr), size)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

func protectedHookCheck(group *os.File, want uint32) error {
	return protectedCgroupHookCheck(group, protectedSockCreate, want)
}

func protectedCgroupHookCheck(group *os.File, attach, want uint32) error {
	var ids [2]uint32 // a second hook is always a conflict
	var pin runtime.Pinner
	pin.Pin(&ids)
	defer pin.Unpin()
	var attr [152]byte // includes the query revision tail
	protectedOrder.PutUint32(attr[0:], uint32(group.Fd()))
	protectedOrder.PutUint32(attr[4:], attach)
	protectedOrder.PutUint32(attr[8:], unix.BPF_F_QUERY_EFFECTIVE)
	protectedOrder.PutUint64(attr[16:], uint64(uintptr(unsafe.Pointer(&ids[0]))))
	protectedOrder.PutUint32(attr[24:], uint32(len(ids)))
	if _, err := protectedBPF(unix.BPF_PROG_QUERY, unsafe.Pointer(&attr[0]), uintptr(len(attr))); err != nil {
		return fmt.Errorf("effective cgroup hook query: %w", err)
	}
	n := protectedOrder.Uint32(attr[24:])
	if want == 0 && n == 0 || want != 0 && n == 1 && ids[0] == want {
		return nil
	}
	return fmt.Errorf("unexpected effective cgroup hook %d (count=%d)", attach, n)
}

func protectedHookOpen(group *os.File) (_ *os.File, id uint32, err error) {
	return protectedHookLoad(group, protectedProgram[:])
}

func protectedHookLoad(group *os.File, program []protectedInsn) (_ *os.File, id uint32, err error) {
	if runtime.GOARCH != "amd64" {
		return nil, 0, fmt.Errorf("protected BPF encoding requires amd64")
	}
	if err := protectedHookCheck(group, 0); err != nil {
		return nil, 0, err
	}
	code := append([]protectedInsn(nil), program...)
	license := [...]byte{'G', 'P', 'L', 0}
	log := make([]byte, 4096)
	var pin runtime.Pinner
	pin.Pin(&code[0])
	pin.Pin(&license)
	pin.Pin(&log[0])
	defer pin.Unpin()
	attr := struct {
		progType, count  uint32
		insns, license   uint64
		logLevel, logLen uint32
		log              uint64
		version, flags   uint32
		name             [16]byte
		ifindex, attach  uint32
	}{
		progType: unix.BPF_PROG_TYPE_CGROUP_SOCK, count: uint32(len(code)),
		insns: uint64(uintptr(unsafe.Pointer(&code[0]))), license: uint64(uintptr(unsafe.Pointer(&license[0]))),
		logLevel: 1, logLen: uint32(len(log)), log: uint64(uintptr(unsafe.Pointer(&log[0]))),
		attach: protectedSockCreate,
	}
	prog, err := protectedBPF(unix.BPF_PROG_LOAD, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	if err != nil {
		return nil, 0, fmt.Errorf("load guarded sock-create program: %w: %s", err, strings.TrimRight(string(log), "\x00"))
	}
	defer unix.Close(prog)
	unix.CloseOnExec(prog)
	// The first two u32 fields of bpf_prog_info are type and ID.
	info := [2]uint32{}
	pin.Pin(&info)
	infoAttr := struct {
		fd, size uint32
		info     uint64
	}{uint32(prog), uint32(unsafe.Sizeof(info)), uint64(uintptr(unsafe.Pointer(&info[0])))}
	if _, err := protectedBPF(unix.BPF_OBJ_GET_INFO_BY_FD, unsafe.Pointer(&infoAttr), unsafe.Sizeof(infoAttr)); err != nil {
		return nil, 0, fmt.Errorf("read sock-create program ID: %w", err)
	}
	if infoAttr.size != uint32(unsafe.Sizeof(info)) || info[0] != unix.BPF_PROG_TYPE_CGROUP_SOCK || info[1] == 0 {
		return nil, 0, fmt.Errorf("invalid sock-create program identity")
	}
	linkAttr := [4]uint32{uint32(prog), uint32(group.Fd()), protectedSockCreate, 0}
	link, err := protectedBPF(unix.BPF_LINK_CREATE, unsafe.Pointer(&linkAttr), unsafe.Sizeof(linkAttr))
	if err != nil {
		return nil, 0, fmt.Errorf("attach unpinned sock-create link: %w", err)
	}
	unix.CloseOnExec(link)
	return os.NewFile(uintptr(link), "byway-protected-sock-create"), info[1], nil
}
