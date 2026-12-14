package launcher

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	cgroupRoot  = "/sys/fs/cgroup"
	guestCgroup = cgroupRoot + "/byway-guest"
	bpfRoot     = "/sys/fs/bpf"
	guestPins   = bpfRoot + "/byway-guest"
	mapPin      = guestPins + "/mark"
	linkPin     = guestPins + "/socket"
)

// Minimal Linux amd64 bpf_attr ABI; pointer fields remain GC-visible across
// the synchronous syscall. ABI buffers are zero-filled beyond used fields.
func bpf(cmd int, attr unsafe.Pointer, size uintptr) (int, error) {
	r, _, e := unix.Syscall(unix.SYS_BPF, uintptr(cmd), uintptr(attr), size)
	runtime.KeepAlive(attr)
	if e != 0 {
		return -1, e
	}
	return int(r), nil
}

func bpfCall[T any](cmd int, a *T) (int, error) {
	return bpf(cmd, unsafe.Pointer(a), unsafe.Sizeof(*a))
}

type socketClassifier struct {
	mapFD, progFD, linkFD int
	mapPinned, linkPinned bool
	MapID, ProgID, LinkID uint32
}

func emptyBPF() socketClassifier { return socketClassifier{mapFD: -1, progFD: -1, linkFD: -1} }

func (b *socketClassifier) close() {
	closeFDs([]int{b.linkFD, b.progFD, b.mapFD})
	b.linkFD, b.progFD, b.mapFD = -1, -1, -1
}

type bpfInstruction struct {
	op, regs uint8
	off      int16
	imm      int32
}

func markInstructions(mapFD int) []bpfInstruction {
	// r6 retains the bpf_sock context over map_lookup_elem. The mark is
	// assigned only for AF_INET/AF_INET6 sockets with a zero existing mark.
	return []bpfInstruction{
		{0xbf, 0x16, 0, 0}, // r6 = r1
		{0x61, 0x62, 4, 0}, // r2 = sk->family
		{0x15, 0x02, 1, unix.AF_INET},
		{0x55, 0x02, 11, unix.AF_INET6},
		{0x61, 0x62, 16, 0}, // r2 = sk->mark
		{0x55, 0x02, 9, 0},
		{0x62, 0x0a, -4, 0}, // key on stack
		{0xbf, 0xa2, 0, 0},
		{0x07, 0x02, 0, -4},
		{0x18, 0x11, 0, int32(mapFD)}, // LD_IMM64 / BPF_PSEUDO_MAP_FD
		{},
		{0x85, 0, 0, 1}, // BPF_FUNC_map_lookup_elem
		{0x15, 0, 2, 0},
		{0x61, 0x01, 0, 0},
		{0x63, 0x16, 16, 0},
		{0xb7, 0, 0, 1},
		{0x95, 0, 0, 0},
	}
}

func (b *socketClassifier) prepare(mark uint32, mutable bool) error {
	create := [5]uint32{unix.BPF_MAP_TYPE_HASH, 4, 4, 1, 0}
	fd, err := bpfCall(unix.BPF_MAP_CREATE, &create)
	if err != nil {
		return fmt.Errorf("creating classifier map: %w", err)
	}
	b.mapFD = fd
	key := uint32(0)
	elem := struct {
		fd, pad    uint32
		key, value *uint32
		flags      uint64
	}{uint32(fd), 0, &key, &mark, unix.BPF_NOEXIST}
	if _, err = bpfCall(unix.BPF_MAP_UPDATE_ELEM, &elem); err != nil {
		return err
	}
	if !mutable {
		mapFD := uint32(fd)
		if _, err = bpfCall(unix.BPF_MAP_FREEZE, &mapFD); err != nil {
			return err
		}
	}
	insns := markInstructions(fd)
	license := [4]byte{'G', 'P', 'L', 0}
	load := struct {
		typ, count          uint32
		insns               *bpfInstruction
		license             *byte
		logLevel, logSize   uint32
		log                 *byte
		version, flags      uint32
		name                [16]byte
		ifindex, attachType uint32
	}{typ: unix.BPF_PROG_TYPE_CGROUP_SOCK, count: uint32(len(insns)), insns: &insns[0], license: &license[0],
		name: [16]byte{'b', 'y', 'w', 'a', 'y', '_', 'm', 'a', 'r', 'k'}, attachType: unix.BPF_CGROUP_INET_SOCK_CREATE}
	b.progFD, err = bpfCall(unix.BPF_PROG_LOAD, &load)
	if err != nil {
		return fmt.Errorf("loading classifier: %w", err)
	}
	b.MapID, b.ProgID, err = b.checkMapProgram(mark)
	if err != nil {
		return err
	}
	if _, err = bpfObject(unix.BPF_OBJ_PIN, mapPin, b.mapFD); err != nil {
		return err
	}
	b.mapPinned = true
	return nil
}

func bpfObject(cmd int, path string, fd int) (int, error) {
	s, err := unix.BytePtrFromString(path)
	if err != nil {
		return -1, err
	}
	a := struct {
		path      *byte
		fd, flags uint32
	}{s, uint32(fd), 0}
	return bpfCall(cmd, &a)
}

func bpfInfo[T any](fd int, out *T) error {
	a := struct {
		fd, size uint32
		info     *T
	}{uint32(fd), uint32(unsafe.Sizeof(*out)), out}
	_, err := bpfCall(unix.BPF_OBJ_GET_INFO_BY_FD, &a)
	if err == nil && a.size < uint32(unsafe.Sizeof(*out)) {
		return fmt.Errorf("short BPF info")
	}
	return err
}

func (b socketClassifier) checkMapProgram(mark uint32) (uint32, uint32, error) {
	var m [6]uint32
	if err := bpfInfo(b.mapFD, &m); err != nil {
		return 0, 0, err
	}
	if m[0] != unix.BPF_MAP_TYPE_HASH || m[1] == 0 || m[2] != 4 || m[3] != 4 || m[4] != 1 || m[5] != 0 {
		return 0, 0, fmt.Errorf("unexpected classifier map shape")
	}
	value, err := b.mark()
	if err != nil {
		return 0, 0, err
	}
	if value != mark {
		return 0, 0, fmt.Errorf("unexpected classifier map entry")
	}
	var ids [1]uint32
	p := struct {
		typ, id               uint32
		tag                   [8]byte
		jitLen, xlatedLen     uint32
		jit, xlated, loadTime uint64
		uid, count            uint32
		ids                   *uint32
	}{count: 1, ids: &ids[0]}
	if err := bpfInfo(b.progFD, &p); err != nil {
		return 0, 0, err
	}
	if p.typ != unix.BPF_PROG_TYPE_CGROUP_SOCK || p.id == 0 || p.uid != 0 || p.count != 1 || ids[0] != m[1] {
		return 0, 0, fmt.Errorf("classifier program/map relationship mismatch")
	}
	return m[1], p.id, nil
}

func (b socketClassifier) mark() (uint32, error) {
	var key, value uint32
	lookup := struct {
		fd, pad    uint32
		key, value *uint32
	}{uint32(b.mapFD), 0, &key, &value}
	_, err := bpfCall(unix.BPF_MAP_LOOKUP_ELEM, &lookup)
	return value, err
}

func (b socketClassifier) publish(mark uint32) error {
	var key uint32
	update := struct {
		fd, pad    uint32
		key, value *uint32
		flags      uint64
	}{uint32(b.mapFD), 0, &key, &mark, unix.BPF_EXIST}
	_, err := bpfCall(unix.BPF_MAP_UPDATE_ELEM, &update)
	return err
}

func querySocketHook(cgroup int, want uint32) error {
	var ids [2]uint32
	q := struct {
		target, typ, queryFlags, attachFlags uint32
		ids                                  *uint32
		count, pad                           uint32
	}{
		target: uint32(cgroup), typ: unix.BPF_CGROUP_INET_SOCK_CREATE, queryFlags: 1, ids: &ids[0], count: 2,
	}
	if _, err := bpfCall(unix.BPF_PROG_QUERY, &q); err != nil {
		return fmt.Errorf("querying effective socket hook: %w", err)
	}
	if want == 0 && q.count == 0 || want != 0 && q.count == 1 && ids[0] == want {
		return nil
	}
	return fmt.Errorf("unexpected effective socket classifier(s)")
}

func (b *socketClassifier) attach(cgroup int, ino uint64) error {
	a := [4]uint32{uint32(b.progFD), uint32(cgroup), unix.BPF_CGROUP_INET_SOCK_CREATE, 0}
	fd, err := bpfCall(unix.BPF_LINK_CREATE, &a)
	if err != nil {
		return fmt.Errorf("attaching classifier link: %w", err)
	}
	b.linkFD = fd
	b.LinkID, err = b.linkIdentity(fd, ino)
	if err != nil {
		return err
	}
	if _, err = bpfObject(unix.BPF_OBJ_PIN, linkPin, fd); err != nil {
		return err
	}
	b.linkPinned = true
	return nil
}

func (b socketClassifier) linkIdentity(fd int, ino uint64) (uint32, error) {
	info := struct {
		typ, id, prog, pad uint32
		cgroup             uint64
		attach, pad2       uint32
	}{}
	if err := bpfInfo(fd, &info); err != nil {
		return 0, err
	}
	if info.typ != unix.BPF_LINK_TYPE_CGROUP || info.id == 0 || info.prog != b.ProgID ||
		info.cgroup != ino || info.attach != unix.BPF_CGROUP_INET_SOCK_CREATE {
		return 0, fmt.Errorf("classifier link/program/cgroup relationship mismatch")
	}
	return info.id, nil
}

func (b socketClassifier) verifyPins(ino uint64) error {
	if b.linkPinned {
		fd, err := bpfObject(unix.BPF_OBJ_GET, linkPin, 0)
		if err != nil {
			return err
		}
		id, e := b.linkIdentity(fd, ino)
		unix.Close(fd)
		if e != nil || b.LinkID != id {
			return fmt.Errorf("pinned classifier link mismatch: %v", e)
		}
	}
	if b.mapPinned {
		fd, err := bpfObject(unix.BPF_OBJ_GET, mapPin, 0)
		if err != nil {
			return err
		}
		var m [2]uint32
		e := bpfInfo(fd, &m)
		unix.Close(fd)
		if e != nil || m[0] != unix.BPF_MAP_TYPE_HASH || m[1] != b.MapID {
			return fmt.Errorf("pinned classifier map mismatch")
		}
	}
	return nil
}

func (b socketClassifier) verify(cgroup int, ino uint64, mark uint32) error {
	if !b.linkPinned || !b.mapPinned {
		return fmt.Errorf("classifier not fully pinned")
	}
	if err := b.verifyPins(ino); err != nil {
		return err
	}
	m, p, err := b.checkMapProgram(mark)
	if err != nil || m != b.MapID || p != b.ProgID {
		return fmt.Errorf("classifier identity mismatch: %v", err)
	}
	id, err := b.linkIdentity(b.linkFD, ino)
	if err != nil || id != b.LinkID {
		return fmt.Errorf("classifier link identity mismatch: %v", err)
	}
	return querySocketHook(cgroup, b.ProgID)
}

func (b *socketClassifier) unpin(ino uint64) error {
	if err := b.verifyPins(ino); err != nil {
		return err
	}
	if b.linkPinned {
		if err := os.Remove(linkPin); err != nil {
			return err
		}
		b.linkPinned = false
	}
	if b.mapPinned {
		if err := os.Remove(mapPin); err != nil {
			return err
		}
		b.mapPinned = false
	}
	b.close()
	return nil
}
