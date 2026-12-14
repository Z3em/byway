package launcher

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

type leaseIdentity struct {
	Name          string
	MapID, ProgID uint32
}

type routeLease struct {
	leaseIdentity
	m, p int
}

func leaseInstructions(fd int) []bpfInstruction {
	return []bpfInstruction{
		{0x62, 0x0a, -4, 0}, // u32 key = 0
		{0xbf, 0xa2, 0, 0},
		{0x07, 0x02, 0, -4},
		{0x18, 0x11, 0, int32(fd)},
		{},
		{0x85, 0, 0, 1}, // map_lookup_elem
		{0x15, 0, 5, 0}, // missing -> drop
		{0x79, 0x07, 0, 0},
		{0x85, 0, 0, 125},  // ktime_get_boot_ns
		{0x3d, 0x70, 2, 0}, // now >= deadline -> drop
		{0xb7, 0, 0, 0},
		{0x95, 0, 0, 0},
		{0xb7, 0, 0, 2}, // BPF_DROP
		{0x95, 0, 0, 0},
	}
}

func (l routeLease) path(suffix string) string { return guestPins + "/" + l.Name + "_" + suffix }
func (l routeLease) close()                    { closeFDs([]int{l.m, l.p}) }

func createLease() (l routeLease, err error) {
	l.m, l.p = -1, -1
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return l, err
	}
	l.Name = fmt.Sprintf("bw%x", nonce)
	var mapPinned, progPinned bool
	defer func() {
		if err != nil {
			if progPinned {
				err = errors.Join(err, os.Remove(l.path("prog")))
			}
			if mapPinned {
				err = errors.Join(err, os.Remove(l.path("map")))
			}
			l.close()
		}
	}()
	create := [5]uint32{unix.BPF_MAP_TYPE_HASH, 4, 8, 1, 0}
	if l.m, err = bpfCall(unix.BPF_MAP_CREATE, &create); err != nil {
		return l, err
	}
	insns := leaseInstructions(l.m)
	license := [4]byte{'G', 'P', 'L'}
	load := struct {
		typ, count uint32
		insns      *bpfInstruction
		license    *byte
	}{unix.BPF_PROG_TYPE_LWT_OUT, uint32(len(insns)), &insns[0], &license[0]}
	if l.p, err = bpfCall(unix.BPF_PROG_LOAD, &load); err != nil {
		return l, fmt.Errorf("load route deadline program: %w", err)
	}
	if l.MapID, l.ProgID, err = l.identities(); err != nil {
		return l, err
	}
	if _, err = bpfObject(unix.BPF_OBJ_PIN, l.path("map"), l.m); err != nil {
		return l, err
	}
	mapPinned = true
	if _, err = bpfObject(unix.BPF_OBJ_PIN, l.path("prog"), l.p); err != nil {
		return l, err
	}
	progPinned = true
	return l, l.verify()
}

func (l routeLease) identities() (uint32, uint32, error) {
	var m [6]uint32
	if err := bpfInfo(l.m, &m); err != nil {
		return 0, 0, err
	}
	if m != [6]uint32{unix.BPF_MAP_TYPE_HASH, m[1], 4, 8, 1, 0} || m[1] == 0 {
		return 0, 0, fmt.Errorf("unexpected route lease map")
	}
	typ, id, mapID, err := programIdentity(l.p)
	if err != nil || typ != unix.BPF_PROG_TYPE_LWT_OUT || mapID != m[1] {
		return 0, 0, fmt.Errorf("route deadline program relationship mismatch: %v", err)
	}
	return m[1], id, nil
}

func programIdentity(fd int) (typ, id, mapID uint32, err error) {
	p := struct {
		typ, id               uint32
		tag                   [8]byte
		jitLen, xlatedLen     uint32
		jit, xlated, loadTime uint64
		uid, count            uint32
		ids                   *uint32
	}{count: 1, ids: &mapID}
	err = bpfInfo(fd, &p)
	if err == nil && (p.uid != 0 || p.id == 0 || p.count != 1) {
		err = fmt.Errorf("unexpected BPF program identity")
	}
	return p.typ, p.id, mapID, err
}

func openLease(id leaseIdentity) (routeLease, error) {
	l := routeLease{id, -1, -1}
	var err error
	l.m, err = bpfObject(unix.BPF_OBJ_GET, l.path("map"), 0)
	if err == nil {
		l.p, err = bpfObject(unix.BPF_OBJ_GET, l.path("prog"), 0)
	}
	if err == nil {
		err = l.check()
	}
	if err != nil {
		l.close()
	}
	return l, err
}

func (l routeLease) check() error {
	m, p, err := l.identities()
	if err != nil || m != l.MapID || p != l.ProgID {
		return fmt.Errorf("route lease identity mismatch: %v", err)
	}
	return nil
}

func (l routeLease) verify() error {
	if err := l.check(); err != nil {
		return err
	}
	pinned, err := openLease(l.leaseIdentity)
	if err == nil {
		pinned.close()
	}
	return err
}

func (l routeLease) update(deadline uint64) error {
	key := uint32(0)
	if deadline == 0 {
		a := struct {
			fd, pad uint32
			key     *uint32
		}{uint32(l.m), 0, &key}
		_, err := bpfCall(unix.BPF_MAP_DELETE_ELEM, &a)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	a := struct {
		fd, pad uint32
		key     *uint32
		value   *uint64
		flags   uint64
	}{uint32(l.m), 0, &key, &deadline, unix.BPF_ANY}
	_, err := bpfCall(unix.BPF_MAP_UPDATE_ELEM, &a)
	return err
}

func (l routeLease) deadline() (uint64, error) {
	var key uint32
	var value uint64
	a := struct {
		fd, pad uint32
		key     *uint32
		value   *uint64
	}{uint32(l.m), 0, &key, &value}
	_, err := bpfCall(unix.BPF_MAP_LOOKUP_ELEM, &a)
	if errors.Is(err, unix.ENOENT) {
		err = nil
	}
	return value, err
}
