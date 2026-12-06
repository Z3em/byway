//go:build linux && amd64

package main

import (
	"slices"
	"testing"
	"unsafe"
)

// Model only the emitted instructions. This checks the actual branch offsets
// and mark read/write order without loading BPF or touching a cgroup.
func trace(t *testing.T, code []insn, family, mark uint32) (reads, writes []uint32) {
	t.Helper()
	var r0, r2 uint32
	for pc, steps := 0, 0; pc >= 0 && pc < len(code) && steps < len(code); pc, steps = pc+1, steps+1 {
		i := code[pc]
		switch {
		case i == (insn{0x61, 0x12, 4, 0}):
			r2 = family
		case i == (insn{0x61, 0x12, 16, 0}):
			r2 = mark
			reads = append(reads, mark)
		case i.code == 0x55 && i.regs == 0x02:
			if r2 != uint32(i.imm) {
				pc += int(i.off)
			}
		case i.code == 0xb7 && i.regs == 0x02 && i.off == 0:
			r2 = uint32(i.imm)
		case i.code == 0x44 && i.regs == 0x02 && i.off == 0:
			r2 |= uint32(i.imm)
		case i == (insn{0x63, 0x21, 16, 0}):
			mark = r2
			writes = append(writes, mark)
		case i == (insn{0xb7, 0x00, 0, 1}):
			r0 = 1
		case i == (insn{0x95, 0x00, 0, 0}) && r0 == 1:
			return reads, writes
		default:
			t.Fatalf("unexpected instruction or deny at %d: %+v", pc, i)
		}
	}
	t.Fatal("instruction stream did not return allow")
	return nil, nil
}

func TestProgram(t *testing.T) {
	if i := (insn{}); unsafe.Sizeof(i) != 8 || unsafe.Offsetof(i.regs) != 1 ||
		unsafe.Offsetof(i.off) != 2 || unsafe.Offsetof(i.imm) != 4 {
		t.Fatal("unexpected bpf_insn layout")
	}
	for _, tt := range []struct {
		phase         string
		reads, writes []uint32
	}{
		{"baseline", []uint32{0}, []uint32{labMark}},
		{"lifecycle", []uint32{0}, []uint32{labMark}},
		{"automatic-expiry", []uint32{0}, []uint32{labMark}},
		{"seed-exact", []uint32{vpnMark}, []uint32{vpnMark}},
		{"seed-other", []uint32{otherMark}, []uint32{otherMark}},
		{"replace", []uint32{0}, []uint32{labMark, vpnMark}},
		{"merge", []uint32{0, labMark}, []uint32{labMark, labMark | vpnMark}},
	} {
		t.Run(tt.phase, func(t *testing.T) {
			code, err := program(tt.phase)
			if err != nil {
				t.Fatal(err)
			}
			check := func(family, initial uint32, wantReads, wantWrites []uint32) {
				t.Helper()
				reads, writes := trace(t, code, family, initial)
				if !slices.Equal(reads, wantReads) || !slices.Equal(writes, wantWrites) {
					t.Fatalf("family %d initial %#x: reads %#x writes %#x, want %#x %#x",
						family, initial, reads, writes, wantReads, wantWrites)
				}
			}
			check(10, 0, tt.reads, tt.writes)
			check(2, 0, nil, nil)
			check(2, vpnMark, nil, nil)
			if tt.phase == "baseline" || tt.phase == "lifecycle" || tt.phase == "automatic-expiry" {
				for _, mark := range []uint32{vpnMark, otherMark, labMark, labMark | vpnMark, 0xffffffff} {
					check(10, mark, []uint32{mark}, nil)
				}
			}
		})
	}
	if _, err := program("unknown"); err == nil {
		t.Fatal("accepted unknown phase")
	}
}
