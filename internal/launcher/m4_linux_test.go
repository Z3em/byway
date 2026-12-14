package launcher

import (
	"encoding/binary"
	"syscall"
	"testing"

	"github.com/dkartachov/byway/internal/config"
	"golang.org/x/sys/unix"
)

// Evaluate the small fixed instruction subset offline. This checks the
// branch targets and unsigned comparison, not kernel verifier acceptance.
func TestLeaseInstructionBoundary(t *testing.T) {
	execute := func(present bool, now, deadline uint64) uint64 {
		x := leaseInstructions(51)
		var r [16]uint64
		for i := 0; i < len(x); i++ {
			op := x[i]
			dst, src := op.regs&15, op.regs>>4
			switch op.op {
			case 0x62, 0x07, 0xbf: // key setup (covered by kernel verification)
			case 0x18:
				if op.imm != 51 {
					t.Fatal("wrong map FD")
				}
				i++
			case 0x85:
				switch op.imm {
				case 1:
					if present {
						r[0] = 1
					}
				case 125:
					r[0] = now
				default:
					t.Fatal("unexpected helper")
				}
			case 0x15:
				if r[dst] == uint64(op.imm) {
					i += int(op.off)
				}
			case 0x79:
				if r[src] != 1 {
					t.Fatal("unsafe missing map load")
				}
				r[dst] = deadline
			case 0x3d:
				if r[dst] >= r[src] {
					i += int(op.off)
				}
			case 0xb7:
				r[dst] = uint64(op.imm)
			case 0x95:
				return r[0]
			default:
				t.Fatal("unknown instruction")
			}
		}
		t.Fatal("missing explicit verdict")
		return ^uint64(0)
	}
	if execute(false, 0, 1000) != 2 || execute(true, 999, 1000) != 0 || execute(true, 1000, 1000) != 2 ||
		execute(true, 1001, 1000) != 2 || execute(true, 1<<63, 1000) != 2 {
		t.Fatal("deadline does not fail closed at the exact boundary")
	}
}

func TestWitnessDelaysAndReservedSubstitution(t *testing.T) {
	g := config.GuestProfile{Policy: config.DirectPolicy{Table: 707}}
	s := supervisorState{checkpoint: checkpoint{Phase: "active"}, epoch: 3}
	const now = uint64(1000)
	if s.replyAt(witnessPacket{Kind: "renew", Epoch: 2, Cap: now + 1_000_000_000}, g, now).Kind != "stale" ||
		s.replyAt(witnessPacket{Kind: "renew", Epoch: 3, Cap: now}, g, now).Kind != "stale" {
		t.Fatal("witness authorized superseded or expired observation")
	}
	deadline := now + 900_000_000
	if p := s.replyAt(witnessPacket{Kind: "renew", Epoch: 3, Cap: deadline}, g, now); p.Kind != "ok" || p.Cap != 0 || p.PendingCap != deadline {
		t.Fatal("witness did not retain pending publication separately")
	}
	if p := s.replyAt(witnessPacket{Kind: "renewed", Cap: deadline}, g, now); p.Kind != "ok" || p.Cap != deadline || p.PendingCap != 0 {
		t.Fatal("witness did not retain committed publication")
	}
	header := make([]byte, 12)
	header[0] = unix.AF_INET
	header = binary.NativeEndian.AppendUint16(header, 8)
	header = binary.NativeEndian.AppendUint16(header, unix.RTA_TABLE)
	header = binary.NativeEndian.AppendUint32(header, 707)
	header = binary.NativeEndian.AppendUint16(header, 8)
	header = binary.NativeEndian.AppendUint16(header, unix.RTA_PRIORITY)
	header = binary.NativeEndian.AppendUint32(header, 1)
	msg := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_DELROUTE}, Data: header}
	if err := s.notify(msg, g.Policy); err != nil || !s.deleted[0] {
		t.Fatal("single reserved deletion was not witnessed")
	}
	msg.Header.Type = unix.RTM_NEWROUTE
	if err := s.notify(msg, g.Policy); err == nil {
		t.Fatal("substitution after deletion silently accepted")
	}
}

func TestDeviceUnregisterWitness(t *testing.T) {
	s := supervisorState{checkpoint: checkpoint{Phase: "active"}, uplink: 9}
	g := config.GuestProfile{}
	msg := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_DELLINK}, Data: make([]byte, 16)}
	for _, index := range []uint32{8, 9} {
		binary.NativeEndian.PutUint32(msg.Data[4:], index)
		if err := s.notify(msg, g.Policy); err != nil {
			t.Fatal(err)
		}
		want := index == s.uplink
		if s.reply(witnessPacket{Kind: "barrier"}, g).Deleted != [2]bool{want, want} {
			t.Fatal("wrong deletion evidence for ifindex", index)
		}
	}
}
