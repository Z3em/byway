package launcher

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/dkartachov/byway/internal/config"
	"github.com/dkartachov/byway/internal/routing"
	"golang.org/x/sys/unix"
)

const recordLimit = 256 << 10

type checkpoint struct {
	Path, Phase string
	Digest      [32]byte
	Revision    uint64
	File        recordFileID
}

type witnessPacket struct {
	Kind, Error                              string
	Checkpoint                               checkpoint
	Event                                    routing.RouteEvent
	Epoch, Cap                               uint64
	PendingCap                               uint64
	Deleted                                  [2]bool
	Sequence                                 uint64
	UplinkEpoch                              uint64
	CheckEpoch                               bool
	Socket                                   socketIdentity
	Slot                                     int
	SlotDeleted                              [2][2]bool
	SlotCap, SlotPendingCap, SlotUplinkEpoch [2]uint64
	MutationPending                          bool
}

func witnessSend(fd int, p witnessPacket) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	n, err := unix.SendmsgN(fd, b, nil, nil, unix.MSG_NOSIGNAL|unix.MSG_DONTWAIT)
	if err == nil && n != len(b) {
		err = fmt.Errorf("short witness packet")
	}
	return err
}

func witnessReceive(fd int) (p witnessPacket, err error) {
	var b [4096]byte
	n, _, f, _, err := unix.Recvmsg(fd, b[:], nil, unix.MSG_DONTWAIT)
	if err != nil {
		return p, err
	}
	if f != 0 || n == 0 || json.Unmarshal(b[:n], &p) != nil {
		return p, fmt.Errorf("lost or malformed owner witness channel")
	}
	return p, nil
}

func (o *owner) witness(p witnessPacket) (witnessPacket, error) {
	var reply witnessPacket
	if o.witnessLost {
		return reply, fmt.Errorf("owner witness continuity lost")
	}
	o.witnessSequence++
	p.Sequence = o.witnessSequence
	if err := witnessSend(o.supervisor, p); err != nil {
		o.witnessLost = true
		return reply, err
	}
	if _, err := waitFD(o.supervisor, unix.POLLIN, time.Now().Add(2*time.Second)); err != nil {
		o.witnessLost = true
		return reply, err
	}
	reply, err := witnessReceive(o.supervisor)
	if err != nil || reply.Sequence != p.Sequence {
		o.witnessLost = true
		return reply, fmt.Errorf("owner witness reply lost or out of sequence: %v", err)
	}
	if err == nil && reply.Kind != "ok" {
		err = fmt.Errorf("owner witness refused: %s", reply.Error)
	}
	return reply, err
}

type supervisorState struct {
	checkpoint  checkpoint
	epoch, cap  uint64
	pendingCap  uint64
	uplinkEpoch uint64
	uplink      uint32
	pending     *routing.RouteEvent
	observed    bool
	// A kernel device removal can delete a route automatically. Retain the
	// intervening deletion even if a replacement interface gets the name.
	deleted      [2]bool
	linkGone     bool
	uncertain    error
	socket       socketIdentity
	slots        [2]slotWitness
	activeSlot   int
	lastIssuance issuanceRecord
}

type slotWitness struct {
	cap, pendingCap, uplinkEpoch uint64
	uplink                       uint32
	deleted                      [2]bool
	linkGone                     bool
	hasGeneration                bool
}

type socketIdentity struct{ Dev, Ino uint64 }

func currentSocket() (socketIdentity, error) {
	var st unix.Stat_t
	if err := unix.Lstat(ownerSock, &st); err != nil {
		return socketIdentity{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Mode&0777 != 0600 || st.Uid != 0 {
		return socketIdentity{}, fmt.Errorf("unexpected socket path object")
	}
	return socketIdentity{uint64(st.Dev), st.Ino}, nil
}

func (o *owner) listener(old socketIdentity) (int, error) {
	if old.Ino == 0 {
		if _, err := os.Lstat(ownerSock); !os.IsNotExist(err) {
			return -1, fmt.Errorf("unexpected socket path object")
		}
	} else if got, err := currentSocket(); err != nil || got != old {
		return -1, fmt.Errorf("owner socket identity changed: %v", err)
	}
	fd, err := listenDaemon(ownerSock, 0600)
	if err != nil {
		return -1, err
	}
	id, err := currentSocket()
	if err == nil {
		_, err = o.witness(witnessPacket{Kind: "socket", Socket: id})
	}
	if err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("new owner socket unverifiable: %v", err)
	}
	return fd, nil
}

func (s *supervisorState) notify(m syscall.NetlinkMessage, policy config.DirectPolicy) error {
	s.epoch++
	if routing.UplinkEvent(m, s.uplink) {
		s.uplinkEpoch = s.epoch
		// Device unregister can flush IPv4 routes without an individual
		// DELROUTE. Still require verified vacancy and reject reappearance.
		if m.Header.Type == unix.RTM_DELLINK && s.checkpoint.Phase == "active" {
			s.linkGone = true
		}
	}
	e, ok, err := routing.ProtectedEvent(m)
	if err != nil || !ok {
		return err
	}
	if e.Table != policy.Table && (!e.Rule || !slices.Contains(policy.Priorities[:], e.Priority)) {
		return nil
	}
	if s.pending != nil && *s.pending == e && !s.observed {
		s.observed = true
		return nil
	}
	if (s.checkpoint.Phase == "active" || s.checkpoint.Phase == "guarded-updating") &&
		!e.Add && e.Default && e.Priority == 1 && !s.deleted[e.Family] {
		s.deleted[e.Family] = true
		return nil
	}
	return fmt.Errorf("unexpected notification for reserved route or rule")
}

func (s *supervisorState) notifySelections(m syscall.NetlinkMessage, g config.GuestProfile) error {
	if g.Initial == "" {
		return s.notify(m, g.Policy)
	}
	s.epoch++
	for i := range s.slots {
		slot := &s.slots[i]
		if routing.UplinkEvent(m, slot.uplink) {
			slot.uplinkEpoch = s.epoch
			if m.Header.Type == unix.RTM_DELLINK && slot.hasGeneration {
				slot.linkGone = true
			}
		}
	}
	e, ok, err := routing.ProtectedEvent(m)
	if !ok || err != nil {
		return err
	}
	for _, sel := range g.Selections {
		if e.Table != sel.Policy.Table && (!e.Rule || !slices.Contains(sel.Policy.Priorities[:], e.Priority)) {
			continue
		}
		if s.pending != nil && *s.pending == e && !s.observed {
			s.observed = true
			return nil
		}
		slot := &s.slots[sel.Slot]
		if slot.hasGeneration && !e.Add && e.Default && e.Priority == 1 && !slot.deleted[e.Family] {
			slot.deleted[e.Family] = true
			return nil
		}
		return fmt.Errorf("unexpected notification for reserved slot %d", sel.Slot)
	}
	return nil
}

func (s *supervisorState) reply(p witnessPacket, g config.GuestProfile) witnessPacket {
	return s.replyAt(p, g, routing.BootNow())
}

func (s *supervisorState) replyAt(p witnessPacket, g config.GuestProfile, now uint64) witnessPacket {
	fail := func(err error) witnessPacket {
		s.uncertain = err
		return witnessPacket{Kind: "error", Error: err.Error()}
	}
	if s.uncertain != nil {
		return fail(s.uncertain)
	}
	if p.Slot < 0 || p.Slot >= len(s.slots) {
		return fail(fmt.Errorf("invalid witness slot"))
	}
	cap, pendingCap := &s.cap, &s.pendingCap
	canRenew := s.checkpoint.Phase == "active"
	if g.Initial != "" {
		slot := &s.slots[p.Slot]
		cap, pendingCap = &slot.cap, &slot.pendingCap
		canRenew = slot.hasGeneration && (s.checkpoint.Phase == "switch-prepared" ||
			p.Slot == s.activeSlot && (s.checkpoint.Phase == "active" ||
				s.checkpoint.Phase == "switch-staging" || s.checkpoint.Phase == "switch-retiring"))
	}
	switch p.Kind {
	case "hello", "barrier":
	case "socket":
		id, err := currentSocket()
		if err != nil || id != p.Socket {
			return fail(fmt.Errorf("unverified owner listener identity: %v", err))
		}
		s.socket = id
	case "renew":
		if s.pending != nil || *pendingCap != 0 || !canRenew || s.epoch != p.Epoch ||
			now == 0 || p.Cap <= now || p.Cap-now > 1_000_000_000 {
			// A stale observation is retryable, unlike lost provenance.
			return witnessPacket{Kind: "stale", Error: "lease observation superseded or expired"}
		}
		*pendingCap = p.Cap
	case "renewed":
		if *pendingCap == 0 || p.Cap != *pendingCap {
			return fail(fmt.Errorf("unwitnessed lease publication"))
		}
		*cap, *pendingCap = p.Cap, 0
	case "closed":
		*cap, *pendingCap = 0, 0
	case "poison":
		return fail(fmt.Errorf("worker detected unexpected owned state"))
	case "expect":
		if s.pending != nil || s.checkpoint.Phase == "active" || s.checkpoint.Phase == "switch-prepared" {
			return fail(fmt.Errorf("uncheckpointed kernel mutation"))
		}
		if p.CheckEpoch && p.Epoch != s.epoch {
			return witnessPacket{Kind: "stale", Error: "selector publication superseded"}
		}
		s.pending, s.observed = &p.Event, false
	case "mutated":
		if s.pending == nil || !s.observed {
			return fail(fmt.Errorf("missing reserved kernel notification"))
		}
		s.pending = nil
	case "cancel-mutation":
		if s.pending == nil || s.observed {
			return fail(fmt.Errorf("kernel mutation outcome uncertain"))
		}
		s.pending = nil
	case "checkpoint":
		c := p.Checkpoint
		if s.pending != nil || c.Revision != s.checkpoint.Revision+1 ||
			s.checkpoint.Path != "" && c.Path != s.checkpoint.Path ||
			filepath.Dir(c.Path) != runtimeDir || !strings.HasSuffix(c.Path, fmt.Sprintf("-%08x.json", g.Policy.Mark)) {
			return fail(fmt.Errorf("checkpoint sequence or path mismatch"))
		}
		r, b, id, err := decodeIssuance(c.Path)
		if err != nil || sha256.Sum256(b) != c.Digest || r.Revision != c.Revision || r.Phase != c.Phase ||
			r.pathMark() != g.Policy.Mark || id != c.File || !r.validHistory() {
			return fail(fmt.Errorf("durable issuance checkpoint mismatch: %v", err))
		}
		if g.Initial != "" {
			if err = validateSnapshot(r, g); err != nil {
				return fail(err)
			}
			if err = verifySwitchCheckpoint(s.lastIssuance, r); err != nil {
				return fail(err)
			}
			s.activeSlot = r.Slot
			var present [2]bool
			for _, gen := range []*routeGeneration{&r.routeGeneration, r.Other} {
				if gen == nil {
					continue
				}
				present[gen.Slot] = true
				slot := &s.slots[gen.Slot]
				slot.uplink = gen.Baseline.IfIndex
				slot.hasGeneration = len(gen.Installed) != 0
				if !slot.hasGeneration && len(gen.Leases) == 0 {
					*slot = slotWitness{uplink: gen.Baseline.IfIndex, uplinkEpoch: slot.uplinkEpoch}
				}
				// A guarded update record is written only after the worker
				// consumed any witnessed auto-deletion into the installed
				// inventory. New missing routes still require fresh evidence.
				if r.Phase == "guarded-updating" && gen.Policy.BlockUnavailable {
					slot.deleted = [2]bool{}
					slot.linkGone = false
				}
			}
			for i := range s.slots {
				if !present[i] {
					s.slots[i] = slotWitness{}
				}
			}
			s.lastIssuance = r
		} else if c.Phase == "active" && s.checkpoint.Phase != "active" {
			s.cap, s.pendingCap = 0, 0
			s.uplink = r.Baseline.IfIndex
		}
		if len(r.Installed) == 0 && len(r.Leases) == 0 {
			s.deleted = [2]bool{}
			s.linkGone = false
		}
		if r.Phase == "guarded-updating" && r.Policy.BlockUnavailable {
			s.deleted = [2]bool{}
			s.linkGone = false
		}
		s.checkpoint = c
	default:
		return fail(fmt.Errorf("unexpected witness request"))
	}
	deleted := s.deleted
	if s.linkGone {
		deleted = [2]bool{true, true}
	}
	reply := witnessPacket{Kind: "ok", Checkpoint: s.checkpoint, Epoch: s.epoch, Cap: s.cap, PendingCap: s.pendingCap,
		Deleted: deleted, UplinkEpoch: s.uplinkEpoch, Socket: s.socket, MutationPending: s.pending != nil}
	for i, slot := range s.slots {
		reply.SlotCap[i], reply.SlotPendingCap[i], reply.SlotUplinkEpoch[i] = slot.cap, slot.pendingCap, slot.uplinkEpoch
		reply.SlotDeleted[i] = slot.deleted
		if slot.linkGone {
			reply.SlotDeleted[i] = [2]bool{true, true}
		}
	}
	return reply
}

func runOwner() error {
	if err := adminGuest(); err != nil {
		return err
	}
	g, err := config.LoadGuest()
	if err != nil {
		return err
	}
	lock, err := daemonLock(runtimeDir + "/owner.lock")
	if err != nil {
		return err
	}
	defer unix.Close(lock)
	watch, err := routing.Watch()
	if err != nil {
		return err
	}
	defer unix.Close(watch)
	ctx, stop := signal.NotifyContext(context.Background(), unix.SIGTERM, unix.SIGINT)
	defer stop()
	s := supervisorState{}
	defer func() {
		if got, err := currentSocket(); err == nil && got == s.socket {
			_ = unix.Unlink(ownerSock)
		}
	}()
	for {
		status, err := superviseChild(ctx, &s, g, watch)
		if err != nil {
			return err
		}
		if status == nil {
			if s.checkpoint.Phase == "retired" {
				return nil
			}
			return fmt.Errorf("owner exited without verified retirement")
		}
		if ctx.Err() != nil || s.uncertain != nil || s.pending != nil ||
			(s.checkpoint.Phase != "active" && s.checkpoint.Phase != "guarded-updating" &&
				s.checkpoint.Phase != "switch-prepared" && s.checkpoint.Phase != "switch-retiring") ||
			status.ExitCode() == 125 {
			return fmt.Errorf("owner recovery refused (%v; %v); discard guest overlay", status, s.uncertain)
		}
		fmt.Fprintln(os.Stderr, "byway: owner guest worker lost; verifying supervised recovery")
	}
}

func superviseChild(ctx context.Context, s *supervisorState, g config.GuestProfile, watch int) (*exec.ExitError, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(pair[0])
	child := os.NewFile(uintptr(pair[1]), "owner witness")
	cmd := exec.Command("/proc/self/exe", "--internal-owner")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{child}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: unix.SIGKILL}
	err = cmd.Start()
	child.Close()
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		_ = cmd.Process.Signal(unix.SIGTERM)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stopping := ctx
	defer func() { _ = cmd.Process.Kill() }()
	drain := func() {
		if e := routing.DrainWatch(watch, func(m syscall.NetlinkMessage) error { return s.notifySelections(m, g) }); e != nil {
			s.uncertain = e
		}
	}
	for {
		select {
		case e := <-done:
			drain()
			if e == nil {
				return nil, nil
			}
			if exit, ok := e.(*exec.ExitError); ok {
				return exit, nil
			}
			return nil, e
		case <-stopping.Done():
			_ = cmd.Process.Signal(unix.SIGTERM)
			stopping = context.Background()
		default:
		}
		poll := []unix.PollFd{{Fd: int32(watch), Events: unix.POLLIN}, {Fd: int32(pair[0]), Events: unix.POLLIN}}
		_, e := unix.Poll(poll, 50)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return nil, e
		}
		if poll[0].Revents != 0 {
			drain()
		}
		if poll[1].Revents&unix.POLLIN != 0 {
			p, e := witnessReceive(pair[0])
			if e == nil {
				drain()
				reply := s.reply(p, g)
				reply.Sequence = p.Sequence
				_ = witnessSend(pair[0], reply)
			}
		}
	}
}
