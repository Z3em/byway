package launcher

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"

	"github.com/dkartachov/byway/internal/routing"
	"golang.org/x/sys/unix"
)

func (o *owner) revoke() error {
	o.until = 0
	var err error
	for _, l := range o.leases {
		err = errors.Join(err, l.update(0))
	}
	return err
}

func (o *owner) mutate(r routing.RouteObject, add bool, fd int, proof *observation) error {
	p := witnessPacket{Kind: "expect", Event: r.Event(add)}
	if proof != nil {
		p.CheckEpoch, p.Epoch = true, proof.epoch
		if !validDeadline(proof.deadline) {
			return errSuperseded
		}
	}
	if w, err := o.witness(p); err != nil {
		if w.Kind == "stale" {
			return errSuperseded
		}
		return err
	}
	if proof != nil && !validDeadline(proof.deadline) {
		_, err := o.witness(witnessPacket{Kind: "cancel-mutation"})
		if err != nil {
			return err
		}
		return errSuperseded
	}
	err := r.MutateProgram(add, fd)
	if err != nil {
		// A timeout or lost ACK does not prove that the mutation failed.
		// In that case leave the pending intent for fail-closed recovery.
		if errors.Is(err, unix.EEXIST) {
			_, e := o.witness(witnessPacket{Kind: "cancel-mutation"})
			err = errors.Join(err, e)
		}
		return err
	}
	_, err = o.witness(witnessPacket{Kind: "mutated"})
	return err
}

func (o *owner) retireRoutes() error {
	_, seen, err := o.evidence()
	if err != nil {
		return err
	}
	o.ledger.Installed = seen
	for _, kind := range []string{"selector", "exception", "throw", "route"} {
		for i := 0; i < len(o.ledger.Installed); {
			r := o.ledger.Installed[i]
			if r.Kind != kind {
				i++
				continue
			}
			if err = o.record("retiring", "remove verified "+kind); err != nil {
				return err
			}
			if err = o.mutate(r, false, -1, nil); err != nil {
				return routing.ObjectError("delete", r, err)
			}
			o.ledger.Installed = slices.Delete(o.ledger.Installed, i, i+1)
			if err = o.record("retiring", "acknowledged removal"); err != nil {
				return err
			}
		}
	}
	if _, _, err = o.evidence(); err != nil {
		return err
	}
	for len(o.leases) != 0 {
		l := o.leases[len(o.leases)-1]
		if err = l.verify(); err != nil {
			return err
		}
		if err = o.record("retiring", "remove verified route lease pins"); err != nil {
			return err
		}
		if err = os.Remove(l.path("prog")); err != nil {
			return err
		}
		if err = os.Remove(l.path("map")); err != nil {
			return err
		}
		l.close()
		o.leases = o.leases[:len(o.leases)-1]
		o.ledger.Leases = o.ledger.Leases[:len(o.leases)]
	}
	o.ledger.Desired = nil
	return o.record("retiring", "route generation retired")
}

func (o *owner) stage(ctx context.Context, p routing.Report) error {
	if p.Decision != "propose" {
		return nil
	}
	desired := routing.DesiredObjects(o.g.Policy, p)
	for i := range desired {
		if desired[i].Kind == "route" {
			if err := o.record("preparing", "allocate closed route lease"); err != nil {
				return err
			}
			l, err := createLease()
			if err != nil {
				return err
			}
			desired[i].Lease = l.Name
			o.leases = append(o.leases, l)
			o.ledger.Leases = append(o.ledger.Leases, l.leaseIdentity)
		}
	}
	// No selector may see a partial table. Publish selectors only after
	// readback of closed defaults, throws, and local exceptions.
	o.ledger.Desired = desired
	for _, selectors := range []bool{false, true} {
		for _, r := range desired {
			if (r.Kind == "selector") != selectors {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := o.record("preparing", "exclusive add "+r.Kind); err != nil {
				return err
			}
			fd := -1
			for _, l := range o.leases {
				if l.Name == r.Lease {
					if err := l.verify(); err != nil {
						return err
					}
					fd = l.p
				}
			}
			var proof *observation
			if selectors {
				v, err := o.observe()
				if err != nil {
					return err
				}
				if v.generation != o.ledger.Generation || v.report.Decision != "propose" || !validDeadline(v.deadline) {
					return errSuperseded
				}
				proof = &v
			}
			if err := o.mutate(r, true, fd, proof); err != nil {
				return routing.ObjectError("add", r, err)
			}
			o.ledger.Installed = append(o.ledger.Installed, r)
			if err := o.record("preparing", "acknowledged add "+r.Kind); err != nil {
				return err
			}
		}
	}
	v, err := o.observe()
	if err != nil {
		return err
	}
	if v.generation != o.ledger.Generation || v.report.Decision != "propose" || !validDeadline(v.deadline) {
		return errSuperseded
	}
	o.ledger.Installed = v.seen
	return nil
}

type observation struct {
	report                       routing.Report
	seen                         []routing.RouteObject
	generation                   [32]byte
	epoch, uplinkEpoch, deadline uint64
}

var errSuperseded = errors.New("routing observation superseded")
var errProtection = errors.New("owner identity or protection verification failed")

func (o *owner) observe() (observation, error) {
	started := routing.BootNow()
	w, err := o.witness(witnessPacket{Kind: "barrier"})
	if err != nil {
		return observation{}, err
	}
	if err = o.verifyProtection(); err != nil {
		return observation{}, errors.Join(errProtection, err)
	}
	e, seen, err := o.liveEvidence(w.Deleted)
	end, endErr := o.witness(witnessPacket{Kind: "barrier"})
	if endErr != nil {
		return observation{}, endErr
	}
	if w.Epoch != end.Epoch {
		return observation{}, errSuperseded
	}
	if err != nil {
		if !e.Stable && e.Boot == o.ledger.Boot && e.Namespace == o.ledger.NetworkNamespace {
			return observation{}, errSuperseded
		}
		return observation{}, err
	}
	p := routing.Plan("guest", o.g.Policy, e)
	if routing.CheckForeign(o.g.Policy, e) != nil {
		p.Decision = "refuse"
	}
	deadline := min(e.Deadline(), started+1_000_000_000)
	if started == 0 {
		deadline = 0
	}
	return observation{p, seen, sha256.Sum256([]byte(e.Generation())), w.Epoch, w.UplinkEpoch, deadline}, nil
}

func validDeadline(deadline uint64) bool {
	now := routing.BootNow()
	return now != 0 && now < deadline
}

func (o *owner) reconcile(ctx context.Context) error {
	// A racing or incomplete scan may leave the last bounded packet lease
	// intact, but cannot supply an earlier admission decision to this caller.
	o.current = routing.Report{}
	if o.ledger.Phase != "active" {
		return fmt.Errorf("incomplete routing transaction; state retained")
	}
	v, err := o.observe()
	if err != nil {
		if errors.Is(err, errSuperseded) {
			// A racing scan is not evidence that the route changed. Never
			// extend its lease from here; admission checks the witness epoch.
			return nil
		}
		o.dirty = true
		revokeErr := o.revoke()
		if errors.Is(err, errProtection) {
			_, _ = o.witness(witnessPacket{Kind: "poison"})
		}
		return errors.Join(err, revokeErr)
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	// An expired upstream lifetime independently closes the direct paths.
	// Do not introduce a selector with no verifiable authorization.
	usable := v.report.Decision == "propose" && validDeadline(v.deadline)
	if !usable && len(o.leases) == 0 {
		return nil
	}
	if !usable || o.dirty || v.uplinkEpoch != o.uplinkEpoch || v.generation != o.ledger.Generation || len(v.seen) != len(o.ledger.Installed) ||
		len(o.leases) == 0 {
		if err = o.revoke(); err != nil {
			return err
		}
		if err = o.retireRoutes(); err != nil {
			return err
		}
		o.ledger.Generation, o.ledger.Baseline = v.generation, v.report
		if usable {
			if err = o.stage(ctx, v.report); err != nil {
				if !errors.Is(err, errSuperseded) {
					return err
				}
				if err = o.retireRoutes(); err != nil {
					return err
				}
				usable = false
			}
		}
		if err = o.record("active", "route generation staged closed"); err != nil {
			return err
		}
		o.dirty = false
		if !usable {
			return nil
		}
		stagedEpoch := v.uplinkEpoch
		v, err = o.observe()
		if errors.Is(err, errSuperseded) {
			return nil
		}
		if err != nil {
			return err
		}
		if v.uplinkEpoch != stagedEpoch {
			o.dirty = true
			return nil
		}
	}
	if v.generation != o.ledger.Generation || v.report.Decision != "propose" || len(v.seen) != len(o.ledger.Installed) ||
		ctx.Err() != nil || !validDeadline(v.deadline) {
		return nil
	}
	for _, l := range o.leases {
		got, e := l.deadline()
		if e != nil || got != o.until {
			o.dirty = true
			revokeErr := o.revoke()
			if e != nil || got != 0 {
				_, _ = o.witness(witnessPacket{Kind: "poison"})
			}
			return errors.Join(fmt.Errorf("route lease state changed outside renewal: %v", e), revokeErr)
		}
	}
	if w, e := o.witness(witnessPacket{Kind: "renew", Epoch: v.epoch, Cap: v.deadline}); e != nil {
		if w.Kind == "stale" {
			return nil
		}
		return errors.Join(e, o.revoke())
	}
	for _, l := range o.leases {
		if !validDeadline(v.deadline) {
			return o.abortRenewal()
		}
		if err = l.update(v.deadline); err != nil {
			return errors.Join(err, o.abortRenewal())
		}
	}
	w, err := o.witness(witnessPacket{Kind: "renewed", Cap: v.deadline})
	if err != nil || w.Epoch != v.epoch || !validDeadline(v.deadline) {
		return errors.Join(err, o.abortRenewal())
	}
	o.epoch, o.uplinkEpoch, o.until = v.epoch, v.uplinkEpoch, v.deadline
	p := v.report
	p.Decision, p.Authority, p.Ownership, p.Resources.State = "verified", "owner", "verified", "owned"
	o.current = p
	return nil
}

func (o *owner) abortRenewal() error {
	if err := o.revoke(); err != nil {
		return err
	}
	_, err := o.witness(witnessPacket{Kind: "closed"})
	return err
}

func (o *owner) admission() (routing.Report, uint64, error) {
	refuse := func(err error) (routing.Report, uint64, error) {
		return routing.Report{}, 0, fmt.Errorf("live guest policy not verified: %v", err)
	}
	now := routing.BootNow()
	if now == 0 || now >= o.until || o.ledger.Phase != "active" || o.current.Decision != "verified" {
		return refuse(nil)
	}
	if err := o.verifyProtection(); err != nil {
		return refuse(err)
	}
	w, err := o.witness(witnessPacket{Kind: "barrier"})
	if err != nil || w.Epoch != o.epoch {
		return refuse(err)
	}
	for _, l := range o.leases {
		if d, e := l.deadline(); e != nil || d != o.until {
			return refuse(e)
		}
	}
	if !validDeadline(o.until) {
		return refuse(nil)
	}
	return o.current, o.ledger.Revision, nil
}

func (o *owner) recover(ctx context.Context, w witnessPacket) error {
	c := w.Checkpoint
	r, b, id, err := decodeIssuance(c.Path)
	if err != nil || sha256.Sum256(b) != c.Digest || r.Revision != c.Revision || id != c.File ||
		c.Phase != "active" || r.Phase != "active" || r.Version != 2 {
		return fmt.Errorf("record does not match surviving active checkpoint: %v", err)
	}
	r.Policy.Accept = r.Acceptance
	if r.UID != o.g.UID || r.GID != o.g.GID || !reflect.DeepEqual(r.Policy, o.g.Policy) {
		return fmt.Errorf("guest policy differs from checkpoint")
	}
	if !completeGeneration(r) {
		return fmt.Errorf("incomplete active route generation")
	}
	o.ledger, o.ledgerPath, o.lastRecord, o.recordFile = r, c.Path, b, id
	o.cgroup, err = checkedMount(guestCgroup, unix.CGROUP2_SUPER_MAGIC)
	if err != nil {
		return err
	}
	o.pinsDir = true
	o.classifier.MapID, o.classifier.ProgID, o.classifier.LinkID = r.MapID, r.ProgID, r.LinkID
	bpf := &o.classifier
	if bpf.mapFD, err = bpfObject(unix.BPF_OBJ_GET, mapPin, 0); err != nil {
		return err
	}
	bpf.mapPinned = true
	if bpf.linkFD, err = bpfObject(unix.BPF_OBJ_GET, linkPin, 0); err != nil {
		return err
	}
	bpf.linkPinned = true
	progID := r.ProgID
	if bpf.progFD, err = bpfCall(unix.BPF_PROG_GET_FD_BY_ID, &progID); err != nil {
		return err
	}
	for _, id := range r.Leases {
		l, err := openLease(id)
		if err != nil {
			return err
		}
		o.leases = append(o.leases, l)
		if got, err := l.deadline(); err != nil || got != 0 && got != w.Cap && got != w.PendingCap {
			return fmt.Errorf("route lease outside witnessed bound: %v", err)
		}
	}
	if err = o.verifyProtection(); err != nil {
		return err
	}
	if _, _, err = o.evidence(); err != nil {
		return err
	}
	// Do not renew the adopted generation, even when the network appears
	// unchanged. Reconcile from a closed, verified inventory.
	if err = o.revoke(); err != nil {
		return err
	}
	o.dirty = true
	return o.reconcile(ctx)
}

func completeGeneration(r issuanceRecord) bool {
	if len(r.Desired) == 0 {
		return len(r.Installed) == 0 && len(r.Leases) == 0
	}
	if r.Baseline.Decision != "propose" || len(r.Leases) == 0 || len(r.Leases) > 2 {
		return false
	}
	want := routing.DesiredObjects(r.Policy, r.Baseline)
	if len(want) != len(r.Desired) || len(want) != len(r.Installed) {
		return false
	}
	i := 0
	for k := range want {
		if want[k].Kind == "route" {
			if i == len(r.Leases) {
				return false
			}
			id := r.Leases[i]
			if len(id.Name) != 34 || id.Name[:2] != "bw" || id.MapID == 0 || id.ProgID == 0 {
				return false
			}
			if _, err := hex.DecodeString(id.Name[2:]); err != nil {
				return false
			}
			if i == 1 && (id.Name == r.Leases[0].Name || id.MapID == r.Leases[0].MapID || id.ProgID == r.Leases[0].ProgID) {
				return false
			}
			want[k].Lease = id.Name
			i++
		}
		if !reflect.DeepEqual(want[k], r.Desired[k]) {
			return false
		}
		if !slices.ContainsFunc(r.Installed, func(got routing.RouteObject) bool {
			if got.Seen == nil {
				return false
			}
			got.Seen = nil
			return reflect.DeepEqual(got, want[k])
		}) {
			return false
		}
	}
	return i == len(r.Leases)
}
