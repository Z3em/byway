package launcher

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/dkartachov/byway/internal/config"
	"github.com/dkartachov/byway/internal/routing"
)

type issuanceRecord struct {
	Version                               int
	Revision                              uint64
	Boot, NetworkNamespace, Phase, Intent string
	UID, GID                              uint32
	routeGeneration
	CgroupDev, CgroupInode uint64
	PinsDev, PinsInode     uint64
	MapID, ProgID, LinkID  uint32
	Snapshot               string           `json:",omitempty"`
	InitialMark            uint32           `json:",omitempty"`
	Issued                 []uint32         `json:",omitempty"`
	Other                  *routeGeneration `json:",omitempty"`
}

type routeGeneration struct {
	Policy             config.DirectPolicy
	Baseline           routing.Report
	Desired, Installed []routing.RouteObject
	Leases             []leaseIdentity
	Generation         [32]byte
	Acceptance         map[string]string
	Selection          string `json:",omitempty"`
	Slot               int    `json:",omitempty"`
	UplinkEpoch        uint64 `json:",omitempty"`
}

type recordFileID struct {
	Dev, Ino uint64
	Changed  unix.Timespec
}

func decodeIssuance(path string) (issuanceRecord, []byte, recordFileID, error) {
	var r issuanceRecord
	b, id, err := readRecordFile(path, recordLimit)
	if err != nil {
		return r, nil, id, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	d.DisallowUnknownFields()
	if err = d.Decode(&r); err != nil {
		return r, nil, id, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return r, nil, id, fmt.Errorf("trailing issuance data")
	}
	return r, b, id, nil
}

func (o *owner) verifyRecord() error {
	b, id, err := readRecordFile(o.ledgerPath, len(o.lastRecord))
	if err != nil || !bytes.Equal(b, o.lastRecord) || id != o.recordFile {
		return fmt.Errorf("owner record missing or changed: %v", err)
	}
	return nil
}

func readRecordFile(path string, limit int) ([]byte, recordFileID, error) {
	fd, err := config.OpenTrusted(path)
	if err != nil {
		return nil, recordFileID{}, err
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	if err != nil || st.Mode&0777 != 0600 || st.Nlink != 1 || st.Size <= 0 || st.Size > int64(limit) {
		unix.Close(fd)
		return nil, recordFileID{}, fmt.Errorf("unsafe owner record")
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	var end, named unix.Stat_t
	if err != nil || int64(len(b)) != st.Size || unix.Fstat(fd, &end) != nil ||
		end.Ctim != st.Ctim || end.Size != st.Size || end.Nlink != 1 ||
		unix.Lstat(path, &named) != nil || named.Dev != st.Dev || named.Ino != st.Ino || named.Ctim != st.Ctim {
		return nil, recordFileID{}, fmt.Errorf("owner record changed while reading")
	}
	return b, recordFileID{uint64(st.Dev), st.Ino, st.Ctim}, nil
}

func (o *owner) issuePath() error {
	if err := o.readHistory(""); err != nil {
		return err
	}
	if o.history[o.g.Policy.Mark] {
		return fmt.Errorf("mark already issued within this boot")
	}
	o.ledgerPath = fmt.Sprintf("%s/issued-%s-%08x.json", runtimeDir, o.ledger.Boot, o.g.Policy.Mark)
	return nil
}

func (o *owner) readHistory(current string) error {
	prefix := "issued-" + o.ledger.Boot + "-"
	files, err := os.ReadDir(runtimeDir)
	if err != nil {
		return err
	}
	o.history = make(map[uint32]bool)
	for _, f := range files {
		if !strings.HasPrefix(f.Name(), prefix) || runtimeDir+"/"+f.Name() == current {
			continue
		}
		b, _, err := readRecordFile(runtimeDir+"/"+f.Name(), recordLimit)
		var old issuanceRecord
		if err != nil || json.Unmarshal(b, &old) != nil || old.Version < 1 || old.Version > 3 || old.Boot != o.ledger.Boot ||
			old.Policy.Mark == 0 || f.Name() != fmt.Sprintf("%s%08x.json", prefix, old.pathMark()) ||
			old.NetworkNamespace == "" || old.Phase != "retired" || len(old.Installed) != 0 || len(old.Leases) != 0 ||
			old.Other != nil || !old.validHistory() {
			return fmt.Errorf("unretired or uncertain guest issuance; discard guest overlay")
		}
		o.history[old.Policy.Mark] = true
		for _, mark := range old.Issued {
			o.history[mark] = true
		}
	}
	return nil
}

func (r issuanceRecord) pathMark() uint32 {
	if r.Version == 3 {
		return r.InitialMark
	}
	return r.Policy.Mark
}

func (r issuanceRecord) validHistory() bool {
	if r.Version != 3 {
		return r.InitialMark == 0 && len(r.Issued) == 0 && r.Other == nil
	}
	if len(r.Issued) == 0 || len(r.Issued) > 64 || r.Issued[0] != r.InitialMark {
		return false
	}
	seen := make(map[uint32]bool)
	for _, mark := range r.Issued {
		if mark == 0 || seen[mark] {
			return false
		}
		seen[mark] = true
	}
	return seen[r.Policy.Mark] && (r.Other == nil || seen[r.Other.Policy.Mark] && r.Other.Slot != r.Slot)
}

func marshalReport(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // reports and issuance records carry only JSON types
	}
	return string(b)
}

func (o *owner) record(phase, intent string) error {
	first := len(o.lastRecord) == 0
	if !first {
		if err := o.verifyRecord(); err != nil {
			return err
		}
	}
	o.ledger.Phase, o.ledger.Intent = phase, intent
	o.ledger.Revision++
	o.ledger.MapID, o.ledger.ProgID, o.ledger.LinkID = o.classifier.MapID, o.classifier.ProgID, o.classifier.LinkID
	b := []byte(marshalReport(o.ledger) + "\n")
	f, err := os.CreateTemp(runtimeDir, ".guest-record-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	n, err := f.Write(b)
	if err == nil && n != len(b) {
		err = fmt.Errorf("short record write")
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if first {
		err = unix.Renameat2(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, o.ledgerPath, unix.RENAME_NOREPLACE)
	} else {
		err = os.Rename(f.Name(), o.ledgerPath)
	}
	if err != nil {
		return err
	}
	d, err := os.Open(runtimeDir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return err
	}
	found, id, err := readRecordFile(o.ledgerPath, len(b))
	if err != nil || !bytes.Equal(found, b) {
		return fmt.Errorf("durable record readback mismatch: %v", err)
	}
	o.lastRecord, o.recordFile = b, id
	_, err = o.witness(witnessPacket{Kind: "checkpoint", Checkpoint: checkpoint{
		Path: o.ledgerPath, Phase: phase, Digest: sha256.Sum256(b), Revision: o.ledger.Revision, File: id,
	}})
	return err
}
