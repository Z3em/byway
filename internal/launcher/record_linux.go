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
	Policy                                config.DirectPolicy
	Baseline                              routing.Report
	Desired, Installed                    []routing.RouteObject
	CgroupDev, CgroupInode                uint64
	PinsDev, PinsInode                    uint64
	MapID, ProgID, LinkID                 uint32
	Leases                                []leaseIdentity
	Generation                            [32]byte
	Acceptance                            map[string]string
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

func readIssuanceRecord(path string, limit int) ([]byte, error) {
	b, _, err := readRecordFile(path, limit)
	return b, err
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
	prefix := "issued-" + o.ledger.Boot + "-"
	now := fmt.Sprintf("%s%08x.json", prefix, o.g.Policy.Mark)
	files, err := os.ReadDir(runtimeDir)
	if err != nil {
		return err
	}
	for _, f := range files {
		if !strings.HasPrefix(f.Name(), prefix) {
			continue
		}
		if f.Name() == now {
			return fmt.Errorf("mark already issued within this boot")
		}
		b, err := readIssuanceRecord(runtimeDir+"/"+f.Name(), 256*1024)
		var old issuanceRecord
		if err != nil || json.Unmarshal(b, &old) != nil || old.Version != 1 && old.Version != 2 || old.Boot != o.ledger.Boot ||
			old.Policy.Mark == 0 || f.Name() != fmt.Sprintf("%s%08x.json", prefix, old.Policy.Mark) ||
			old.NetworkNamespace == "" || old.Phase != "retired" || len(old.Installed) != 0 || len(old.Leases) != 0 {
			return fmt.Errorf("unretired or uncertain guest issuance; discard guest overlay")
		}
	}
	o.ledgerPath = runtimeDir + "/" + now
	return nil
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
