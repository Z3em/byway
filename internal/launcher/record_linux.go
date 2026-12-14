package launcher

import (
	"bytes"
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
	Boot, NetworkNamespace, Phase, Intent string
	UID, GID                              uint32
	Policy                                config.DirectPolicy
	Baseline                              routing.Report
	Desired, Installed                    []routing.RouteObject
	CgroupDev, CgroupInode                uint64
	PinsDev, PinsInode                    uint64
	MapID, ProgID, LinkID                 uint32
}

func (o *owner) verifyRecord() error {
	b, err := readIssuanceRecord(o.ledgerPath, len(o.lastRecord))
	if err != nil || !bytes.Equal(b, o.lastRecord) {
		return fmt.Errorf("owner record missing or changed: %v", err)
	}
	return nil
}

func readIssuanceRecord(path string, limit int) ([]byte, error) {
	fd, err := config.OpenTrusted(path)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	if err != nil || st.Mode&0777 != 0600 || st.Nlink != 1 || st.Size <= 0 || st.Size > int64(limit) {
		unix.Close(fd)
		return nil, fmt.Errorf("unsafe owner record")
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || int64(len(b)) != st.Size {
		return nil, fmt.Errorf("owner record changed while reading")
	}
	return b, nil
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
		if err != nil || json.Unmarshal(b, &old) != nil || old.Version != 1 || old.Boot != o.ledger.Boot ||
			old.Policy.Mark == 0 || f.Name() != fmt.Sprintf("%s%08x.json", prefix, old.Policy.Mark) ||
			old.NetworkNamespace == "" || old.Phase != "retired" || len(old.Installed) != 0 {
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
	o.lastRecord = b
	return nil
}
