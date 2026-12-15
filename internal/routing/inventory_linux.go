package routing

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/dkartachov/byway/internal/config"
)

const dumpLimit = 2 << 20

type boundedDump struct{ buf bytes.Buffer }

func (b *boundedDump) Write(p []byte) (int, error) {
	if len(p) > dumpLimit-b.buf.Len() {
		return 0, fmt.Errorf("inventory dump exceeds limit")
	}
	return b.buf.Write(p)
}

func dump(ctx context.Context, path string, args ...string) []byte {
	sub, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(sub, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.WaitDelay = 200 * time.Millisecond
	var stdout boundedDump
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil
	}
	return stdout.buf.Bytes()
}

func selectHelper(validate func(string) error, candidates ...string) string {
	for _, path := range candidates {
		if validate(path) == nil {
			return path
		}
	}
	return ""
}

func decodeRows(b []byte, nft bool) []row {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var rows []row
	if nft {
		var doc struct {
			NFT []row `json:"nftables"`
		}
		dec.DisallowUnknownFields()
		if dec.Decode(&doc) != nil {
			return nil
		}
		rows = doc.NFT
	} else if dec.Decode(&rows) != nil {
		return nil
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return nil
	}
	for _, r := range rows {
		if len(r) == 0 {
			return nil
		}
	}
	return rows
}

func normalizeLifetime(r row, k string) {
	if n, ok := number(r[k]); ok && n > 0 {
		r[k] = json.Number("1")
	}
}
func normalizeNFT(rows []row) {
	for _, r := range rows {
		// Anonymous and named counters are observations, not ruleset identity.
		// Do not recursively remove similarly named data from opaque expressions.
		if c := object(r["counter"]); c != nil {
			delete(c, "packets")
			delete(c, "bytes")
		}
		a, _ := object(r["rule"])["expr"].([]any)
		for _, v := range a {
			if c := object(object(v)["counter"]); c != nil {
				delete(c, "packets")
				delete(c, "bytes")
			}
		}
	}
}

// Bridge instances continuously advance kernel timers and learned-FDB counts.
// Normalize only those known telemetry fields in the bridge link contexts,
// retaining configuration, STP/port state, membership and all other data.
var (
	bridgeTelemetry     = []string{"gc_timer", "hello_timer", "tcn_timer", "topology_change_timer", "fdb_n_learned"}
	bridgePortTelemetry = []string{"forward_delay_timer", "hold_timer", "message_age_timer", "topology_change_timer", "fdb_n_learned"}
)

func normalizeBridgeTelemetry(rows []row) {
	for _, r := range rows {
		info := object(r["linkinfo"])
		if info == nil {
			continue
		}
		if text(info, "info_kind") == "bridge" {
			if data := object(info["info_data"]); data != nil {
				for _, k := range bridgeTelemetry {
					if _, present := data[k]; present {
						data[k] = json.Number("0")
					}
				}
			}
		}
		if text(info, "info_slave_kind") == "bridge" {
			if data := object(info["info_slave_data"]); data != nil {
				for _, k := range bridgePortTelemetry {
					if _, present := data[k]; present {
						data[k] = json.Number("0")
					}
				}
			}
		}
	}
}

var bootUUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func inventoryIdentity() (string, string) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	boot := strings.TrimSpace(string(b))
	if err != nil || !bootUUID.MatchString(boot) {
		return "", ""
	}
	var st unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &st); err != nil {
		return "", ""
	}
	return boot, fmt.Sprintf("%d:%d", st.Dev, st.Ino)
}

// iproute2 emits bare flags as JSON null and abbreviates prefixlength.
// Leave contradictory aliases intact so strict consumers reject the row.
func normalizeRule(r row) {
	if v, present := r["not"]; present && v == nil {
		r["not"] = true
	}
	if v, present := r["suppress_prefixlen"]; present {
		if _, duplicate := r["suppress_prefixlength"]; !duplicate {
			r["suppress_prefixlength"] = v
			delete(r, "suppress_prefixlen")
		}
	}
}

func ReadInventory() Inventory {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	ipTool := selectHelper(config.ValidateTarget, "/usr/bin/ip", "/usr/sbin/ip")
	nftTool := selectHelper(config.ValidateTarget, "/usr/sbin/nft", "/usr/bin/nft")
	read := func() (e Inventory) {
		e.deadline = bootNow() + leaseWindow
		e.Boot, e.Namespace = inventoryIdentity()
		e.IPHelperUnavailable, e.NFTHelperUnavailable = ipTool == "", nftTool == ""
		ip := func(args ...string) []row {
			if ipTool == "" {
				return nil
			}
			return decodeRows(dump(ctx, ipTool, append([]string{"-j"}, args...)...), false)
		}
		e.Links = ip("-details", "link", "show")
		normalizeBridgeTelemetry(e.Links)
		e.Addresses = ip("address", "show")
		for _, l := range e.Addresses {
			a, _ := l["addr_info"].([]any)
			for _, v := range a {
				r := object(v)
				if text(r, "scope") == "global" {
					e.capLifetime(r["valid_life_time"], true)
				}
				normalizeLifetime(r, "valid_life_time")
				normalizeLifetime(r, "preferred_life_time")
			}
		}
		for i, flag := range []string{"-4", "-6"} {
			e.Families[i].Routes = ip(flag, "route", "show", "table", "all")
			e.Families[i].Rules = ip(flag, "rule", "show")
			for _, r := range e.Families[i].Rules {
				normalizeRule(r)
			}
			for _, r := range e.Families[i].Routes {
				if r["expires"] != nil {
					e.capLifetime(r["expires"], false)
				}
				normalizeLifetime(r, "expires")
			}
		}
		if nftTool != "" {
			e.NFT = decodeRows(dump(ctx, nftTool, "-j", "-s", "list", "ruleset"), true)
			normalizeNFT(e.NFT)
		}
		return e
	}
	a, b := read(), read()
	a.deadline = min(a.deadline, b.deadline)
	boot, ns := inventoryIdentity()
	a.Stable = ctx.Err() == nil && a.Boot == boot && a.Namespace == ns && safeJSON(a) == safeJSON(b)
	return a
}

const leaseWindow = 1_000_000_000

func bootNow() uint64 {
	var t unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &t) != nil {
		return 0
	}
	return uint64(t.Nano())
}

func BootNow() uint64                { return bootNow() }
func (e Inventory) Deadline() uint64 { return e.deadline }

// ip's remaining seconds can be rounded up. Subtract a full second and
// anchor at the start of the complete observation, not command completion.
func (e *Inventory) capLifetime(v any, address bool) {
	n, ok := number(v)
	if address && n == ^uint32(0) {
		return
	}
	if !ok || n <= 1 {
		e.deadline = 0
		return
	}
	// Any reported lifetime >=2s already exceeds our observation window.
}
