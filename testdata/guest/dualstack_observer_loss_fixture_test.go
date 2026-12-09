//go:build linux && amd64 && byway_dualstack_fixture && byway_ipv6_evidence_fixture

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	nl "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type dsLossProcess struct {
	PID, Parent int
	Start       uint64
}

func dsLossPID(name string) int {
	pid, _ := strconv.Atoi(os.Getenv("BYWAY_DUALSTACK_" + name))
	return pid
}

func dsLossProc(pid int) (dsLossProcess, error) {
	if pid <= 1 {
		return dsLossProcess{}, fmt.Errorf("invalid fixture PID %d", pid)
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return dsLossProcess{}, err
	}
	i := bytes.LastIndexByte(raw, ')')
	if i < 0 {
		return dsLossProcess{}, errors.New("invalid process stat")
	}
	fields := strings.Fields(string(raw[i+1:]))
	if len(fields) <= 19 || fields[0] == "Z" || fields[0] == "X" {
		return dsLossProcess{}, fmt.Errorf("invalid or dead process %d", pid)
	}
	parent, err := strconv.Atoi(fields[1])
	start, e := strconv.ParseUint(fields[19], 10, 64)
	if err := errors.Join(err, e); err != nil {
		return dsLossProcess{}, err
	}
	return dsLossProcess{pid, parent, start}, nil
}

func dsLossWaitExit(fd int, limit time.Duration) (int16, error) {
	deadline := time.Now().Add(limit)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0, errors.New("fixture pidfd exit timeout")
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, int((remaining+time.Millisecond-1)/time.Millisecond))
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 0, err
		}
		r := fds[0].Revents
		if n != 1 || r&unix.POLLIN == 0 || r & ^int16(unix.POLLIN|unix.POLLHUP) != 0 {
			return r, fmt.Errorf("fixture pidfd did not report exit: n=%d revents=%#x", n, r)
		}
		return r, nil
	}
}

func dsLossReap(c *dsChild, kill bool) error {
	var signal, closeErr error
	if kill {
		signal = c.cmd.Process.Kill()
		if signal == nil {
			closeErr = c.in.Close()
		}
	}
	// For the holder the caller has already requested EOF before IPv6 withdrawal.
	done := make(chan error, 1)
	go func() { done <- c.cmd.Wait() }()
	select {
	case err := <-done:
		if kill {
			var exit *exec.ExitError
			if errors.As(err, &exit) && exit.Sys().(syscall.WaitStatus).Signal() == syscall.SIGKILL {
				err = nil
			} else {
				err = fmt.Errorf("parked child did not exit via SIGKILL: %v", err)
			}
		}
		return errors.Join(signal, closeErr, err)
	case <-time.After(time.Second):
		forced := c.cmd.Process.Kill()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		return errors.Join(errors.New("fixture child reap timed out"), signal, closeErr, forced)
	}
}

var dsLossWorkPattern = regexp.MustCompile(`^/tmp/byway-dualstack-net\.[[:alnum:]]{8}$`)

func dsLossWork() (string, error) {
	work := os.Getenv("BYWAY_DUALSTACK_LOSS_WORK")
	if !dsLossWorkPattern.MatchString(work) {
		return "", errors.New("invalid fixture rendezvous")
	}
	info, err := os.Lstat(work)
	if err != nil {
		return "", err
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm() != 0700 || st.Uid != 0 || st.Gid != 0 {
		return "", errors.New("unprotected fixture rendezvous")
	}
	return work, nil
}

func dsLossWrite(work, name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := os.WriteFile(work+"/record.tmp", data, 0600); err != nil {
		return err
	}
	return os.Rename(work+"/record.tmp", work+"/"+name)
}

func dsLossRead(work, name string, into any) error {
	data, err := os.ReadFile(work + "/" + name)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, into)
}

func dsLossWaitVerdict(work string) error {
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(work + "/verdict"); !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return errors.New("independent wrapper verdict missing")
}

func dsStopLive(fd int) error {
	if fd < 0 {
		return errors.New("invalid orderly-stop pidfd")
	}
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	if err != nil {
		return err
	}
	if n != 0 || fds[0].Revents != 0 {
		return fmt.Errorf("orderly stop requires a live pidfd; revents=%#x", fds[0].Revents)
	}
	return nil
}

// Accept only a fixed empty marker from the protected wrapper rendezvous.
// Check the original observer both before and after observing the marker.
func dsStopAwait(path string, observerFD int, limit time.Duration) error {
	for until := time.Now().Add(limit); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
		if err := dsStopLive(observerFD); err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() != 0 {
			return errors.New("invalid orderly-stop wrapper marker")
		}
		return dsStopLive(observerFD)
	}
	return errors.New("timed out waiting for orderly-stop wrapper marker")
}

func dsLossChallenge(gate *dsRoamGate) error {
	now := time.Now()
	calls := 0
	if err := gate.admit(true, now, now, [2]dsFamily{dsDirect, dsDirect}, func() error {
		calls++
		return nil
	}); err == nil || calls != 0 {
		return errors.New("latched admission did not refuse otherwise admissible input")
	}
	return nil
}

type dsLossReady struct {
	Controller, Observer, Child, Holder dsLossProcess
	Table                               string
}

func dsLossPublishReady(work string, child, holder int, table string) error {
	return dsLossPublish(work, "ready", child, holder, table)
}

func dsLossPublish(work, name string, child, holder int, table string) error {
	record := dsLossReady{Table: table}
	for out, pid := range map[*dsLossProcess]int{
		&record.Controller: os.Getpid(), &record.Observer: dsLossPID("OBSERVER"),
		&record.Child: child, &record.Holder: holder,
	} {
		ident, err := dsLossProc(pid)
		if err != nil {
			return err
		}
		*out = ident
	}
	return dsLossWrite(work, name, record)
}

type dsLossBaseline struct {
	Namespace        string
	Observer         dsLossProcess
	Direct, Topology string
}

func dsLossArgs(pid int, args ...string) error {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(raw, []byte(strings.Join(args, "\x00")+"\x00")) {
		return fmt.Errorf("PID %d is not the fixed fixture command %v", pid, args)
	}
	return nil
}

func dsLossSnapshot(cg, namespace string) (dsLossBaseline, error) {
	b := dsLossBaseline{Namespace: namespace}
	for _, group := range []string{cg, cg + "/direct", cg + "/host", cg + "/control"} {
		for _, path := range []string{group, group + "/cgroup.procs"} {
			info, err := os.Lstat(path)
			if err != nil {
				return b, err
			}
			st := info.Sys().(*syscall.Stat_t)
			if st.Uid != 0 || st.Gid != 0 ||
				(path == group && (!info.IsDir() || info.Mode().Perm()&0022 != 0)) ||
				(path != group && (!info.Mode().IsRegular() || info.Mode().Perm() != 0644)) {
				return b, fmt.Errorf("unprotected fixture path %s", path)
			}
			if path == cg+"/direct" {
				b.Direct = fmt.Sprintf("%d:%d", st.Dev, st.Ino)
			}
		}
	}
	queries := [][]string{
		{"-o", "link", "show"}, {"-o", "addr", "show"},
		{"-4", "route", "show", "table", "main"}, {"-6", "route", "show", "table", "main"},
		{"-4", "route", "show", "table", "1818"}, {"-4", "rule", "show", "pref", "500"},
	}
	phase := os.Getenv("BYWAY_DUALSTACK_PHASE")
	if phase == "ipv6-notify" || phase == "runtime" || phase == "launch-v4" || phase == "launch-v7" || dsLaunchV8() {
		queries = append(queries, []string{"-6", "route", "show", "table", "1918"}, []string{"-6", "rule", "show", "pref", "519"})
	}
	for _, args := range queries {
		ctx, cancel := context.WithTimeout(context.Background(), dsRoamAge)
		out, err := exec.CommandContext(ctx, "/usr/sbin/ip", args...).Output()
		cancel()
		if err != nil || len(out) == 0 {
			return b, fmt.Errorf("fixture topology readback %v: %q, %v", args, out, err)
		}
		text := string(out)
		if phase == "runtime" && args[1] == "addr" {
			rows := strings.Split(text, "\n")
			for i, line := range rows {
				if strings.Contains(line, " direct ") && strings.Contains(line, " inet6 2001:db8:10::2/64 ") {
					rows[i] = strings.ReplaceAll(strings.ReplaceAll(line, " deprecated ", " "), "preferred_lft 0sec", "preferred_lft forever")
				}
			}
			text = strings.Join(rows, "\n")
		}
		b.Topology += text + "\n"
	}
	return b, nil
}

func dsLossDiagnostic(cg, namespace, member string) error {
	work, err := dsLossWork()
	if err != nil {
		return err
	}
	wrapper := dsLossPID("LOSS_WRAPPER")
	if wrapper <= 1 || os.Getppid() != wrapper ||
		strings.HasPrefix(member, "0::"+strings.TrimPrefix(cg, "/sys/fs/cgroup")) {
		return errors.New("witness must be a direct child of the wrapper outside fixture placement")
	}
	action := os.Getenv("BYWAY_DUALSTACK_LOSS_ACTION")
	phase := os.Getenv("BYWAY_DUALSTACK_PHASE")
	orderly := phase == "orderly-stop"
	notify := phase == "ipv6-notify"
	runtimeLab := phase == "runtime"
	healthyObserver := orderly || notify || runtimeLab
	event, peerMode := "observer_loss", "peer"
	probeFile := "/mnt/probe.py"
	if orderly {
		event, peerMode = "orderly_stop", "orderly-peer"
	} else if notify {
		event, peerMode = "ipv6_notify", "notify-peer"
	} else if runtimeLab {
		event, peerMode, probeFile = "runtime", "runtime-peer", "/mnt/tcp.py"
	}
	current, err := dsLossSnapshot(cg, namespace)
	if err != nil {
		return err
	}
	if action == "baseline" {
		current.Observer, err = dsLossProc(dsLossPID("OBSERVER"))
		if err != nil {
			return err
		}
		peerNS, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", current.Observer.PID))
		if err != nil || peerNS == namespace || peerNS != os.Getenv("BYWAY_DUALSTACK_LOSS_PEER_NS") ||
			current.Observer.Parent != wrapper {
			return fmt.Errorf("observer not the wrapper's peer namespace child: %v", err)
		}
		if err := dsLossArgs(current.Observer.PID, "/usr/bin/python3", "-I", "-S", probeFile, peerMode, work+"/done"); err != nil {
			return err
		}
		if err := dsLossPolicy(cg, ""); err != nil {
			return err
		}
		return dsLossWrite(work, "baseline", current)
	}
	var baseline dsLossBaseline
	if err := dsLossRead(work, "baseline", &baseline); err != nil {
		return err
	}
	current.Observer = baseline.Observer
	if current != baseline {
		return errors.New("original namespace, protected direct group or host topology changed")
	}
	var ready dsLossReady
	record := "ready"
	if action != "before" && !runtimeLab {
		record = "witness"
	}
	if err := dsLossRead(work, record, &ready); err != nil {
		return err
	}
	if ready.Controller.PID != dsLossPID("LOSS_CONTROLLER") || ready.Controller.Parent != wrapper ||
		ready.Observer != baseline.Observer || ready.Observer.PID != dsLossPID("OBSERVER") ||
		ready.Child.Parent != ready.Controller.PID || ready.Holder.Parent != ready.Controller.PID ||
		!dsLossTablePattern.MatchString(ready.Table) {
		return errors.New("fixture identity record does not match the original processes")
	}
	same := func(want dsLossProcess) error {
		got, err := dsLossProc(want.PID)
		if err != nil || got != want {
			return fmt.Errorf("fixture process %d no longer has original identity: %v", want.PID, err)
		}
		return nil
	}
	if err := same(ready.Controller); err != nil {
		return err
	}
	healthy := func() error { return nil }
	if healthyObserver {
		fd, err := unix.PidfdOpen(ready.Observer.PID, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		healthy = func() error {
			return errors.Join(same(ready.Observer), dsStopLive(fd))
		}
		if err := healthy(); err != nil {
			return err
		}
		if notify {
			link, err := netlink.LinkByName("direct")
			if err != nil {
				return err
			}
			if err := dsNotifyReadPreference(uint32(link.Attrs().Index), true); err != nil {
				return err
			}
		}
	}
	controllerNS, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", ready.Controller.PID))
	if err != nil || controllerNS != namespace {
		return fmt.Errorf("controller not in original fixture namespace: %v", err)
	}
	procs, err := os.ReadFile(cg + "/direct/cgroup.procs")
	if err != nil {
		return err
	}
	if runtimeLab && action != "after" {
		return dsRuntimeWitness(work, cg, action, procs, ready, same, healthy)
	}
	switch action {
	case "before":
		if err := errors.Join(same(ready.Observer), same(ready.Child), same(ready.Holder)); err != nil {
			return err
		}
		if err := errors.Join(
			dsLossArgs(ready.Controller.PID, "/mnt/dual.test", "-test.run", "^TestDualStackGuest$"),
			dsLossArgs(ready.Holder.PID, "/mnt/loader", cg+"/direct"),
			dsLossArgs(ready.Child.PID, "/usr/bin/python3", "-I", "-S", "/mnt/probe.py", "send", phase),
		); err != nil {
			return err
		}
		if string(procs) != strconv.Itoa(ready.Child.PID)+"\n" {
			return errors.New("parked child not the sole member of the original direct group")
		}
		if err := dsLossPolicy(cg, ready.Table); err != nil {
			return err
		}
		if err := healthy(); err != nil {
			return err
		}
		suffix := ""
		if healthyObserver {
			suffix = " observer_pidfd=live"
		}
		fmt.Printf("DUALSTACK event=%s_before controller=%d observer=%d child=%d holder=%d nft=%s routes_rules=both effective_hook=1%s\n",
			event, ready.Controller.PID, ready.Observer.PID, ready.Child.PID, ready.Holder.PID, ready.Table, suffix)
		if err := dsLossWrite(work, "witness", ready); err != nil {
			return err
		}
	case "signal":
		if healthyObserver {
			return errors.New("observer signal forbidden during orderly stop")
		}
		fd, err := unix.PidfdOpen(ready.Observer.PID, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := same(ready.Observer); err != nil {
			return err
		}
		return unix.PidfdSendSignal(fd, unix.SIGTERM, nil, 0)
	case "after":
		var contained bool
		if err := dsLossRead(work, "contained", &contained); err != nil || !contained {
			return fmt.Errorf("containment record unavailable: %v", err)
		}
		if len(procs) != 0 {
			return errors.New("original direct cgroup is not empty")
		}
		reaped := []dsLossProcess{ready.Child, ready.Holder}
		if notify || runtimeLab {
			var restored dsLossReady
			if err := dsLossRead(work, "recovery", &restored); err != nil {
				return err
			}
			if restored.Controller != ready.Controller || restored.Observer != ready.Observer ||
				restored.Child != ready.Child || restored.Table != ready.Table ||
				restored.Holder.PID <= 1 || restored.Holder.PID == ready.Holder.PID ||
				restored.Holder.Parent != ready.Controller.PID {
				return errors.New("restored hook did not preserve original fixture identities")
			}
			reaped = append(reaped, restored.Holder)
		}
		if !healthyObserver {
			reaped = append(reaped, ready.Observer)
		}
		for _, p := range reaped {
			if _, err := os.Stat(fmt.Sprintf("/proc/%d", p.PID)); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("fixture PID %d not proven reaped: %v", p.PID, err)
			}
		}
		if err := dsLossPolicy(cg, ""); err != nil {
			return err
		}
		if err := same(ready.Controller); err != nil {
			return err
		}
		if err := healthy(); err != nil {
			return err
		}
		suffix := ""
		if healthyObserver {
			suffix = fmt.Sprintf(" observer=%d observer_pidfd=live", ready.Observer.PID)
		}
		foreign := ""
		if notify || runtimeLab {
			foreign = " foreign_unchanged=true"
		}
		if runtimeLab {
			link, err := netlink.LinkByName("direct")
			if err != nil {
				return err
			}
			if err := dsNotifyReadPreference(uint32(link.Attrs().Index), true); err != nil {
				return err
			}
		}
		fmt.Printf("DUALSTACK event=%s_after controller=%d nft=absent routes_rules=absent effective_hook=0 direct_empty=true topology_unchanged=true%s%s\n",
			event, ready.Controller.PID, suffix, foreign)
	default:
		return errors.New("invalid fixed observer-loss action")
	}
	return nil
}

var dsLossTablePattern = regexp.MustCompile(`^` + m1NFTPrefix + `[0-9a-f]{32}$`)

func dsLossPolicy(cg, table string) error {
	return dsFixturePolicy(cg, table, table != "", false)
}

func dsFixturePolicy(cg, table string, on6, countersMutable bool) error {
	on := table != ""
	group, err := os.Open(cg + "/direct")
	if err != nil {
		return err
	}
	defer group.Close()
	info, err := group.Stat()
	if err != nil {
		return err
	}
	count, err := dsRoamHookCount(group)
	if err != nil || (on6 && count != 1) || (!on6 && count != 0) {
		return fmt.Errorf("unexpected effective socket hook count %d: %v", count, err)
	}
	cfg := dsConfig()
	top, routes, err := m1Observe(&Config{Interface: "direct", M1: cfg})
	if err != nil {
		return err
	}
	rules, err := m1ReadRules()
	if err != nil {
		return err
	}
	if err := dsLossHostRule(rules); err != nil {
		return err
	}
	gotRule, _, e1 := m1Rules(*cfg, rules, on)
	var expectedRoute = m1Route(*cfg, top)
	if !on {
		expectedRoute = nil
	}
	gotRoute, e2 := m1Table(*cfg, routes, expectedRoute)
	if err := errors.Join(e1, e2); err != nil || gotRule != on || gotRoute != on {
		return fmt.Errorf("unexpected IPv4 route/rule reservation: %v", err)
	}
	v6 := evStage{plan: dsIPv6Plan(uint32(top.index))}
	if err := v6.check(on6, on6); err != nil {
		return err
	}
	return dsFixtureNFT(table, info.Sys().(*syscall.Stat_t).Ino, cfg, top, countersMutable)
}

func dsLossHostRule(rules []m1RuleInfo) error {
	hostRule := m1RuleInfo{table: 1818, priority: 500, mark: dsE, mask: ^uint32(0), invert: true,
		action: unix.FR_ACT_TO_TBL}
	hostRules := 0
	for _, r := range rules {
		// iproute2/kernel may omit RTPROT for a command without a protocol.
		if r.protocol == unix.RTPROT_BOOT {
			r.protocol = 0
		}
		if r == hostRule {
			hostRules++
		} else if r.priority == hostRule.priority || r.table == hostRule.table {
			return errors.New("ambiguous synthetic host RPDB rule")
		}
	}
	if hostRules != 1 {
		return errors.New("synthetic host RPDB rule not exact")
	}
	return nil
}

// nftables v0.3.0's generic GetRules decoder silently drops "socket".
// Read the actual ordered expression attributes; use the typed decoder only
// after verifying the expression type, including the cgroup classifier.
func dsLossNFTRules(table, chain string) ([]map[uint16][]byte, error) {
	raw, err := nl.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	if err := raw.SetDeadline(time.Now().Add(dsRoamAge)); err != nil {
		return nil, err
	}
	key, err := nl.MarshalAttributes([]nl.Attribute{
		{Type: unix.NFTA_RULE_TABLE, Data: append([]byte(table), 0)},
		{Type: unix.NFTA_RULE_CHAIN, Data: append([]byte(chain), 0)},
	})
	if err != nil {
		return nil, err
	}
	got, err := raw.Execute(nl.Message{
		Header: nl.Header{Type: unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETRULE, Flags: nl.Request | nl.Dump},
		Data:   append([]byte{unix.NFPROTO_IPV4, 0, 0, 0}, key...),
	})
	if err != nil {
		return nil, err
	}
	var rules []map[uint16][]byte
	for _, msg := range got {
		if msg.Header.Type != unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWRULE ||
			msg.Header.Flags&unix.NLM_F_DUMP_INTR != 0 || len(msg.Data) < 4 || msg.Data[0] != unix.NFPROTO_IPV4 {
			return nil, errors.New("unexpected or interrupted nft rule dump")
		}
		at, err := dsLossNFTAttrs(msg.Data[4:])
		if err != nil {
			return nil, err
		}
		if string(at[unix.NFTA_RULE_TABLE]) != table+"\x00" || string(at[unix.NFTA_RULE_CHAIN]) != chain+"\x00" {
			return nil, errors.New("unexpected nft rule table or chain")
		}
		rules = append(rules, at)
	}
	return rules, nil
}

func dsLossNFTAttrs(data []byte) (map[uint16][]byte, error) {
	d, err := nl.NewAttributeDecoder(data)
	if err != nil {
		return nil, err
	}
	at := make(map[uint16][]byte)
	for d.Next() {
		if _, ok := at[d.Type()]; ok {
			return nil, errors.New("duplicate nft attribute")
		}
		at[d.Type()] = d.Bytes()
	}
	return at, d.Err()
}

func dsLossNFTExpressions(raw []byte, want []expr.Any, countersMutable bool) error {
	list, err := nl.NewAttributeDecoder(raw)
	if err != nil {
		return err
	}
	i := 0
	for list.Next() {
		if i >= len(want) || list.Type() != unix.NFTA_LIST_ELEM {
			return errors.New("unexpected nft expression list entry")
		}
		at, err := dsLossNFTAttrs(list.Bytes())
		if err != nil {
			return err
		}
		expected, err := expr.Marshal(unix.NFPROTO_IPV4, want[i])
		if err != nil {
			return err
		}
		name, err := dsLossNFTAttrs(expected)
		if err != nil {
			return err
		}
		if len(at) != 2 || !bytes.Equal(at[unix.NFTA_EXPR_NAME], name[unix.NFTA_EXPR_NAME]) {
			return fmt.Errorf("wrong nft expression name at index %d", i)
		}
		got := reflect.New(reflect.TypeOf(want[i]).Elem()).Interface().(expr.Any)
		if err := expr.Unmarshal(unix.NFPROTO_IPV4, at[unix.NFTA_EXPR_DATA], got); err != nil {
			return err
		}
		if c, ok := got.(*expr.Counter); ok && countersMutable {
			*c = expr.Counter{}
		}
		if !reflect.DeepEqual(got, want[i]) {
			return fmt.Errorf("unexpected nft expression %d: got %#v want %#v", i, got, want[i])
		}
		i++
	}
	if i != len(want) {
		return fmt.Errorf("missing nft expressions: %d != %d", i, len(want))
	}
	return list.Err()
}

func dsLossNFT(table string, inode uint64, cfg *M1Config, top m1Topology) error {
	return dsFixtureNFT(table, inode, cfg, top, false)
}

func dsFixtureNFT(table string, inode uint64, cfg *M1Config, top m1Topology, countersMutable bool) error {
	n, err := nftables.New(nftables.WithSockOptions(func(c *nl.Conn) error {
		return c.SetDeadline(time.Now().Add(dsRoamAge))
	}))
	if err != nil {
		return err
	}
	if err := m1NFTConflict(n, table); err != nil || table == "" {
		return err
	}
	tab, err := n.ListTableOfFamily(table, nftables.TableFamilyIPv4)
	if err != nil {
		return err
	}
	const ownerFlag = 2
	if tab.Flags != binary.NativeEndian.Uint32(binary.BigEndian.AppendUint32(nil, ownerFlag)) {
		return errors.New("M1 table is not socket-owned")
	}
	enroll := m1Socket(inode)
	enroll[0].(*expr.Socket).Level = 2
	for _, spec := range []struct {
		name string
		typ  nftables.ChainType
		hook *nftables.ChainHook
		prio nftables.ChainPriority
	}{
		{"output", nftables.ChainTypeRoute, nftables.ChainHookOutput, -90},
		{"postrouting", nftables.ChainTypeNAT, nftables.ChainHookPostrouting, 90},
	} {
		chain, err := n.ListChain(tab, spec.name)
		if err != nil {
			return err
		}
		if chain.Type != spec.typ || chain.Hooknum == nil || *chain.Hooknum != *spec.hook ||
			chain.Priority == nil || *chain.Priority != spec.prio {
			return fmt.Errorf("unexpected hook for %s", spec.name)
		}
		rules, err := dsLossNFTRules(table, spec.name)
		if err != nil {
			return err
		}
		if len(rules) < 2 {
			return fmt.Errorf("missing active rules in %s", spec.name)
		}
		for i, r := range rules {
			if string(r[unix.NFTA_RULE_USERDATA]) != fmt.Sprintf("%s/%s/%d", table, spec.name, i+1) {
				return fmt.Errorf("unexpected ownership tag in %s", spec.name)
			}
		}
		for i, proto := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
			want := m1Original(proto)
			if spec.name == "output" {
				want = append(want, enroll...)
				want = append(want, &expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
					m1Bits(m1U32(cfg.Mask), m1U32(0)), m1Cmp(expr.CmpOpEq, m1U32(0)),
					&expr.Meta{Key: expr.MetaKeyMARK, Register: 1}, m1Bits(m1U32(^cfg.Mask), m1U32(cfg.Mark)),
					&expr.Counter{}, &expr.Meta{Key: expr.MetaKeyMARK, Register: 1, SourceRegister: true})
			} else {
				want = append(want, &expr.Meta{Key: expr.MetaKeySKUID, Register: 1}, m1Cmp(expr.CmpOpGte, m1U32(0)),
					&expr.Meta{Key: expr.MetaKeyOIF, Register: 1}, m1Cmp(expr.CmpOpEq, m1U32(uint32(top.index))),
					&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
					m1Bits(m1U32(cfg.Mask), m1U32(0)), m1Cmp(expr.CmpOpEq, m1U32(cfg.Mark)),
					&expr.Fib{Register: 1, ResultADDRTYPE: true, FlagSADDR: true},
					m1Cmp(expr.CmpOpEq, m1U32(unix.RTN_LOCAL)), &expr.Counter{},
					&expr.Immediate{Register: 1, Data: top.source.AsSlice()},
					// The kernel dumps the implicit max register as min.
					&expr.NAT{Type: expr.NATTypeSourceNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1, RegAddrMax: 1})
			}
			if err := dsLossNFTExpressions(rules[len(rules)-2+i][unix.NFTA_RULE_EXPRESSIONS], want, countersMutable); err != nil {
				return fmt.Errorf("%s protocol %d: %w", spec.name, proto, err)
			}
		}
	}
	return nil
}

// Use the existing unprivileged mechanical namespace, with no BPF or cgroup
// writes, to prove the separate socket can read the kernel's owned nft rules.
func TestDualStackLossMechanical(t *testing.T) {
	dsMechanicalGuard(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	rules, err := m1ReadRules()
	must(err)
	must(dsLossHostRule(rules))
	p := &m1Policy{cfg: &Config{Interface: "direct", M1: dsConfig()},
		enroll: m1Socket(1234)} // synthetic inode; no sockets are created
	p.enroll[0].(*expr.Socket).Level = 2
	defer func() { must(p.stop()) }()
	must(p.reconcile())
	must(dsLossNFT(p.nft.table.Name, 1234, p.cfg.M1, p.active))
	must(p.stop())
	must(dsLossNFT("", 1234, p.cfg.M1, p.active))
}

func TestDualStackLossPidfd(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "20")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	fd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if _, err := dsLossWaitExit(fd, 5*time.Millisecond); err == nil {
		t.Fatal("live process reported as exited")
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGTERM, nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := dsLossWaitExit(fd, time.Second); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
		t.Fatalf("wrong child status: %v", err)
	}
	if _, err := dsLossWaitExit(fd, time.Second); err != nil {
		t.Fatal(err)
	}
	gate := dsRoamGate{closed: true}
	if err := dsLossChallenge(&gate); err != nil {
		t.Fatal(err)
	}
	if err := dsLossChallenge(&dsRoamGate{}); err == nil {
		t.Fatal("challenge failed to detect a reopened gate")
	}
}

func TestDualStackOrderlyRequest(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "20")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	fd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	request := t.TempDir() + "/stop"
	if err := dsStopAwait(request, fd, 25*time.Millisecond); err == nil {
		t.Fatal("accepted missing request")
	}
	if err := os.WriteFile(request, []byte("not the fixed request"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := dsStopAwait(request, fd, time.Second); err == nil {
		t.Fatal("accepted malformed request")
	}
	if err := os.WriteFile(request, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := dsStopAwait(request, fd, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGTERM, nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := dsLossWaitExit(fd, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := dsStopAwait(request, fd, time.Second); err == nil {
		t.Fatal("accepted request after real observer exit")
	}
}
