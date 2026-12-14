package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestGuestIPRuleRendering(t *testing.T) {
	rows := testRows(`[{"priority":32764,"src":"all","table":"main","suppress_prefixlen":0},
		{"priority":32765,"not":null,"src":"all","fwmark":"0xca6c","table":"51820"}]`)
	for _, r := range rows {
		normalizeRule(r)
	}
	if n, ok := number(rows[0]["suppress_prefixlength"]); !ok || n != 0 ||
		hasKey(rows[0], "not") || !truth(rows[1]["not"]) || hasKey(rows[0], "suppress_prefixlen") {
		t.Fatal(rows)
	}
}

func TestGuestReservationAndBinding(t *testing.T) {
	b, err := os.ReadFile("example-guest.toml")
	if err != nil {
		t.Fatal(err)
	}
	g, err := parseGuest(string(b))
	if err != nil || g.UID != 65534 || g.GID != 65534 || g.Policy.Mark != 0xb701 {
		t.Fatalf("%+v %v", g, err)
	}
	for _, bad := range []string{
		strings.Replace(string(b), "reserved = true", "reserved = false", 1),
		strings.Replace(string(b), "uid = 65534", "uid = 0", 1),
		strings.Replace(string(b), "gid = 65534", "gid = 4294967295", 1),
		strings.Replace(string(b), "[accept]", "overrides = []\n[accept]", 1),
		strings.Replace(string(b), "[accept]", "[split]", 1),
	} {
		if _, err := parseGuest(bad); err == nil {
			t.Fatalf("accepted invalid guest profile: %s", bad)
		}
	}
	good := "version=1\n[apps.a]\npath='/usr/bin/grep'\nuids=[65534]\npolicy='direct'\nprofile='guest'\n"
	a, err := parseConfig(good)
	if err != nil || !a["a"].direct {
		t.Fatalf("direct binding refused: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(good, "'guest'", "'default'", 1),
		strings.Replace(good, "profile='guest'", "other='guest'", 1),
		strings.Replace(good, "'direct'", "'host'", 1),
	} {
		if _, err := parseConfig(bad); err == nil {
			t.Fatalf("accepted invalid app binding: %s", bad)
		}
	}
}

func TestGuestIPCFraming(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFDs(pair[:])
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	arg := []byte{0xff, ' ', '\n', '$'}
	p := guestPacket{Kind: "launch", App: "a", Args: [][]byte{nil, arg}}
	if err = sendGuest(pair[0], p, int(f.Fd())); err != nil {
		t.Fatal(err)
	}
	got, fds, err := expectGuest(pair[1], "launch", 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFDs(fds)
	if len(got.Args) != 2 || len(got.Args[0]) != 0 || !bytes.Equal(got.Args[1], arg) {
		t.Fatalf("argv changed: %q", got.Args)
	}
	flags, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("received an inheritable descriptor")
	}
	for _, malformed := range []struct {
		data []byte
		nfd  int
	}{
		{[]byte(`{"Kind":"ack"}`), 1},
		{[]byte(`{"Kind":"ack"} {"Kind":"go"}`), 0},
		{[]byte(`{"Kind":"ack","unknown":true}`), 0},
		{bytes.Repeat([]byte{'x'}, packetLimit+1), 0},
		{[]byte(`{"Kind":"ack"}`), 8},
	} {
		var oob []byte
		if malformed.nfd != 0 {
			toPass := make([]int, malformed.nfd)
			for i := range toPass {
				toPass[i] = int(f.Fd())
			}
			oob = unix.UnixRights(toPass...)
		}
		if _, err := unix.SendmsgN(pair[0], malformed.data, oob, nil, unix.MSG_NOSIGNAL); err != nil {
			t.Fatal(err)
		}
		if _, rights, err := recvGuest(pair[1], 0, time.Second); err == nil || len(rights) != 0 {
			t.Fatalf("malformed packet accepted or descriptors leaked: %v %v", rights, err)
		}
	}
	if !pendingConnection(pair[1]) {
		t.Fatal("healthy idle connection rejected")
	}
	if err = unix.Shutdown(pair[0], unix.SHUT_WR); err != nil {
		t.Fatal(err)
	}
	if pendingConnection(pair[1]) {
		t.Fatal("EOF not detected")
	}
}

func TestGuestRejectsStreamMismatches(t *testing.T) {
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer closeFDs(pipe[:])
	if err := validateStreams([]int{pipe[0], pipe[1], pipe[1]}); err != nil {
		t.Fatal(err)
	}
	if err := validateStreams([]int{pipe[1], pipe[0], pipe[1]}); err == nil {
		t.Fatal("reversed pipe modes accepted")
	}
	fd, err := unix.Open(".", unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err = validateStreams([]int{fd, pipe[1], pipe[1]}); err == nil {
		t.Fatal("directory accepted as stream")
	}
}

func TestGuestExactSubtractionAndOrdering(t *testing.T) {
	r := guestRoute{Family: 0, Kind: "selector", Table: 707, Priority: 32761, Mark: 0xb701}
	owned := row{"priority": "32761", "src": "all", "table": "707", "fwmark": "0xb701"}
	foreign := row{"priority": "32766", "src": "all", "table": "main"}
	baseline := inventory{Stable: true, Families: [2]familyEvidence{{Routes: []row{}, Rules: []row{owned, foreign}}, {Routes: []row{}, Rules: []row{}}}}
	e, found, err := subtractGuest(baseline, []guestRoute{r})
	if err != nil || len(found) != 1 || safeJSON(e.Families[0].Rules) != safeJSON([]row{foreign}) ||
		len(baseline.Families[0].Rules) != 2 {
		t.Fatalf("wrong subtraction: %+v %+v %v", e, found, err)
	}
	for _, changed := range [][]row{
		{foreign}, {owned, owned, foreign},
		{{"priority": "32761", "src": "all", "table": "707", "fwmark": "0xb701", "fwmask": "0xff00"}},
		{{"priority": "32761", "src": "all", "table": "707", "fwmark": "0xb701", "oif": "b"}},
	} {
		e := baseline
		e.Families[0].Rules = changed
		if _, _, err := subtractGuest(e, []guestRoute{r}); err == nil {
			t.Fatalf("unverified object subtracted: %v", changed)
		}
		if _, _, err := subtractGuest(e, found); err == nil {
			t.Fatalf("changed journal object subtracted: %v", changed)
		}
	}
	p := directPolicy{Mark: r.Mark, Table: r.Table, Interface: "b", Priorities: [3]uint32{32760, 32761, 32762}}
	rs := desiredGuestRoutes(p, planReport{IfIndex: 2, Families: [2]familyPlan{{Effective: "ambient"}, {Effective: "direct", Gateway: "fe80::1"}}})
	for _, r := range rs {
		if r.Family != 1 {
			t.Fatal("absent family leaked a staged object")
		}
		m := r.message(true)
		if flags := binary.NativeEndian.Uint16(m[6:8]); flags&(unix.NLM_F_EXCL|unix.NLM_F_CREATE) != (unix.NLM_F_EXCL|unix.NLM_F_CREATE) ||
			flags&unix.NLM_F_REPLACE != 0 {
			t.Fatal("routing request not exclusive")
		}
	}
	if len(rs) < 3 || rs[0].Kind != "route" || rs[len(rs)-2].Kind != "exception" || rs[len(rs)-1].Kind != "selector" {
		t.Fatal("unsafe routing staging order")
	}
}

func TestGuestClassifierInstructionBounds(t *testing.T) {
	prog := markInstructions(17)
	if unsafe.Sizeof(prog[0]) != 8 || int(prog[9].imm) != 17 || prog[9].regs != 0x11 || prog[10] != (bpfInstruction{}) {
		t.Fatal("classifier map relocation encoding changed")
	}
	for _, i := range []int{3, 5, 12} {
		j := i + 1 + int(prog[i].off)
		if j != 15 || prog[j].op != 0xb7 || prog[j].imm != 1 || prog[j+1].op != 0x95 {
			t.Fatal("skip branch no longer permits without assigning mark")
		}
	}
}

func TestGuestFixedForeignWireGuardShape(t *testing.T) {
	p := directPolicy{Mark: 0xb701, Interface: "b", Priorities: [3]uint32{32760, 32761, 32762}}
	local := row{"priority": "0", "src": "all", "table": "local"}
	main := row{"priority": "32766", "src": "all", "table": "main"}
	suppress := row{"priority": "32764", "src": "all", "table": "main", "suppress_prefixlength": "0"}
	tunnel := row{"priority": "32765", "src": "all", "table": "51820", "not": true, "fwmark": "0xca6c"}
	def := row{"dst": "default", "dev": "wg0", "table": "51820", "flags": []any{}}
	e := inventory{
		Links: []row{{"ifname": "wg0", "linkinfo": map[string]any{"info_kind": "wireguard"}}},
		Families: [2]familyEvidence{{Rules: []row{local, suppress, tunnel, main}, Routes: []row{def}},
			{Rules: []row{local, main}, Routes: []row{}}},
	}
	if err := fixedForeign(p, e); err != nil {
		t.Fatal(err)
	}
	e.Families[0].Routes = append(e.Families[0].Routes, row{"dst": "192.0.2.0/24", "dev": "wg0", "table": "51820"})
	if err := fixedForeign(p, e); err == nil {
		t.Fatal("later tunnel-specific prefix would be overridden")
	}
	e.Families[0].Routes = e.Families[0].Routes[:1]
	tunnel["priority"] = "32759"
	if err := fixedForeign(p, e); err == nil {
		t.Fatal("early tunnel rule could hide direct selector")
	}
	tunnel["priority"] = "32765"
	tunnel["fwmask"] = "0xff00"
	if err := fixedForeign(p, e); err == nil {
		t.Fatal("unreviewed masked rule admitted")
	}
}

func TestGuestExecHandshake(t *testing.T) {
	for _, tt := range []struct {
		b  []byte
		ok bool
	}{
		{nil, false},
		{[]byte{1}, true},
		{[]byte("\x01permission denied"), false},
	} {
		var fds [2]int
		if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
			t.Fatal(err)
		}
		if len(tt.b) != 0 {
			if _, err := unix.Write(fds[1], tt.b); err != nil {
				t.Fatal(err)
			}
		}
		unix.Close(fds[1])
		err := confirmExec(fds[0])
		unix.Close(fds[0])
		if (err == nil) != tt.ok {
			t.Fatalf("%q: exec confirmation %v", tt.b, err)
		}
	}
}
