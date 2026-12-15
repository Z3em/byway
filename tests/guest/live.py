"""M4 wire checks inside the disposable guest's isolated network."""

import ctypes
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import time
from contextlib import contextmanager

sys.path.insert(0, str(Path(__file__).resolve().parent))
import direct
import wire

NEW = ("192.0.2.3", "2001:db8:a::3")
NEW_SOURCE = ("192.0.2.4", "2001:db8:a::4")
INDEX = 5
MARK = hex(0xb701 + INDEX)


def gateways(peer):
    # Keep both next hops reachable. Replies alone cannot prove freshness.
    wire.ip("link", "add", "link", "pa", "name", "alt", "type", "macvlan",
            "mode", "bridge", ns=peer)
    wire.ip("link", "set", "dev", "alt", "addrgenmode", "none", "up", ns=peer)
    wire.ip("addr", "add", NEW[0] + "/32", "dev", "alt", ns=peer)
    wire.ip("-6", "addr", "add", NEW[1] + "/128", "dev", "alt", "nodad", ns=peer)
    macs = []
    for dev, pair in (("pa", wire.LAN_A), ("alt", NEW)):
        link, = json.loads(wire.ip("-j", "link", "show", "dev", dev, ns=peer))
        macs.append(link["address"])
        for gateway in pair:
            wire.ip("neigh", "replace", gateway, "lladdr", macs[-1], "nud", "permanent", "dev", "a")
    assert macs[0] != macs[1]
    wire.cmd("nft", "add", "counter", "inet", "observe", "alt", ns=peer)
    for proto in wire.PROTOS:
        wire.cmd("nft", "add", "rule", "inet", "observe", "input",
                 f'iifname "alt" {proto} dport 41000 counter name alt', ns=peer)


def change(via):
    for flag, gateway in zip(("-4", "-6"), via):
        wire.ip(flag, "route", "replace", "default", "via", gateway, "dev", "a", "metric", "100")


def addresses(old, new):
    Path("/proc/sys/net/ipv4/conf/a/promote_secondaries").write_text("1\n")
    wire.ip("addr", "add", new[0] + "/24", "dev", "a")
    wire.ip("-6", "addr", "add", new[1] + "/64", "dev", "a", "nodad")
    wire.ip("addr", "del", old[0] + "/24", "dev", "a")
    wire.ip("-6", "addr", "del", old[1] + "/64", "dev", "a")


def wait_for(label, predicate, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(.05)
    raise TimeoutError(label)


def traffic(peer, app, path, source=wire.CLIENT_A):
    for family in wire.FAMILIES:
        for mode in ("first", "mixed", "tcp"):
            wire.check(peer, app, family, mode, wire.PUBLIC, path, source=source)


def advertise(peer, seconds):
    link, = json.loads(wire.ip("-j", "link", "show", "pa", ns=peer))
    wire.cmd(sys.executable, "-IB", "-c", """
import socket, struct, sys
idx = socket.if_nametoindex("pa")
with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) as s:
    s.bind(("fe80::a1", 0, 0, idx))
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
    mac = bytes.fromhex(sys.argv[2].replace(":", ""))
    s.sendto(struct.pack("!BBHBBHIIBB6s", 134, 0, 0, 64, 0, int(sys.argv[1]), 0, 0, 1, 1, mac),
             ("fe80::a2", 0, 0, idx))
""", str(seconds), link["address"], ns=peer)


def accept_ra(peer):
    # Neighbor advertisements from a non-router clear the router bit and
    # can invalidate an otherwise live default during reachability checks.
    wire.cmd("sysctl", "-qw", "net.ipv6.conf.pa.forwarding=1", ns=peer)
    for key, value in (("accept_ra", 2), ("accept_ra_defrtr", 1), ("accept_ra_pinfo", 0)):
        Path(f"/proc/sys/net/ipv6/conf/a/{key}").write_text(f"{value}\n")


def selected(family):
    row, = json.loads(wire.ip(("-4", "-6")[family], "-j", "route", "get",
                              wire.PUBLIC[family], "mark", MARK))
    return row["dev"], row.get("gateway")


def ready(via):
    wait_for(f"marked routes via {via}",
             lambda: all(selected(i) == ("a", gateway) for i, gateway in enumerate(via)))
    # Selectors can be visible while the replacement is still staged closed.
    time.sleep(.35)


def generations():
    return tuple(r["encap"]["out"] for flag in ("-4", "-6")
                 for r in json.loads(wire.ip(flag, "-j", "route", "show", "table", "all"))
                 if str(r.get("table")) == "707" and r["dst"] == "default")


def renumber(old, new):
    previous = generations()
    assert len(previous) == 2
    addresses(old, new)
    def replaced():
        current = generations()
        return len(current) == 2 and not set(previous).intersection(current)
    wait_for("fresh address generation", replaced)
    ready(wire.LAN_A)
    assert replaced()


def lease_expired(peer, app):
    before = wire.counters(peer)
    for family in wire.FAMILIES:
        dst = wire.endpoint(wire.PUBLIC, family, wire.OPEN)
        for mode in ("first", "mixed", "retain", "delayed"):
            result = wire.request(app, family, mode, dst)
            assert result == "EPERM", (family, mode, result)
    assert wire.counters(peer) == before
    wire.check(peer, app, "v4", "first", wire.LAN_B, "pb")
    with wire.application() as (ordinary, _):
        wire.check(peer, ordinary, "v6", "first", wire.PUBLIC, "wg0")


def worker(supervisor):
    assert supervisor.poll() is None
    for children in Path(f"/proc/{supervisor.pid}/task").glob("*/children"):
        for pid in children.read_text().split():
            path = Path("/proc") / pid
            try:
                if (path / "exe").samefile(wire.BINARY):
                    return int(pid)
            except FileNotFoundError:
                continue
    return None


@contextmanager
def stopped(pid):
    assert Path(f"/proc/{pid}/exe").samefile(wire.BINARY)
    os.kill(pid, signal.SIGSTOP)
    try:
        wait_for("process stopped", lambda: Path(f"/proc/{pid}/stat").read_text().split()[2] == "T")
        yield
    finally:
        os.kill(pid, signal.SIGCONT)


@contextmanager
def pinned_entry(name, value, *, remove=False):
    # Guest amd64 SYS_bpf. Read key zero; only the deadline-loss test
    # deletes entries. Never write authorization or change classification.
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    def bpf(cmd, attr):
        result = syscall(321, cmd, attr, len(attr))
        if result < 0:
            raise OSError(ctypes.get_errno(), "guest BPF lease check")
        return result
    path = ctypes.create_string_buffer(f"/sys/fs/bpf/byway-guest/{name}".encode())
    fd = bpf(7, struct.pack("QII", ctypes.addressof(path), 0, 0))
    try:
        key = ctypes.c_uint32()
        attr = struct.pack("IIQQ", fd, 0, ctypes.addressof(key), ctypes.addressof(value))
        def read():
            bpf(1, attr)
            return value.value
        yield read
        if remove:
            assert name.endswith("_map")
            bpf(3, attr[:16])
    finally:
        os.close(fd)


def remove_deadlines():
    names = generations()
    assert len(set(names)) == len(names) == 2
    deadlines = []
    for name in names:
        assert len(name) == 34 and name.startswith("bw") and len(bytes.fromhex(name[2:])) == 16
        with pinned_entry(name + "_map", ctypes.c_uint64(), remove=True) as read:
            deadlines.append(read())
    return min(deadlines)


def outage(peer, app, supervisor):
    child = worker(supervisor)
    assert child, "no supervised owner"
    for family in wire.FAMILIES:
        wire.check(peer, app, family, "hold", wire.PUBLIC, "pa")
    with stopped(child):
        # Allow for signal observation and scheduling. Deadline arithmetic
        # and the precise boundary are separate tests.
        time.sleep(1.1)
        lease_expired(peer, app)
    wait_for("resumed lease", lambda: wire.request(app, "v4", "first",
             wire.endpoint(wire.PUBLIC, "v4", wire.OPEN)).startswith("ok "))
    traffic(peer, app, "pa")
    print("PASS owner suspension stops fresh, retained and delayed direct UDP; resume revalidates")
    with stopped(supervisor.pid):
        time.sleep(1.1)
        lease_expired(peer, app)
    # This legacy profile can reach the same peer via the tunnel while
    # rebuilding. A successful IPv4 echo alone is not a two-lease barrier.
    def both_direct():
        return len(set(generations())) == 2 and all(
            wire.request(app, family, "first", wire.endpoint(wire.PUBLIC, family, wire.OPEN))
            .startswith(f"ok peer-saw=[{source}]:")
            for family, source in zip(("v4", "v6"), wire.CLIENT_A))
    wait_for("fresh dual-stack validation after witness delay", both_direct)
    print("PASS delayed supervisor validation cannot keep forwarding alive")
    with stopped(child):
        previous = generations()
        deadline = remove_deadlines()
        lease_expired(peer, app)
        assert time.clock_gettime_ns(time.CLOCK_BOOTTIME) < deadline
    wait_for("new leases after missing entries", lambda: len(set(generations()) - set(previous)) == 2)
    ready(wire.LAN_A)
    traffic(peer, app, "pa")
    print("PASS missing lease entries stop traffic before expiry and require new generations")
    if os.environ.get("BYWAY_GUEST_SUSPEND") == "1":
        for family in wire.FAMILIES:
            wire.check(peer, app, family, "hold", wire.PUBLIC, "pa")
        with stopped(child):
            boot = time.clock_gettime(time.CLOCK_BOOTTIME)
            mono = time.monotonic()
            subprocess.run(["rtcwake", "-u", "-m", "mem", "-s", "3"], check=True)
            elapsed = time.monotonic() - mono
            slept = time.clock_gettime(time.CLOCK_BOOTTIME) - boot - elapsed
            assert slept > 1 and elapsed < 1, (slept, elapsed)
            lease_expired(peer, app)
        wait_for("post-suspend lease", lambda: wire.request(app, "v4", "first",
                 wire.endpoint(wire.PUBLIC, "v4", wire.OPEN)).startswith("ok "))
        print(f"PASS boot-time expiry across {slept:.2f}s guest suspend")
    for family in wire.FAMILIES:
        wire.check(peer, app, family, "hold", wire.PUBLIC, "pa")
    # Prevent even a rapid supervisor restart until the outage is observed.
    with stopped(supervisor.pid):
        assert worker(supervisor) == child
        os.kill(child, signal.SIGKILL)
        wait_for("dead owner", lambda: Path(f"/proc/{child}/stat").read_text().split()[2] == "Z")
        change(NEW)
        time.sleep(1.1)
        lease_expired(peer, app)
        direct.refused()
    wait_for("automatic owner restart", lambda: worker(supervisor) not in (None, child))
    ready(NEW)
    wait_for("new lease", lambda: wire.request(app, "v4", "first",
             wire.endpoint(wire.PUBLIC, "v4", wire.OPEN)).startswith("ok "))
    traffic(peer, app, "alt")
    with wire.application("direct") as (fresh, status):
        report = json.loads(status[status.index(b"{"):])
        assert [f["gateway"] for f in report["families"]] == list(NEW)
        traffic(peer, fresh, "alt")
    print("PASS owner death, no publisher, expired traffic, supervised reconciliation and new admission")


def route_changes(peer, app):
    change(NEW)
    ready(NEW)
    traffic(peer, app, "alt")
    change(wire.LAN_A)
    ready(wire.LAN_A)
    traffic(peer, app, "pa")
    print("PASS gateway replacement in both families with broker down, old gateway still reachable")
    renumber(wire.CLIENT_A, NEW_SOURCE)
    for family in wire.FAMILIES:
        wire.check(peer, app, family, "first", wire.PUBLIC, "pa", source=NEW_SOURCE)
    renumber(NEW_SOURCE, wire.CLIENT_A)
    traffic(peer, app, "pa")
    print("PASS fresh sockets follow live IPv4 and IPv6 source changes")
    accept_ra(peer)
    wire.ip("-6", "route", "del", "default", "dev", "a")
    def v4_only():
        return selected(1)[0] == "wg0" and selected(0) == ("a", wire.LAN_A[0])
    wait_for("no IPv6 selector", v4_only)
    time.sleep(.35)
    wire.check(peer, app, "v6", "first", wire.PUBLIC, "wg0")
    wire.check(peer, app, "mapped", "first", wire.PUBLIC, "pa")
    def via_ra():
        return selected(1) == ("a", "fe80::a1")
    advertise(peer, 5)
    wait_for("initial RA", via_ra)
    advertise(peer, 45)
    wait_for("extended RA lifetime", lambda: any(r.get("expires", 0) > 30 for r in
             json.loads(wire.ip("-j", "-6", "route", "show", "default", "dev", "a"))))
    time.sleep(5.2)
    assert via_ra(), wire.ip("-6", "route", "show", "table", "all", "dev", "a")
    wire.check(peer, app, "v6", "first", wire.PUBLIC, "pa")
    advertise(peer, 4)
    # Linux may keep a negative-lifetime RA until garbage collection.
    # Uncertain readiness is not the same as a verified absent family.
    time.sleep(4.2)
    assert selected(1)[0] == "wg0"
    wire.check(peer, app, "v6", "first", wire.PUBLIC, "wg0")
    advertise(peer, 30)
    wait_for("restored RA", via_ra)
    time.sleep(.35)
    wire.check(peer, app, "v6", "first", wire.PUBLIC, "pa")
    advertise(peer, 0)
    wait_for("withdrawn RA", lambda: selected(1)[0] == "wg0")
    change(wire.LAN_A)
    ready(wire.LAN_A)
    print("PASS live IPv6 loss, RA extension, shortening, expiry, restoration and withdrawal")


def exercise(peer):
    gateways(peer)
    direct.configure(INDEX, "")
    with direct.service("--owner", "guest") as supervisor:
        with direct.service("--broker") as broker:
            with wire.application("direct", lose_broker=True) as (app, _):
                traffic(peer, app, "pa")
                broker.kill()
                broker.wait(timeout=3)
                route_changes(peer, app)
        with direct.service("--broker"):
            with wire.application("direct") as (app, _):
                traffic(peer, app, "pa")
                outage(peer, app, supervisor)
                old = socket.if_nametoindex("a")
                wire.ip("link", "del", "dev", "a")
                wait_for("withdraw device selectors", lambda: all(
                    selected(i)[0] == "wg0" for i in range(2)))
                direct.refused()
                wire.uplinks(peer, peer[2], (("a", wire.CLIENT_A, wire.LAN_A),))
                assert socket.if_nametoindex("a") != old
                wire.ip("-6", "addr", "add", "fe80::a2/64", "dev", "a", "nodad")
                wire.ip("-6", "addr", "add", "fe80::a1/64", "dev", "pa", "nodad", ns=peer)
                ready(wire.LAN_A)
                traffic(peer, app, "pa")
                print("PASS device deletion, refusal and same-name replacement with a new ifindex")
    for family in ("-4", "-6"):
        assert all(str(r.get("table")) != "707" for r in json.loads(
            wire.ip(family, "-j", "route", "show", "table", "all")))
        assert all(r["priority"] not in (17070, 17071, 17072)
                   for r in json.loads(wire.ip(family, "-j", "rule")))
    for name in ("config.toml", "policies.toml", "guest.toml"):
        wire.CONFIG.with_name(name).unlink()
    wire.CONFIG.parent.rmdir()
    print("PASS live trial retires routes and selectors")


def damaged(peer, fault):
    # Destructive negative trial. Never restore a record or attempt cleanup
    # using the test's copy; the entire VM overlay must be discarded.
    direct.configure(INDEX, "")
    with subprocess.Popen([wire.BINARY, "--owner", "guest"], stderr=subprocess.PIPE,
                          text=True) as supervisor, direct.service("--broker"):
        try:
            line = supervisor.stderr.readline().strip()
            assert line == "byway: owner guest ready", line
            with wire.application("direct") as (app, _):
                for family in wire.FAMILIES:
                    wire.check(peer, app, family, "hold", wire.PUBLIC, "pa")
                if fault == "supervisor":
                    child = worker(supervisor)
                    assert child
                    supervisor.kill()
                    supervisor.wait(timeout=3)
                    time.sleep(1.1)
                    assert not Path(f"/proc/{child}/exe").exists()
                    lease_expired(peer, app)
                    direct.refused()
                    result = subprocess.run([wire.BINARY, "--owner", "guest"],
                                            capture_output=True, timeout=5)
                    assert result.returncode == 125, result
                    print("PASS supervisor loss stops renewal and cold adoption refuses")
                    return
                with stopped(supervisor.pid):
                    child = worker(supervisor)
                    assert child
                    os.kill(child, signal.SIGKILL)
                    wait_for("dead owner", lambda: Path(f"/proc/{child}/stat").read_text().split()[2] == "Z")
                    record, = Path("/run/byway").glob(f"issued-*-{int(MARK,16):08x}.json")
                    if fault == "missing":
                        record.unlink()
                    else:
                        assert fault == "corrupt"
                        record.write_text("{}\n")
                time.sleep(2)
                lease_expired(peer, app)
                direct.refused()
                if fault == "missing":
                    assert not record.exists()
                else:
                    assert record.read_text() == "{}\n"
                print(f"PASS {fault} record: no renewed forwarding or new admission")
        finally:
            if supervisor.poll() is None:
                supervisor.terminate()
            log = supervisor.communicate(timeout=10)[1]
            print(log.strip()[-500:])


if __name__ == "__main__":
    with wire.network() as peer:
        wire.CONFIG.parent.mkdir()
        if sys.argv[1:] in (["missing"], ["corrupt"], ["supervisor"]):
            damaged(peer, sys.argv[1])
        elif len(sys.argv) == 1:
            exercise(peer)
        else:
            raise SystemExit("unknown guest trial")
