"""M8: exercise automatic default blocking through the real broker and owner."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import direct
import inventory
import live
import switch
import wire


def assert_continuity(events):
    """No delete/re-add gap in an active selector, exception, throw or guard."""
    while True:
        try:
            packet, _, flags, sender = events.recvmsg(65536, 0, socket.MSG_DONTWAIT)
        except BlockingIOError:
            return
        assert sender[0] == 0 and not flags & socket.MSG_TRUNC
        while packet:
            size, kind = struct.unpack_from("=IH", packet)
            assert 16 <= size <= len(packet) and kind not in (2, 4)
            msg, packet = packet[16:size], packet[(size + 3) & ~3:]
            if kind not in (25, 33):  # RTM_DELROUTE, RTM_DELRULE
                continue
            attrs = {}
            rest = msg[12:]
            while rest:
                n, key = struct.unpack_from("=HH", rest)
                assert 4 <= n <= len(rest)
                attrs[key] = rest[4:n]
                rest = rest[(n + 3) & ~3:]
            if kind == 33:
                assert int.from_bytes(attrs.get(6, b""), sys.byteorder) not in (80, 81), msg
            elif int.from_bytes(attrs.get(15, msg[4:5]), sys.byteorder) == 707:
                assert msg[7] == 1 and msg[1] == 0, msg  # only RTN_UNICAST /0


def effective(report):
    return tuple(f["effective"] for f in report["families"])


def status(name, expected):
    def verified():
        proc = subprocess.run([wire.BINARY, "--status", "guest"], capture_output=True, timeout=10)
        if proc.returncode:
            return False
        state = json.loads(proc.stdout)
        return (state["selection"] == name and state["verified"] and state["cleanup"] == "complete"
                and not state.get("error") and effective(state["report"]) == expected)
    live.wait_for(f"{name} {expected}", verified, 8)


def blocked(peer, app, family, modes):
    before = wire.counters(peer)
    for mode in modes:
        result = wire.request(app, family, mode, wire.endpoint(wire.PUBLIC, family, wire.OPEN))
        assert result in ("ENETUNREACH", "EHOSTUNREACH"), (family, mode, result)
    after = wire.counters(peer)
    assert all(before[p] == after[p] for p in wire.PATHS), (before, after)


def matrix(peer, app, ordinary, path, expected):
    for family in wire.FAMILIES:
        wire.request(app, family, "reset-mixed", None)
        for mode in ("first", "udp", "tcp"):
            wire.check(peer, ordinary, family, mode, wire.PUBLIC, "wg0")
        if expected[int(family == "v6")] == "blocked":
            blocked(peer, app, family, ("first", "udp", "tcp", "mixed"))
        else:
            for mode in ("first", "udp", "tcp", "mixed"):
                wire.check(peer, app, family, mode, wire.PUBLIC, path)
        wire.check(peer, app, family, "mixed", wire.LOOP, None)
        wire.check(peer, app, family, "mixed", wire.LAN_B, "pb")
        if family == "v6":
            wire.check(peer, app, family, "mixed", ("", "fe80::1"), "pb",
                       scope=socket.if_nametoindex("b"))
        if expected[int(family == "v6")] == "blocked":
            blocked(peer, app, family, ("mixed",))


def restart(owner, peer, app):
    child = live.worker(owner)
    assert child
    with live.stopped(child):
        time.sleep(1.1)
        blocked(peer, app, "v6", ("first", "tcp"))
    os.kill(child, signal.SIGKILL)
    live.wait_for("replacement owner worker", lambda: live.worker(owner) not in (child, None))
    status("a1", ("direct", "blocked"))
    blocked(peer, app, "v6", ("first", "tcp"))
    print("PASS unavailable IPv6 remains blocked across worker pause and restart")


def ra_expiry(peer, app):
    live.accept_ra(peer)
    live.advertise(peer, 4)
    status("a1", ("direct", "direct"))
    wire.check(peer, app, "v6", "first", wire.PUBLIC, "pa")
    time.sleep(4.2)
    # A lingering expired RA may still be visible as uncertain evidence.
    # Either the expired lease or the unreachable route must stop traffic.
    before = wire.counters(peer)
    dst = wire.endpoint(wire.PUBLIC, "v6", wire.OPEN)
    result = wire.request(app, "v6", "first", dst)
    assert result in ("EPERM", "EHOSTUNREACH", "ENETUNREACH"), result
    assert wire.counters(peer) == before
    live.advertise(peer, 0)
    status("a1", ("direct", "blocked"))
    blocked(peer, app, "v6", ("tcp", "first"))
    print("PASS RA restores IPv6; expiry and withdrawal do not expose the ambient default")


def interrupted_restore(peer, app, owner, mark):
    child = live.worker(owner)
    assert child
    record, = Path("/run/byway").glob(f"issued-*-{mark:08x}.json")
    wire.ip("-6", "route", "add", "default", "via", wire.LAN_A[1], "dev", "a", "metric", "100")
    # Catch the inventory scan after the supervisor acknowledged lease
    # allocation, before any forwarding route is installed.
    end = time.monotonic() + 8
    intent = "guarded forwarding leases allocated"
    while time.monotonic() < end:
        if json.loads(record.read_text())["Intent"] != intent:
            continue
        if any(p.read_text().strip() for p in Path(f"/proc/{child}/task").glob("*/children")):
            break
    else:
        raise AssertionError("missed guarded forwarding scan")
    os.kill(child, signal.SIGSTOP)
    with live.stopped(owner.pid):
        os.kill(child, signal.SIGKILL)
        state = json.loads(record.read_text())
        assert state["Phase"] == "guarded-updating" and state["Intent"] == intent
        for family in wire.FAMILIES:
            blocked(peer, app, family, ("tcp", "first"))
    live.wait_for("recovered interrupted refresh", lambda: live.worker(owner) not in (child, None))
    status("a1", ("blocked", "direct"))
    print("PASS interrupted forwarding restore keeps guards through supervised recovery")


def transitions(peer, app, ordinary, owner, mark):
    # A has no IPv6 default. Exercise an interval with neither family ready,
    # including a socket whose route was cached before losing IPv4.
    wire.check(peer, app, "v4", "hold", wire.PUBLIC, "pa")
    wire.ip("-4", "route", "del", "default", "dev", "a")
    end = time.monotonic() + 1.3
    before = wire.counters(peer)
    while time.monotonic() < end:
        blocked(peer, app, "v6", ("first",))
        time.sleep(.005)
    assert wire.counters(peer)["wg0"] == before["wg0"]
    direct.refused()
    blocked(peer, app, "v4", ("first", "retain", "delayed"))
    matrix(peer, app, ordinary, None, ("blocked", "blocked"))
    child = live.worker(owner)
    assert child
    os.kill(child, signal.SIGKILL)
    live.wait_for("replacement without forwarding leases", lambda: live.worker(owner) not in (child, None))
    for family in wire.FAMILIES:
        blocked(peer, app, family, ("tcp", "first"))
    print("PASS neither ready: no new admission or ambient defaults across worker loss")
    interrupted_restore(peer, app, owner, mark)
    matrix(peer, app, ordinary, "pa", ("blocked", "direct"))
    print("PASS IPv6-only uplink blocks native and mapped IPv4 off-link")
    wire.ip("-4", "route", "add", "default", "via", wire.LAN_A[0], "dev", "a", "metric", "100")
    status("a1", ("direct", "direct"))
    matrix(peer, app, ordinary, "pa", ("direct", "direct"))
    live.addresses(wire.CLIENT_A, live.NEW_SOURCE)
    status("a1", ("direct", "direct"))
    for family in wire.FAMILIES:
        wire.check(peer, app, family, "first", wire.PUBLIC, "pa", source=live.NEW_SOURCE)
    live.addresses(live.NEW_SOURCE, wire.CLIENT_A)
    status("a1", ("direct", "direct"))
    print("PASS guarded defaults follow live source-address replacement")
    wire.check(peer, app, "v6", "hold", wire.PUBLIC, "pa")
    wire.ip("-6", "route", "del", "default", "dev", "a")
    status("a1", ("direct", "blocked"))
    blocked(peer, app, "v6", ("retain", "delayed", "first"))
    restart(owner, peer, app)
    ra_expiry(peer, app)
    print("PASS dual stack restored and withdrawn; retained IPv6 cannot reach tunnel")


def recreate(peer, app):
    old = socket.if_nametoindex("a")
    wire.ip("link", "del", "dev", "a")
    time.sleep(1.2)
    direct.refused()
    for family in wire.FAMILIES:
        blocked(peer, app, family, ("tcp", "first"))
    wire.uplinks(peer, peer[2], (("a", wire.CLIENT_A, wire.LAN_A),))
    assert socket.if_nametoindex("a") != old
    wire.ip("-6", "addr", "add", "fe80::a2/64", "dev", "a", "nodad")
    wire.ip("-6", "addr", "add", "fe80::a1/64", "dev", "pa", "nodad", ns=peer)
    status("a2", ("direct", "direct"))
    for family in wire.FAMILIES:
        wire.request(app, family, "reset-mixed", None)
    live.traffic(peer, app, "pa")
    print("PASS device deletion leaves guards; fresh ifindex revalidated")


def lost_guard():
    # Destructive fixture only. Do not repair or adopt a replacement.
    switch.configure(0xb800, True, policy_version=2)
    owner = subprocess.Popen([wire.BINARY, "--owner", "guest"], stderr=subprocess.PIPE, text=True)
    try:
        assert owner.stderr.readline().strip() == "byway: owner guest ready"
        with direct.service("--broker"):
            status("a1", ("direct", "direct"))
            route = ("unreachable", "default", "table", "707", "metric", "2", "proto", "static")
            wire.ip("-6", "route", "del", *route)
            wire.ip("-6", "route", "add", *route)
            time.sleep(1.2)
            direct.refused()
            for args in (("--status", "guest"), ("--switch", "guest", "b1")):
                result = subprocess.run([wire.BINARY, *args], capture_output=True, timeout=10)
                assert result.returncode and not (result.stdout and json.loads(result.stdout).get("verified"))
            rows = json.loads(wire.ip("-6", "-j", "route", "show", "table", "707"))
            assert any(r.get("type") == "unreachable" and r["metric"] == 2 for r in rows)
            print("PASS identical replacement of active guard does not restore authority")
    finally:
        if owner.poll() is None:
            owner.terminate()
        owner.communicate(timeout=10)


@contextmanager
def restarted_broker(peer):
    with direct.service("--broker") as broker, wire.application("direct", lose_broker=True) as (app, _):
        broker.kill()
        broker.wait(timeout=3)
        blocked(peer, app, "v6", ("first", "tcp"))
        wire.check(peer, app, "mapped", "first", wire.PUBLIC, "pa")
    with direct.service("--broker"):
        print("PASS surviving application retains IPv4 and blocks IPv6 without broker")
        yield


def run(peer, shared=False):
    wire.ip("-6", "route", "del", "default", "dev", "a")
    if shared:
        # A specific remote route, not a local link or the default.
        wire.ip("-6", "route", "add", wire.LAN_B[1] + "/128", "dev", "wg0")
    marks = switch.configure(0xb7d0 if shared else 0xb7c0, False, version=3,
                             priority=80, policy_version=2)
    reviewed = inventory.CONFIG.read_text()
    try:
        inventory.CONFIG.write_text(reviewed.replace("version = 2", "version = 1", 1))
        rc, report = inventory.invoke("a1")
        assert rc == 1 and not any(i.get("accepted") for i in report["issues"]), report
    finally:
        inventory.CONFIG.write_text(reviewed)
    print("PASS guarded approvals are not legacy approvals")
    before = inventory.snapshot()
    v4 = ("direct", "blocked")
    with direct.service("--owner", "guest") as owner, restarted_broker(peer), \
            wire.application("direct") as (app, raw), wire.application("host") as (ordinary, _):
        assert effective(json.loads(raw[raw.index(b"{"):])) == v4
        status("a1", v4)
        if not shared:
            matrix(peer, app, ordinary, "pa", v4)
            wire.check(peer, app, "v4", "first", wire.PUBLIC, "pa", port=wire.DENIED)
            print("PASS IPv4-only uplink; blocked IPv6, host, mapped, LAN, scoped and denial controls")
            with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as events:
                # RTMGRP_IPV4_ROUTE, IPV4_RULE, IPV6_ROUTE and RTNLGRP_IPV6_RULE.
                events.bind((0, 0x40 | 0x80 | 0x400 | 0x40000))
                transitions(peer, app, ordinary, owner, marks["a1"])
                assert_continuity(events)
            print("PASS active exceptions, selectors and guards stayed installed throughout refresh")
        retired = []
        for name, path in (("a1", "pa"), ("b1", "pb"), ("a2", "pa")):
            if name != "a1":
                switch.admin("--switch", "guest", name)
            expected = ("direct", "direct") if name == "b1" and not shared else v4
            status(name, expected)
            for family in ("v4", "mapped"):
                wire.check(peer, app, family, "first", wire.PUBLIC, path,
                           source=wire.SHARED_B if shared and path == "pb" else None)
            if expected == v4:
                blocked(peer, app, "v6", ("tcp", "first"))
                if shared:
                    wire.check(peer, app, "v6", "first", wire.LAN_B, "wg0")
            else:
                wire.check(peer, app, "v6", "tcp", wire.PUBLIC, path)
            wire.check(peer, ordinary, "v6", "first", wire.PUBLIC, "wg0")
            for old in retired:
                for flag, dst in zip(("-4", "-6"), wire.PUBLIC):
                    route, = json.loads(wire.ip(flag, "-j", "route", "get", dst, "mark", hex(marks[old])))
                    assert route["dev"] == "wg0" and "encap" not in route
            retired.append(name)
        print("PASS guarded A/B/A and ambient retired marks", "shared" if shared else "dual")
        if not shared:
            recreate(peer, app)
    if shared:
        assert inventory.snapshot() == before
    else:
        # Recreating the uplink intentionally changes its ifindex and defaults.
        for flag in ("-4", "-6"):
            assert not any(str(r.get("table")) in ("707", "708") for r in
                           json.loads(wire.ip(flag, "-j", "route", "show", "table", "all")))
            assert not any(r["priority"] in (80, 81, 82, 90, 91, 92) for r in
                           json.loads(wire.ip(flag, "-j", "rule")))
    for name in ("config.toml", "policies.toml", "guest.toml"):
        wire.CONFIG.with_name(name).unlink()
    wire.CONFIG.parent.rmdir()
    print("PASS guarded policy retirement removed both reserved slots")


if __name__ == "__main__":
    import shared
    assert sys.argv[1:] in ([], ["shared"], ["lost-guard"])
    same = sys.argv[1:] == ["shared"]
    with wire.network(shared_setup=shared.containers if same else None) as peer:
        if same:
            shared.policies()
        if sys.argv[1:] == ["lost-guard"]:
            lost_guard()
        else:
            run(peer, same)
