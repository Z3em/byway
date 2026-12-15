"""M7.1: shared gateway, auxiliary routing policy and legacy bridge rules."""

import errno
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desktop
import direct
import inventory
import live
import switch
import wire

ip = wire.ip
MASKED = "0x12000000/0xbf000000"
BRIDGE = "br-fixture"
TUNNEL = ("default", "dev", "wg0", "table", "51820")


def policies():
    for flag, start in (("-4", 108), ("-6", 218)):
        for old in ("32764", "32765"):
            ip(flag, "rule", "del", "pref", old)
        ip(flag, "rule", "add", "pref", str(start), "lookup", "main", "suppress_prefixlength", "0")
        ip(flag, "rule", "add", "pref", str(start + 1), "not", "fwmark", "51820", "lookup", "51820")
        ip(flag, "rule", "add", "pref", "220", "lookup", "6002")
    for pref, action in (("110", ("lookup", "6001")), ("111", ("unreachable",))):
        ip("-4", "rule", "add", "pref", pref, "fwmark", MASKED, "iif", "lo", *action, "proto", "240")
    desktop.quick_rules()


def bridge(name, addr):
    ip("link", "add", name, "type", "bridge")
    ip("link", "set", name, "addrgenmode", "none")
    ip("link", "set", name, "up")
    ip("addr", "add", addr + "/24", "dev", name)


def containers(peer):
    bridge(BRIDGE, "172.30.0.1")
    ip("link", "add", "port", "type", "veth", "peer", "name", "container")
    ip("link", "set", "container", "netns", peer[2])
    ip("link", "set", "port", "addrgenmode", "none")
    ip("link", "set", "port", "master", BRIDGE, "up")
    ip("link", "set", "container", "up", ns=peer)
    ip("addr", "add", "172.30.0.2/24", "dev", "container", ns=peer)
    for tool, loop in (("iptables-legacy", "127.0.0.0/8"), ("ip6tables-legacy", "::1/128")):
        wire.cmd(tool, "-t", "nat", "-N", "DOCKER")
        wire.cmd(tool, "-t", "nat", "-A", "OUTPUT", "!", "-d", loop,
                 "-m", "addrtype", "--dst-type", "LOCAL", "-j", "DOCKER")
        wire.cmd(tool, "-N", "DOCKER-FORWARD")
        wire.cmd(tool, "-A", "FORWARD", "-j", "DOCKER-FORWARD")
    wire.cmd("iptables-legacy", "-t", "nat", "-A", "POSTROUTING", "-s", "172.30.0.0/24",
             "!", "-o", BRIDGE, "-j", "MASQUERADE")
    wire.cmd("iptables-legacy", "-A", "DOCKER-FORWARD", "!", "-i", BRIDGE, "-o", BRIDGE, "-j", "DROP")
    live.wait_for("bridge carrier", lambda: json.loads(
        ip("-j", "link", "show", "dev", BRIDGE))[0]["operstate"] == "UP")


def snapshot():
    # Legacy save includes built-in chain traffic counters even without -c.
    def rules(tool):
        return [re.sub(r" \[\d+:\d+\]$", "", line) if line.startswith(":") else line
                for line in wire.cmd(tool).splitlines() if not line.startswith("#")]
    return inventory.snapshot() + [rules(tool) for tool in ("iptables-legacy-save", "ip6tables-legacy-save")]


def denied():
    # Make the preceding tunnel lookup miss. A matching local socket must
    # still hit unreachable, not a physical main-table default.
    ip("-4", "route", "del", *TUNNEL)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x52000001)
            assert s.connect_ex((wire.PUBLIC[0], wire.OPEN)) == errno.ENETUNREACH
    finally:
        ip("-4", "route", "add", *TUNNEL)


def ready():
    live.wait_for("reviewed inventory restored", lambda: subprocess.run(
        [wire.BINARY, "--status", "guest"], capture_output=True, timeout=5).returncode == 0)


def invalidate(peer, app):
    time.sleep(1.1)
    direct.refused()
    before = wire.counters(peer)
    wire.request(app, "v4", "first", wire.endpoint(wire.PUBLIC, "v4", wire.OPEN))
    after = wire.counters(peer)
    assert all(before[p] == after[p] for p in ("pa", "pb")), (before, after)


def counterexamples(marks):
    original = inventory.CONFIG.read_text()
    try:
        # A future selection, not the current one, would hit the denial.
        bad = original.replace(f'mark = {marks["b1"]}', f'mark = {0x52000001}')
        inventory.CONFIG.write_text(bad)
        rc, report = inventory.invoke("b1")
        issues = inventory.issues(report)
        assert rc and issues["ipv4.rule-denial"]["kind"] == "conflict", report
        assert issues["ipv4.mark-reader"]["kind"] == "conflict", report
        direct.refused_service("--owner", "guest")
    finally:
        inventory.CONFIG.write_text(original)
    for flag, prefix in (("-4", "203.0.113.0/24"), ("-6", "2001:db8:23::/64")):
        route = (prefix, "dev", "b", "table", "6002")
        ip(flag, "route", "add", *route)
        try:
            direct.refused_service("--owner", "guest")
        finally:
            ip(flag, "route", "del", *route)
    print("PASS conflicting future mark and populated IPv4/IPv6 auxiliary tables refuse before issuance")


def exercise(peer):
    denied()
    with wire.application() as (ordinary, _):
        for family in wire.FAMILIES:
            wire.check(peer, ordinary, family, "first", wire.PUBLIC, "wg0")
    print("PASS shared gateway baseline: ordinary WireGuard and masked denial on tunnel miss")
    before = snapshot()
    marks = switch.configure(0xb7b0, False, version=3, priority=80)
    counterexamples(marks)
    with direct.service("--owner", "guest") as owner, direct.service("--broker"), \
            wire.application("direct") as (app, _), wire.application() as (ordinary, _):
        old = []
        for name, path in (("a1", "pa"), ("b1", "pb"), ("a2", "pa")):
            paths = (path, "wg0")
            status = switch.admin("--status", "guest") if not old else switch.admin("--switch", "guest", name)
            switch.verified(status, name, marks, paths)
            switch.routes(marks[name], paths, old)
            if old:
                switch.retired(peer, app, old[-1])
            for family in wire.FAMILIES:
                wire.check(peer, ordinary, family, "first", wire.PUBLIC, "wg0")
                for mode in ("first", "tcp", "udp", "hold"):
                    expected = paths[int(family == "v6")]
                    wire.check(peer, app, family, mode, wire.PUBLIC, expected,
                               source=wire.SHARED_B if expected == "pb" else None)
            for client in (app, ordinary):
                wire.check(peer, client, "v4", "first", wire.LOOP, None)
                wire.check(peer, client, "v4", "first", wire.LAN_A, "pa")
                wire.check(peer, client, "v4", "first", ("172.30.0.2", ""), None,
                           source=("172.30.0.1", ""))
            wire.check(peer, app, "v4", "first", wire.PUBLIC, path, wire.DENIED)
            old.append(marks[name])
        print("PASS shared gateway A/B/A ingress, sources, retired sockets, IPv6 tunnel, LAN and bridge")
        denied()
        ready()
        for table in ("6001", "6002"):
            route = ("203.0.113.0/24", "dev", "a", "table", table)
            ip("route", "add", *route)
            invalidate(peer, app)
            ip("route", "del", *route)
            ready()
            wire.check(peer, app, "v4", "first", wire.PUBLIC, "pa")
        print("PASS foreign denial survives; populated auxiliary tables stop admission and direct forwarding")
        # Leave selectors installed across the change to distinguish LWT
        # expiry from prompt userspace withdrawal or ambient fallback.
        with live.stopped(live.worker(owner)):
            bridge("br-transient", "172.31.0.1")
            time.sleep(1.1)
            before_expiry_probe = wire.counters(peer)
            for mode in ("first", "retain", "delayed"):
                result = wire.request(app, "v4", mode, wire.endpoint(wire.PUBLIC, "v4", wire.OPEN))
                assert result == "EPERM", (mode, result)
            assert wire.counters(peer) == before_expiry_probe
        invalidate(peer, app)
        wire.check(peer, ordinary, "v4", "first", wire.PUBLIC, "wg0")
        ip("link", "del", "br-transient")
        ready()
        wire.check(peer, app, "v4", "first", wire.PUBLIC, "pa")
        print("PASS bridge churn invalidates opaque approval until reviewed topology returns")
    assert before == snapshot()
    print("PASS unchanged shared routing, quick nftables and legacy firewall rules")


if __name__ == "__main__":
    # A legacy hierarchy alongside the mounted unified root gives /proc/*/cgroup
    # more than one entry while the selected unified path is still unambiguous.
    v1 = Path("/run/byway-cgroup-v1")
    v1.mkdir()
    try:
        wire.cmd("mount", "-t", "cgroup", "-o", "devices", "cgroup", str(v1))
        lines = Path("/proc/self/cgroup").read_text().splitlines()
        assert sum(line.startswith("0::") for line in lines) == 1 and len(lines) >= 2
        with wire.network(shared_setup=containers) as peer:
            policies()
            exercise(peer)
            for name in ("config.toml", "policies.toml", "guest.toml"):
                wire.CONFIG.with_name(name).unlink()
            wire.CONFIG.parent.rmdir()
    finally:
        subprocess.run(["/usr/bin/umount", str(v1)], check=False, timeout=5)
        if os.path.ismount(v1):
            raise RuntimeError("hybrid cgroup mount was not removed")
        v1.rmdir()
