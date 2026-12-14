#!/usr/bin/env python3
"""Disposable wire smoke for the normal Byway binary's IPv4 direct profiles.

BYWAY_SMOKE_VERSION selects the profile under test:
  1 (default)  dedicated-source direct, ambient over a separate IPIP leg
  3            shared-IP direct, ambient encapsulation over the same uplink
  4            best-effort shared-IP direct; admits unrelated legacy and native
               firewall state, refuses an unowned reserved table name in any
               family, warns foreground/detach launches, and proves an admitted
               foreign drop still applies
"""

import errno
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


ETH, WIFI, VPN = "byway-eth", "byway-wifi", "byway-vpn"
DIRECT, PEER, GATEWAY, WRONG = "198.18.11.2", "198.18.30.9", "198.18.11.1", "198.18.11.3"
ETH_PEER, WIFI_PEER, VPN_PEER = "peer-eth", "peer-wifi", "peer-vpn"
V6 = "2001:db8:11::1"
PORT = 41600
BIN = os.environ.get("BYWAY_SMOKE_BIN", "")
VERSION = os.environ.get("BYWAY_SMOKE_VERSION", "1")

# Shared-IP (v3) constants. The direct source is the single ordinary primary on
# the uplink; the gateway is its on-link router and also the IPIP tunnel peer.
SHARED = "198.18.40.2"
SHARED_GATEWAY = "198.18.40.1"
SHARED_WRONG = "198.18.40.3"
VPN_LOCAL, VPN_REMOTE = "198.18.20.2", "198.18.20.1"
V6_LOCAL = "2001:db8:11::2"
# Best-effort shared-IP (v4) additions: an admitted foreign drop must still
# apply (matching counter, no wire) while ambient traffic is unaffected. The
# control target shares the drop target's direct path but is not matched.
DROP_TARGET = "198.18.99.1"
CTRL_TARGET = "198.18.99.2"
V4_NOTICE = ("byway: IPv4 direct v4 is best effort; release or exit does not "
             "confirm the packet path and traffic may follow ambient routing")


def emit(path, **record):
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def seen(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.endswith("}")]


def wait_for(predicate, label, seconds=8):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        result = predicate()
        if result:
            return result
        time.sleep(0.03)
    raise RuntimeError(f"unproved: {label}")


def command(*args, text=None, ok=True):
    p = subprocess.run(args, text=True, input=text, capture_output=True, timeout=8)
    if (p.returncode == 0) != ok:
        raise RuntimeError(f"unexpected {args}: {p.returncode}: {p.stdout} {p.stderr}")
    return p.stdout + p.stderr


def isolated():
    if os.readlink("/proc/self/ns/net") == os.readlink(f"/proc/{os.getppid()}/ns/net"):
        raise RuntimeError("not a fresh test-owned network namespace")


def service(work):
    isolated()
    (work / "peer-ns").touch()
    wait_for(lambda: (work / "net-ready").exists(), "peer interfaces")
    events = work / "wire"
    listeners = {}
    for family, addr in [(socket.AF_INET, PEER), (socket.AF_INET, "198.18.40.1"), (socket.AF_INET, GATEWAY),
                         (socket.AF_INET, "198.18.41.1"), (socket.AF_INET, "198.18.42.1"),
                         (socket.AF_INET6, V6)]:
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            s = socket.socket(family, kind)
            s.bind((addr, PORT))
            if kind == socket.SOCK_STREAM:
                s.listen()
            listeners[s] = ("udp" if kind == socket.SOCK_DGRAM else "tcp", addr)
    for dev in (ETH_PEER, VPN_PEER, WIFI_PEER):
        # SOCK_DGRAM omits the Ethernet header on the IPIP interface.
        raw = dev != VPN_PEER
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW if raw else socket.SOCK_DGRAM, socket.htons(3))
        s.bind((dev, 0))
        listeners[s] = ("frame", (dev, raw))
    (work / "server-ready").touch()
    injected = False
    while True:
        injection = work / "inject-bound"
        if not injected and injection.exists():
            sender = next(s for s, role in listeners.items() if role == ("udp", PEER))
            sender.sendto(b"bound-reply", (DIRECT, int(injection.read_text())))
            injected = True
        for s in select.select(listeners, [], [], 0.1)[0]:
            kind, where = listeners[s]
            if kind == "frame":
                packet, addr = s.recvfrom(65536)
                outgoing = addr[2] == socket.PACKET_OUTGOING
                dev, raw = where
                dmac = packet[:6].hex(":") if raw else None
                ip = packet[14:] if raw else packet
                if not outgoing and len(ip) >= 48 and ip[0] >> 4 == 6 and ip[6] == 17:
                    sport, dport = struct.unpack_from("!HH", ip, 40)
                    if dport == PORT:
                        emit(events, event="datagram6", device=dev, source=socket.inet_ntop(socket.AF_INET6, ip[8:24]),
                             port=sport, mac=dmac, tag=ip[48:].decode("ascii", "replace"))
                    continue
                if len(ip) < 20 or ip[0] >> 4 != 4:
                    continue
                off = (ip[0] & 15) * 4
                if off < 20 or len(ip) < off + 8:
                    continue
                dest = socket.inet_ntoa(ip[16:20])
                src = socket.inet_ntoa(ip[12:16])
                if outgoing:
                    if dev == WIFI_PEER and src == PEER and dest == DIRECT and ip[9] == 17 and ip[off + 8:] == b"bound-reply":
                        emit(events, event="injected", device=dev, mac=dmac,
                             port=struct.unpack_from("!H", ip, off + 2)[0])
                    continue
                if ip[9] == 4 and len(ip) >= off + 28:
                    inner = ip[off:]
                    ihl = (inner[0] & 15) * 4
                    if inner[0] >> 4 == 4 and ihl >= 20 and len(inner) >= ihl + 8 and inner[9] == 17:
                        sport, dport = struct.unpack_from("!HH", inner, ihl)
                        if dport == PORT:
                            emit(events, event="ipip", device=dev, source=src, dest=dest,
                                 inner_source=socket.inet_ntoa(inner[12:16]), inner_dest=socket.inet_ntoa(inner[16:20]),
                                 port=sport, tag=inner[ihl + 8:].decode("ascii", "replace"))
                    continue
                if dest not in (PEER, "198.18.40.1", GATEWAY, "198.18.41.1", "198.18.42.1"):
                    continue
                sport, dport = struct.unpack_from("!HH", ip, off)
                if dport != PORT:
                    continue
                proto = ip[9]
                if proto == 6 and len(ip) > off + 13 and ip[off + 13] & 0x12 == 2:
                    emit(events, event="syn", device=dev, source=src, port=sport, mac=dmac)
                if proto == 17:
                    emit(events, event="datagram", device=dev, source=src, port=sport, mac=dmac,
                         tag=ip[off + 8:].decode("ascii", "replace"))
            elif kind == "udp":
                data, peer = s.recvfrom(1024)
                emit(events, event=kind, source=peer[0], port=peer[1], socket=where, tag=data.decode("ascii"))
                s.sendto(b"reply:" + data, peer)
            else:
                channel, peer = s.accept()
                with channel:
                    channel.settimeout(1)
                    data = channel.recv(128)
                    emit(events, event=kind, source=peer[0], port=peer[1], socket=where, tag=data.decode("ascii"))
                    channel.sendall(b"reply:" + data)


def probe(path, label, proto, dest, existing=None, bind=None, expected=True):
    family = socket.AF_INET6 if ":" in dest else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM) as new:
        if proto == "mapped":
            new.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s = existing if existing is not None else new
        tag = label.encode("ascii")
        try:
            s.settimeout(0.8)
            if bind is not None:
                s.bind((bind, 0))
            if existing is None and proto in ("tcp", "connected", "mapped"):
                s.connect((dest, PORT))
            if proto in ("tcp", "connected", "mapped"):
                s.sendall(tag)
            else:
                s.sendto(tag, (dest, PORT))
            reply = s.recv(128)
            ok = reply == b"reply:" + tag
        except OSError:
            ok = False
        emit(path, event="probe", tag=label, answer=ok, expected=expected)
        if ok != expected:
            raise RuntimeError(f"unexpected reply outcome for {label}")


def workload(work, kind, shared=False):
    path = work / "user" / kind
    group = Path("/proc/self/cgroup").read_text().strip()
    if not re.fullmatch(r"0::/byway-personal/[0-9a-f]{32}", group) or os.getuid() == 0:
        raise RuntimeError("not the exact unprivileged launched group")
    emit(path, event="placement", group=group, uid=os.getuid())
    if kind == "ambient":
        probe(path, "ambient-tcp", "tcp", PEER)
        probe(path, "ambient-vpn", "connected", PEER)
        probe(path, "ambient-v6", "udp", V6)
        if not shared:
            probe(path, "ambient-wifi", "udp", "198.18.40.1")
            # Custom later-table destinations: ordinary traffic reaches these only
            # through the admitted inverted-mark and plain policy lookups.
            probe(path, "ambient-custom-mark", "udp", "198.18.41.1")
            probe(path, "ambient-custom-plain", "udp", "198.18.42.1")
        return
    if kind == "drop-probe":
        # The admitted foreign drop matches only the drop target; the control
        # target proves the same direct path would otherwise deliver.
        probe(path, "drop-target", "udp", DROP_TARGET, expected=False)
        probe(path, "ctrl-target", "udp", CTRL_TARGET)
        return
    if kind == "direct-quick":
        # A short direct-policy payload that exits, so the foreground launch
        # style can be exercised without waiting on the fault markers.
        probe(path, "direct-quick", "udp", PEER)
        return
    if kind == "source-conflict":
        probe(path, "source-conflict", "udp", PEER, bind=DIRECT, expected=False)
        return
    if kind.startswith("repeat-"):
        probe(path, kind, "udp", PEER)
        emit(path, event="finished")
        return
    probe(path, "direct-tcp", "tcp", PEER)
    probe(path, "direct-udp", "udp", PEER)
    probe(path, "mapped", "mapped", "::ffff:" + PEER)
    probe(path, "direct-v6", "udp", V6, expected=False)
    probe(path, "direct-gateway-destination", "udp", GATEWAY, expected=False)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as old:
        old.connect((PEER, PORT))
        probe(path, "direct-connected", "connected", PEER, existing=old)
        for label, good in (("after-death", True), ("wrong-gateway", False), ("missing-route", False), ("link-down", False)):
            wait_for(lambda: (work / label).exists(), label, 45)
            probe(path, label, "connected", PEER, existing=old, expected=good)
            probe(path, label + "-fresh", "udp", PEER, expected=False)


def ordinary(work):
    if os.getuid() == 0 or "/byway-personal/" in Path("/proc/self/cgroup").read_text():
        raise RuntimeError("comparison must run unprivileged outside Byway")
    path = work / "user" / "ordinary"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as bound:
        bound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        bound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        bound.bind((DIRECT, 0))
        bound.connect((PEER, PORT))  # claim the peer tuple without sending a packet
        emit(path, event="prebound", port=bound.getsockname()[1])
        serial, tested = 0, False
        wait_for(lambda: (work / "ordinary-start").exists(), "ordinary comparison start")
        while True:
            if not tested and (work / "attempt-bound").exists():
                # This socket had never sent before the guard. A sendto
                # return code is not evidence; check independent wire capture.
                try:
                    bound.send(b"prebound-out")
                except OSError:
                    pass
                emit(path, event="prebound-attempt")
                wait_for(lambda: (work / "check-bound").exists(), "independent injected packet capture")
                bound.settimeout(0.8)
                try:
                    data = bound.recv(128)
                except socket.timeout:
                    pass
                else:
                    raise RuntimeError(f"pre-existing socket received data: {data!r}")
                emit(path, event="prebound-clean")
                tested = True
            serial += 1
            probe(path, f"ordinary-{serial}-vpn", "connected", PEER)
            probe(path, f"ordinary-{serial}-v6", "udp", V6)
            time.sleep(0.1)


def shared_ambient(work):
    """Unprivileged, outside Byway: an ordinary socket on the shared IP that
    must remain undisturbed while the shared-IP daemon runs. Unlike the v1/v2
    dedicated-source check, this pre-existing socket and its conntrack must not
    veto daemon startup or stop receiving."""
    if os.getuid() == 0 or "/byway-personal/" in Path("/proc/self/cgroup").read_text():
        raise RuntimeError("comparison must run unprivileged outside Byway")
    path = work / "user" / "shared-ambient"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as bound:
        bound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        bound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        bound.bind((SHARED, 0))
        bound.connect((PEER, PORT))  # claim the tuple and establish conntrack
        emit(path, event="prebound", port=bound.getsockname()[1])
        wait_for(lambda: (work / "shared-ambient-start").exists(), "shared ambient start")
        serial = 0
        while True:
            serial += 1
            probe(path, f"shared-ambient-{serial}", "connected", PEER, existing=bound)
            time.sleep(0.1)


def stop_owned(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def driver(account):
    isolated()
    if [v["ifname"] for v in json.loads(command("ip", "-j", "link", "show"))] != ["lo"]:
        raise RuntimeError("nonempty synthetic topology")
    for p in ("/run/byway-personal", "/sys/fs/cgroup/byway-personal"):
        if os.path.lexists(p):
            raise RuntimeError(f"refusing to adopt {p}")
    uid = int(command("id", "-u", account))
    gid = int(command("id", "-g", account))
    if uid == 0 or gid == 0 or not re.fullmatch("[a-zA-Z0-9_.-]+", account):
        raise RuntimeError("a configured nonroot account is required")
    work = Path(tempfile.mkdtemp(prefix="byway-direct-fixture-", dir="/run"))
    print(f"retaining diagnostic evidence and intentionally persistent fixture residue: {work}", flush=True)
    work.chmod(0o755)
    (work / "user").mkdir(mode=0o700)
    os.chown(work / "user", uid, gid)
    script = work / "fixture.py"
    shutil.copyfile(__file__, script)
    script.chmod(0o644)
    daemon = ordinary_proc = None
    peer = subprocess.Popen(["unshare", "--net", "--", sys.executable, str(script), "--peer", str(work)])
    try:
        wait_for(lambda: (work / "peer-ns").exists(), "independent peer namespace")
        peerip = ("nsenter", "--target", str(peer.pid), "--net", "--", "ip")
        def ip(*a):
            return command("ip", *a)
        def other(*a):
            return command(*peerip, *a)
        for local, remote in ((ETH, ETH_PEER), (WIFI, WIFI_PEER)):
            ip("link", "add", local, "type", "veth", "peer", "name", remote)
            ip("link", "set", remote, "netns", str(peer.pid))
            ip("link", "set", local, "up")
            other("link", "set", remote, "up", "promisc", "on")
        ip("link", "set", "lo", "up")
        other("link", "set", "lo", "up")
        # Replies from PEER arrive on Wi-Fi for direct, while the
        # unmarked reverse route to PEER intentionally points at IPIP.
        for dev in ("all", WIFI):
            Path(f"/proc/sys/net/ipv4/conf/{dev}/rp_filter").write_text("0\n")
        for address, dev in (("198.18.10.2/24", ETH), ("198.18.40.2/24", WIFI)):
            ip("addr", "add", address, "dev", dev)
        ip("addr", "add", DIRECT + "/32", "dev", WIFI, "noprefixroute")
        ip("route", "add", GATEWAY + "/32", "dev", WIFI, "scope", "link", "src", "198.18.40.2")
        for address, dev in (("198.18.10.1/24", ETH_PEER), (GATEWAY + "/24", WIFI_PEER),
                             ("198.18.40.1/24", WIFI_PEER), ("198.18.41.1/24", WIFI_PEER),
                             ("198.18.42.1/24", WIFI_PEER), (PEER + "/32", "lo")):
            other("addr", "add", address, "dev", dev)
        ip("-6", "addr", "add", "2001:db8:11::2/64", "dev", ETH, "nodad")
        other("-6", "addr", "add", V6 + "/64", "dev", ETH_PEER, "nodad")
        ip("tunnel", "add", VPN, "mode", "ipip", "local", "198.18.10.2", "remote", "198.18.10.1", "dev", ETH)
        other("tunnel", "add", VPN_PEER, "mode", "ipip", "local", "198.18.10.1", "remote", "198.18.10.2", "dev", ETH_PEER)
        ip("addr", "add", "198.18.20.2/30", "dev", VPN)
        other("addr", "add", "198.18.20.1/30", "dev", VPN_PEER)
        ip("link", "set", VPN, "up")
        other("link", "set", VPN_PEER, "up")
        ip("route", "add", PEER + "/32", "dev", VPN, "src", "198.18.20.2")
        # A distinct wrong next hop on the same L2, observable by peer
        # promiscuous capture, is deliberately not the peer's own MAC.
        ip("neigh", "replace", WRONG, "lladdr", "02:00:00:00:00:73", "nud", "permanent", "dev", WIFI)
        peer_mac = json.loads(other("-j", "link", "show", "dev", WIFI_PEER))[0]["address"]
        client_mac = json.loads(ip("-j", "link", "show", "dev", WIFI))[0]["address"]
        (work / "net-ready").touch()
        wait_for(lambda: (work / "server-ready").exists(), "independent packet and socket listeners")
        config = work / "config.toml"
        with config.open("w", encoding="utf-8") as f:
            f.write(f'[protected]\naccount = "{account}"\n')
            f.write(f'[protected.direct]\nversion = 1\ninterface = "{WIFI}"\n')
            f.write(f'gateway = "{GATEWAY}"\ndedicated_source = "{DIRECT}"\n')
            for name in ("direct", "ambient", "source-conflict", "repeat-first", "repeat-second"):
                policy = "direct" if name == "direct" or name.startswith("repeat-") else "host"
                f.write(f'\n[protected.apps.{name}]\npolicy = "{policy}"\n')
                f.write(f'argv = ["/usr/bin/python3", "{script}", "--app", "{work}", "{name}"]\n')
        # A separate address is not dedicated if an ordinary route prefers it.
        conflict = "198.18.11.99/32"
        ip("route", "add", conflict, "dev", WIFI, "src", DIRECT)
        try:
            refusal = command(BIN, "--config", str(config), ok=False)
            if "ordinary route preferred source" not in refusal:
                raise RuntimeError("expected ordinary preferred-source refusal, got: " + refusal)
        finally:
            ip("route", "del", conflict, "dev", WIFI, "src", DIRECT)
        ip("rule", "add", "priority", "110", "fwmark", "0x21000000/0xbf000000", "lookup", "main")
        try:
            refusal = command(BIN, "--config", str(config), ok=False)
            if "conflicting IPv4 policy rule" not in refusal:
                raise RuntimeError("expected mark/RPDB collision refusal, got: " + refusal)
        finally:
            ip("rule", "del", "priority", "110", "fwmark", "0x21000000/0xbf000000", "lookup", "main")
        # Known foreign NAT conflict is refused at real daemon startup.
        command("nft", "-f", "-", text=f"""
            table ip smoke_foreign {{
                chain post {{
                    type nat hook postrouting priority srcnat; policy accept;
                    ip daddr {PEER} snat to {DIRECT}
                }}
            }}
        """)
        try:
            refusal = command(BIN, "--config", str(config), ok=False)
            if "foreign nft/NAT table" not in refusal:
                raise RuntimeError("expected foreign NAT refusal, got: " + refusal)
        finally:
            command("nft", "delete", "table", "ip", "smoke_foreign")
        # Later policy rules the daemon admits: a suppress-prefixlength lookup
        # of main, an inverted-mark lookup, and a plain lookup of unowned
        # custom tables. Their target tables hold only ordinary routes.
        ip("rule", "add", "priority", "200", "suppress_prefixlength", "0", "lookup", "main")
        ip("route", "add", "198.18.41.1/32", "dev", WIFI, "src", "198.18.40.2", "table", "300")
        ip("route", "add", "198.18.42.1/32", "dev", WIFI, "src", "198.18.40.2", "table", "400")
        ip("rule", "add", "priority", "210", "not", "fwmark", "0x50000000/0xff000000", "lookup", "300")
        ip("rule", "add", "priority", "220", "lookup", "400")
        def expect_rule_refusal(add, delete, needle):
            add()
            try:
                refusal = command(BIN, "--config", str(config), ok=False)
                if needle not in refusal:
                    raise RuntimeError(f"expected {needle!r} refusal, got: " + refusal)
            finally:
                delete()
        # Owned table: a later rule may not target the direct table.
        expect_rule_refusal(
            lambda: ip("rule", "add", "priority", "240", "lookup", "23001"),
            lambda: ip("rule", "del", "priority", "240"),
            "reserved table collision")
        # Owned mark: an inverted mark may not reuse Byway's reserved mark.
        expect_rule_refusal(
            lambda: ip("rule", "add", "priority", "240", "not", "fwmark", "0x21000000/0xbf000000", "lookup", "300"),
            lambda: ip("rule", "del", "priority", "240"),
            "reserved mark collision")
        # Early: a rule before the owned lookup range is unsupported.
        expect_rule_refusal(
            lambda: ip("rule", "add", "priority", "100", "lookup", "300"),
            lambda: ip("rule", "del", "priority", "100"),
            "unsupported IPv4 policy rule at priority 100")
        # Unknown: a positive (non-inverted) mark selector is unsupported.
        expect_rule_refusal(
            lambda: ip("rule", "add", "priority", "240", "fwmark", "0x10000000/0x10000000", "lookup", "300"),
            lambda: ip("rule", "del", "priority", "240"),
            "mark selector")
        # Dedicated source inside an otherwise admitted target table.
        ip("route", "add", "198.18.43.1/32", "dev", WIFI, "src", DIRECT, "table", "300")
        try:
            refusal = command(BIN, "--config", str(config), ok=False)
            if "dedicated source in admitted table 300" not in refusal:
                raise RuntimeError("expected dedicated-source-in-target refusal, got: " + refusal)
        finally:
            ip("route", "del", "198.18.43.1/32", "dev", WIFI, "src", DIRECT, "table", "300")
        ordinary_proc = subprocess.Popen(["runuser", "-u", account, "--", sys.executable, str(script), "--ordinary", str(work)])
        wait_for(lambda: any(v["event"] == "prebound" for v in seen(work / "user" / "ordinary")),
                 "ordinary source-bound socket before daemon and conntrack")
        refusal = command(BIN, "--config", str(config), ok=False)
        if "pre-existing local socket bound to dedicated source" not in refusal:
            raise RuntimeError("expected pre-existing source ownership refusal, got: " + refusal)
        stop_owned(ordinary_proc)
        ordinary_proc = None
        (work / "user" / "ordinary").unlink()
        with (work / "daemon.log").open("w") as log:
            daemon = subprocess.Popen([BIN, "--config", str(config)], stdout=log, stderr=log)
        def ready():
            if daemon.poll() is not None:
                raise RuntimeError(f"candidate daemon exited ({daemon.returncode}) before readiness")
            return "personal daemon ready" in (work / "daemon.log").read_text()
        wait_for(ready, "normal candidate daemon startup")
        def launch(key):
            output = command("runuser", "-u", account, "--", BIN, "--detach", key)
            emit(work / "cli", key=key, output=output)
        def proof(key, tag, expect=True):
            return wait_for(lambda: any(v["event"] == "probe" and v["tag"] == tag and v["answer"] == expect
                                        for v in seen(work / "user" / key)), tag)
        def wire(tag, event, **exact):
            return wait_for(lambda: next((v for v in seen(work / "wire") if v["event"] == event and
                                           v.get("tag") == tag and all(v.get(k) == val for k, val in exact.items())), None),
                            f"independent wire evidence: {tag} {event}")
        def ordinary_round(after=0):
            def later():
                if ordinary_proc.poll() is not None:
                    raise RuntimeError(f"ordinary comparison stopped ({ordinary_proc.returncode})")
                for v in seen(work / "user" / "ordinary"):
                    m = re.fullmatch(r"ordinary-(\d+)-v6", v.get("tag", ""))
                    if m and v["answer"] and int(m[1]) > after:
                        return int(m[1])
            serial = wait_for(later, "continuous ordinary VPN and IPv6 replies")
            tag = f"ordinary-{serial}-vpn"
            inner = wire(tag, "datagram", device=VPN_PEER, source="198.18.20.2")
            wire(tag, "ipip", device=ETH_PEER, source="198.18.10.2", dest="198.18.10.1",
                 inner_source="198.18.20.2", inner_dest=PEER, port=inner["port"])
            wire(f"ordinary-{serial}-v6", "datagram6", device=ETH_PEER, source="2001:db8:11::2")
            return serial
        def current_round():
            return max((int(v["tag"].split("-")[1]) for v in seen(work / "user" / "ordinary")
                        if v.get("tag", "").startswith("ordinary-")), default=0)
        launch("direct")
        for label in ("direct-tcp", "direct-udp", "direct-connected", "mapped"):
            proof("direct", label)
        proof("direct", "direct-v6", False)
        proof("direct", "direct-gateway-destination", False)
        ordinary_proc = subprocess.Popen(["runuser", "-u", account, "--", sys.executable, str(script), "--ordinary", str(work)])
        prebound = wait_for(lambda: next((v for v in seen(work / "user" / "ordinary") if v["event"] == "prebound"), None),
                            "ambient explicit bind after guard")
        (work / "ordinary-start").touch()
        ordinary_round()
        direct_group = next(v["group"] for v in seen(work / "user" / "direct") if v["event"] == "placement")
        for key in ("repeat-first", "repeat-second"):
            launch(key)
            proof(key, key)
            wait_for(lambda: any(v["event"] == "finished" for v in seen(work / "user" / key)), key + " finished")
            group = next(v["group"] for v in seen(work / "user" / key) if v["event"] == "placement")
            if group != direct_group:
                raise RuntimeError("repeat launch changed the exact direct-policy group")
            wire(key, "datagram", device=WIFI_PEER, source=DIRECT, mac=peer_mac)
        (work / "attempt-bound").touch()
        wait_for(lambda: any(v["event"] == "prebound-attempt" for v in seen(work / "user" / "ordinary")),
                 "pre-existing socket outbound attempt after guard")
        # Publish atomically; both the ordinary socket and peer read this.
        (work / "inject-tmp").write_text(str(prebound["port"]))
        (work / "inject-tmp").rename(work / "inject-bound")
        wire(None, "injected", device=WIFI_PEER, mac=client_mac, port=prebound["port"])
        (work / "check-bound").touch()
        wait_for(lambda: any(v["event"] == "prebound-clean" for v in seen(work / "user" / "ordinary")),
                 "independently injected reply must not reach pre-existing socket")
        ordinary_round(current_round())
        direct_snapshot = seen(work / "wire")
        launch("ambient")
        for label in ("ambient-tcp", "ambient-vpn", "ambient-wifi", "ambient-v6",
                      "ambient-custom-mark", "ambient-custom-plain"):
            proof("ambient", label)
        launch("source-conflict")
        proof("source-conflict", "source-conflict", False)
        for label in ("direct-tcp", "ambient-tcp"):
            direct = label == "direct-tcp"
            src = DIRECT if direct else "198.18.20.2"
            accepted = wire(label, "tcp", source=src, socket=PEER)
            kwargs = {"mac": peer_mac} if direct else {}
            wire(None, "syn", source=src, device=WIFI_PEER if direct else VPN_PEER, port=accepted["port"], **kwargs)
            snapshot = direct_snapshot if direct else seen(work / "wire")[len(direct_snapshot):]
            first = next((v for v in snapshot if v["event"] == "syn" and v["port"] == accepted["port"]), None)
            if first is None or first["source"] != src or first["device"] != (WIFI_PEER if direct else VPN_PEER):
                raise RuntimeError(f"first observed SYN used an unexpected path: {first}")
        for label, source, dev in (
            ("direct-udp", DIRECT, WIFI_PEER), ("direct-connected", DIRECT, WIFI_PEER),
            ("mapped", DIRECT, WIFI_PEER), ("ambient-vpn", "198.18.20.2", VPN_PEER),
            ("ambient-wifi", "198.18.40.2", WIFI_PEER),
        ):
            pkt = wire(label, "datagram", source=source, device=dev, **({"mac": peer_mac} if source == DIRECT else {}))
            reply = wire(label, "udp", source=source, port=pkt["port"])
            if source == DIRECT and reply["port"] == prebound["port"]:
                raise RuntimeError("direct UDP selected a port already held by the ambient socket")
            if any(v["event"] == "datagram" and v.get("tag") == label and
                   (v["source"] != source or v["device"] != dev) for v in seen(work / "wire")):
                raise RuntimeError(f"wrong path also observed for {label}")
        wire("ambient-v6", "udp", source="2001:db8:11::2", socket=V6)
        wire("ambient-v6", "datagram6", device=ETH_PEER, source="2001:db8:11::2")
        wire("ambient-vpn", "ipip", device=ETH_PEER, source="198.18.10.2", dest="198.18.10.1",
             inner_source="198.18.20.2", inner_dest=PEER)
        # The custom destinations reach the peer only through the admitted
        # inverted-mark and plain custom tables, proving the later lookups
        # carried ordinary traffic on the wire.
        for label, dest in (("ambient-custom-mark", "198.18.41.1"), ("ambient-custom-plain", "198.18.42.1")):
            wire(label, "datagram", device=WIFI_PEER, source="198.18.40.2")
            wire(label, "udp", source="198.18.40.2", socket=dest)
        daemon.send_signal(signal.SIGKILL)
        daemon.wait(timeout=5)
        command("nft", "list", "table", "ip", "byway_personal_direct_v1")
        command("nft", "list", "table", "ip6", "byway_personal_direct_v1")
        (work / "after-death").touch()
        proof("direct", "after-death")
        proof("direct", "after-death-fresh", False)
        wire("after-death", "datagram", source=DIRECT, device=WIFI_PEER, mac=peer_mac)
        ordinary_round(current_round())
        # The dedicated source is a /32; only the real gateway has an
        # ordinary link route. Force this test-only alternate next hop
        # onto the same segment rather than testing kernel install refusal.
        ip("route", "replace", "default", "via", WRONG, "dev", WIFI, "onlink",
           "src", DIRECT, "table", "23001", "proto", "240")
        alternate = json.loads(ip("-j", "route", "show", "table", "23001", "default"))
        if len(alternate) != 1 or alternate[0].get("gateway") != WRONG or alternate[0].get("dev") != WIFI:
            raise RuntimeError("wrong-gateway fault did not replace the exact marked route")
        (work / "wrong-gateway").touch()
        proof("direct", "wrong-gateway", False)
        proof("direct", "wrong-gateway-fresh", False)
        ordinary_round(current_round())
        ip("route", "del", "default", "table", "23001")
        (work / "missing-route").touch()
        proof("direct", "missing-route", False)
        proof("direct", "missing-route-fresh", False)
        ordinary_round(current_round())
        ip("route", "replace", "default", "via", GATEWAY, "dev", WIFI,
           "src", DIRECT, "table", "23001", "proto", "240")
        ip("link", "set", WIFI, "down")
        (work / "link-down").touch()
        proof("direct", "link-down", False)
        proof("direct", "link-down-fresh", False)
        ordinary_round(current_round())
        forbidden = {"source-conflict", "prebound-out", "direct-v6", "direct-gateway-destination",
                     "after-death-fresh", "wrong-gateway", "wrong-gateway-fresh",
                     "missing-route", "missing-route-fresh", "link-down", "link-down-fresh"}
        if any(v.get("tag") in forbidden for v in seen(work / "wire")):
            raise RuntimeError("forbidden datagram reached the peer")
        print("disposable IPv4 direct v1 wire smoke passed; not live uplink evidence")
    except Exception:
        log = work / "daemon.log"
        if log.exists():
            print(f"candidate daemon log tail ({log}):\n{log.read_text(errors='replace')[-4096:]}", file=sys.stderr, flush=True)
        raise
    finally:
        if daemon is not None:
            stop_owned(daemon)
        if ordinary_proc is not None:
            stop_owned(ordinary_proc)
        stop_owned(peer)


def service_v3(work):
    """Independent peer namespace for the shared-IP (v3) topology: one uplink
    carries both bare direct traffic and IPIP-encapsulated ambient traffic."""
    isolated()
    (work / "peer-ns").touch()
    wait_for(lambda: (work / "net-ready").exists(), "peer interfaces")
    events = work / "wire"
    listeners = {}
    for family, addr in [(socket.AF_INET, PEER), (socket.AF_INET, SHARED_GATEWAY), (socket.AF_INET6, V6)]:
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            s = socket.socket(family, kind)
            s.bind((addr, PORT))
            if kind == socket.SOCK_STREAM:
                s.listen()
            listeners[s] = ("udp" if kind == socket.SOCK_DGRAM else "tcp", addr)
    for dev, raw in ((WIFI_PEER, True), (VPN_PEER, False)):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW if raw else socket.SOCK_DGRAM, socket.htons(3))
        s.bind((dev, 0))
        listeners[s] = ("frame", (dev, raw))
    (work / "server-ready").touch()
    while True:
        for s in select.select(listeners, [], [], 0.1)[0]:
            kind, where = listeners[s]
            if kind == "frame":
                packet, addr = s.recvfrom(65536)
                outgoing = addr[2] == socket.PACKET_OUTGOING
                dev, raw = where
                dmac = packet[:6].hex(":") if raw else None
                ip = packet[14:] if raw else packet
                if outgoing:
                    continue
                if len(ip) >= 48 and ip[0] >> 4 == 6 and ip[6] == 17:
                    sport, dport = struct.unpack_from("!HH", ip, 40)
                    if dport == PORT:
                        emit(events, event="datagram6", device=dev, source=socket.inet_ntop(socket.AF_INET6, ip[8:24]),
                             port=sport, mac=dmac, tag=ip[48:].decode("ascii", "replace"))
                    continue
                if len(ip) < 20 or ip[0] >> 4 != 4:
                    continue
                off = (ip[0] & 15) * 4
                if off < 20 or len(ip) < off + 8:
                    continue
                dest = socket.inet_ntoa(ip[16:20])
                src = socket.inet_ntoa(ip[12:16])
                if ip[9] == 4 and len(ip) >= off + 28:
                    inner = ip[off:]
                    ihl = (inner[0] & 15) * 4
                    if inner[0] >> 4 == 4 and ihl >= 20 and len(inner) >= ihl + 8 and inner[9] == 17:
                        sport, dport = struct.unpack_from("!HH", inner, ihl)
                        if dport == PORT:
                            emit(events, event="ipip", device=dev, source=src, dest=dest,
                                 inner_source=socket.inet_ntoa(inner[12:16]), inner_dest=socket.inet_ntoa(inner[16:20]),
                                 port=sport, tag=inner[ihl + 8:].decode("ascii", "replace"))
                    continue
                if dest not in (PEER, SHARED_GATEWAY):
                    continue
                sport, dport = struct.unpack_from("!HH", ip, off)
                if dport != PORT:
                    continue
                proto = ip[9]
                if proto == 6 and len(ip) > off + 13 and ip[off + 13] & 0x12 == 2:
                    emit(events, event="syn", device=dev, source=src, port=sport, mac=dmac)
                if proto == 17:
                    emit(events, event="datagram", device=dev, source=src, port=sport, mac=dmac,
                         tag=ip[off + 8:].decode("ascii", "replace"))
            elif kind == "udp":
                data, peer = s.recvfrom(1024)
                emit(events, event=kind, source=peer[0], port=peer[1], socket=where, tag=data.decode("ascii"))
                s.sendto(b"reply:" + data, peer)
            else:
                channel, peer = s.accept()
                with channel:
                    channel.settimeout(1)
                    data = channel.recv(128)
                    emit(events, event=kind, source=peer[0], port=peer[1], socket=where, tag=data.decode("ascii"))
                    channel.sendall(b"reply:" + data)


def service_v4(work):
    """Independent peer namespace for the best-effort shared-IP (v4) topology:
    the same single uplink carries bare direct and IPIP-encapsulated ambient
    traffic, plus two extra on-peer destinations proving an admitted
    foreign drop matches only its exact target."""
    isolated()
    (work / "peer-ns").touch()
    wait_for(lambda: (work / "net-ready").exists(), "peer interfaces")
    events = work / "wire"
    listeners = {}
    for family, addr in [(socket.AF_INET, PEER), (socket.AF_INET, SHARED_GATEWAY),
                         (socket.AF_INET, DROP_TARGET), (socket.AF_INET, CTRL_TARGET),
                         (socket.AF_INET6, V6)]:
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            s = socket.socket(family, kind)
            s.bind((addr, PORT))
            if kind == socket.SOCK_STREAM:
                s.listen()
            listeners[s] = ("udp" if kind == socket.SOCK_DGRAM else "tcp", addr)
    for dev, raw in ((WIFI_PEER, True), (VPN_PEER, False)):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW if raw else socket.SOCK_DGRAM, socket.htons(3))
        s.bind((dev, 0))
        listeners[s] = ("frame", (dev, raw))
    (work / "server-ready").touch()
    while True:
        for s in select.select(listeners, [], [], 0.1)[0]:
            kind, where = listeners[s]
            if kind == "frame":
                packet, addr = s.recvfrom(65536)
                outgoing = addr[2] == socket.PACKET_OUTGOING
                dev, raw = where
                dmac = packet[:6].hex(":") if raw else None
                ip = packet[14:] if raw else packet
                if outgoing:
                    continue
                if len(ip) >= 48 and ip[0] >> 4 == 6 and ip[6] == 17:
                    sport, dport = struct.unpack_from("!HH", ip, 40)
                    if dport == PORT:
                        emit(events, event="datagram6", device=dev, source=socket.inet_ntop(socket.AF_INET6, ip[8:24]),
                             port=sport, mac=dmac, tag=ip[48:].decode("ascii", "replace"))
                    continue
                if len(ip) < 20 or ip[0] >> 4 != 4:
                    continue
                off = (ip[0] & 15) * 4
                if off < 20 or len(ip) < off + 8:
                    continue
                dest = socket.inet_ntoa(ip[16:20])
                src = socket.inet_ntoa(ip[12:16])
                if ip[9] == 4 and len(ip) >= off + 28:
                    inner = ip[off:]
                    ihl = (inner[0] & 15) * 4
                    if inner[0] >> 4 == 4 and ihl >= 20 and len(inner) >= ihl + 8 and inner[9] == 17:
                        sport, dport = struct.unpack_from("!HH", inner, ihl)
                        if dport == PORT:
                            emit(events, event="ipip", device=dev, source=src, dest=dest,
                                 inner_source=socket.inet_ntoa(inner[12:16]), inner_dest=socket.inet_ntoa(inner[16:20]),
                                 port=sport, tag=inner[ihl + 8:].decode("ascii", "replace"))
                    continue
                if dest not in (PEER, SHARED_GATEWAY, DROP_TARGET, CTRL_TARGET):
                    continue
                sport, dport = struct.unpack_from("!HH", ip, off)
                if dport != PORT:
                    continue
                proto = ip[9]
                if proto == 6 and len(ip) > off + 13 and ip[off + 13] & 0x12 == 2:
                    emit(events, event="syn", device=dev, source=src, port=sport, mac=dmac)
                if proto == 17:
                    emit(events, event="datagram", device=dev, source=src, port=sport, mac=dmac,
                         tag=ip[off + 8:].decode("ascii", "replace"))
            elif kind == "udp":
                data, peer = s.recvfrom(1024)
                emit(events, event=kind, source=peer[0], port=peer[1], socket=where, tag=data.decode("ascii"))
                s.sendto(b"reply:" + data, peer)
            else:
                channel, peer = s.accept()
                with channel:
                    channel.settimeout(1)
                    data = channel.recv(128)
                    emit(events, event=kind, source=peer[0], port=peer[1], socket=where, tag=data.decode("ascii"))
                    channel.sendall(b"reply:" + data)


def native_firewall_rules():
    """VPN-like ingress and mark rules plus a separate applicable drop.

    The anti-spoof destination is not the shared IP and the save selector
    doesn't match Byway's marks. UDP restore also runs on direct replies.
    """
    return f"""table ip smoke_native {{
  chain pre {{
    type filter hook prerouting priority -400
    policy accept
    iifname != "{VPN}" ip daddr 198.51.100.7 fib saddr type != local counter drop
  }}
  chain restore {{
    type filter hook prerouting priority -150
    policy accept
    meta l4proto udp meta mark set ct mark
  }}
  chain post {{
    type filter hook postrouting priority -150
    policy accept
    meta l4proto udp meta mark 0x01000000 ct mark set meta mark
  }}
}}
table ip smoke_drop {{
  chain out {{
    type filter hook output priority -100
    policy accept
    ip daddr {DROP_TARGET} udp dport {PORT} counter drop
  }}
}}
"""


def native_listed():
    tables = command("nft", "list", "tables")
    if "smoke_native" not in tables or "smoke_drop" not in tables:
        raise RuntimeError(f"foreign native tables not listed: {tables}")
    native = command("nft", "list", "table", "ip", "smoke_native")
    if "198.51.100.7" not in native or "0x01000000" not in native:
        raise RuntimeError("native nonmatching ingress or ct-mark save/restore rule not listed")
    drop = command("nft", "list", "table", "ip", "smoke_drop")
    if DROP_TARGET not in drop or "counter" not in drop or "drop" not in drop:
        raise RuntimeError("foreign drop rule not listed")
    return True


def install_legacy():
    command("iptables-legacy", "-t", "filter", "-A", "FORWARD", "-s", "198.51.100.0/24", "-j", "ACCEPT")
    command("iptables-legacy", "-t", "nat", "-A", "POSTROUTING", "-s", "198.51.100.0/24", "-j", "MASQUERADE")
    command("ip6tables-legacy", "-t", "filter", "-A", "OUTPUT", "-d", "2001:db8:ffff::1", "-j", "ACCEPT")
    names4 = Path("/proc/net/ip_tables_names").read_text().strip().split()
    names6 = Path("/proc/net/ip6_tables_names").read_text().strip().split()
    if "filter" not in names4 or "filter" not in names6:
        raise RuntimeError(f"legacy xtables tables not materialized: ip={names4} ip6={names6}")
    if "198.51.100.0/24" not in command("iptables-legacy", "-t", "filter", "-S"):
        raise RuntimeError("legacy IPv4 rule not listed after install")
    if "198.51.100.0/24 -j MASQUERADE" not in command("iptables-legacy", "-t", "nat", "-S"):
        raise RuntimeError("legacy source-scoped masquerade not listed after install")
    if "2001:db8:ffff::1" not in command("ip6tables-legacy", "-t", "filter", "-S"):
        raise RuntimeError("legacy IPv6 rule not listed after install")


def socket_xfrm_probe():
    """Keep an unrelated socket-local outbound block live during v4."""
    if os.uname().machine != "x86_64" or struct.calcsize("P") != 8:
        raise RuntimeError("socket XFRM fixture requires the native Linux x86-64 ABI")
    # linux/xfrm.h: xfrm_userpolicy_info, with a wildcard IPv4 selector,
    # unlimited byte/packet lifetimes, dir OUT and action BLOCK.
    policy = bytearray(168)
    struct.pack_into("=H", policy, 40, socket.AF_INET)
    struct.pack_into("=4Q", policy, 56, *([2**64 - 1] * 4))
    struct.pack_into("=BB", policy, 160, 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.IPPROTO_IP, 17, policy)  # linux/in.h IP_XFRM_POLICY
        rows = command("ip", "-4", "xfrm", "policy", "list")
        if not re.search(r"^\s*socket out .*action block\b", rows, re.MULTILINE):
            raise RuntimeError("socket-local XFRM block not visible in policy dump")
        try:
            sock.sendto(b"socket-xfrm-block", (PEER, PORT))
        except OSError as err:
            if err.errno not in (errno.EACCES, errno.EPERM):
                raise
        else:
            raise RuntimeError("socket-local XFRM block did not deny its socket")
        return sock
    except BaseException:
        sock.close()
        raise


def driver_v3(account):
    isolated()
    if [v["ifname"] for v in json.loads(command("ip", "-j", "link", "show"))] != ["lo"]:
        raise RuntimeError("nonempty synthetic topology")
    for p in ("/run/byway-personal", "/sys/fs/cgroup/byway-personal"):
        if os.path.lexists(p):
            raise RuntimeError(f"refusing to adopt {p}")
    uid = int(command("id", "-u", account))
    gid = int(command("id", "-g", account))
    if uid == 0 or gid == 0 or not re.fullmatch("[a-zA-Z0-9_.-]+", account):
        raise RuntimeError("a configured nonroot account is required")
    work = Path(tempfile.mkdtemp(prefix="byway-direct-fixture-", dir="/run"))
    print(f"retaining diagnostic evidence and intentionally persistent fixture residue: {work}", flush=True)
    work.chmod(0o755)
    (work / "user").mkdir(mode=0o700)
    os.chown(work / "user", uid, gid)
    script = work / "fixture.py"
    shutil.copyfile(__file__, script)
    script.chmod(0o644)
    daemon = ambient_proc = None
    peer = subprocess.Popen(["unshare", "--net", "--", sys.executable, str(script), "--peer", str(work)])
    try:
        wait_for(lambda: (work / "peer-ns").exists(), "independent peer namespace")
        peerip = ("nsenter", "--target", str(peer.pid), "--net", "--", "ip")
        def ip(*a):
            return command("ip", *a)
        def other(*a):
            return command(*peerip, *a)
        ip("link", "add", WIFI, "type", "veth", "peer", "name", WIFI_PEER)
        ip("link", "set", WIFI_PEER, "netns", str(peer.pid))
        ip("link", "set", WIFI, "up")
        other("link", "set", WIFI_PEER, "up", "promisc", "on")
        ip("link", "set", "lo", "up")
        other("link", "set", "lo", "up")
        for dev in ("all", WIFI):
            Path(f"/proc/sys/net/ipv4/conf/{dev}/rp_filter").write_text("0\n")
        ip("addr", "add", SHARED + "/24", "dev", WIFI)
        other("addr", "add", SHARED_GATEWAY + "/24", "dev", WIFI_PEER)
        other("addr", "add", PEER + "/32", "dev", "lo")
        ip("-6", "addr", "add", V6_LOCAL + "/64", "dev", WIFI, "nodad")
        other("-6", "addr", "add", V6 + "/64", "dev", WIFI_PEER, "nodad")
        ip("tunnel", "add", VPN, "mode", "ipip", "local", SHARED, "remote", SHARED_GATEWAY, "dev", WIFI)
        other("tunnel", "add", VPN_PEER, "mode", "ipip", "local", SHARED_GATEWAY, "remote", SHARED, "dev", WIFI_PEER)
        ip("addr", "add", VPN_LOCAL + "/30", "dev", VPN)
        other("addr", "add", VPN_REMOTE + "/30", "dev", VPN_PEER)
        ip("link", "set", VPN, "up")
        other("link", "set", VPN_PEER, "up")
        # Ambient default through the tunnel; the uplink default exists only so
        # discovery can pin the on-link gateway (higher metric).
        ip("route", "add", "default", "dev", VPN)
        ip("route", "add", "default", "via", SHARED_GATEWAY, "dev", WIFI, "metric", "200")
        # Reproduce desktop policy where the unbound gateway lookup selects
        # the tunnel. The tunnel's outer route is bound to the physical link.
        ip("route", "add", SHARED_GATEWAY + "/32", "dev", VPN)
        ambient_gateway, = json.loads(ip("-j", "-4", "route", "get", SHARED_GATEWAY))
        uplink_gateway, = json.loads(ip("-j", "-4", "route", "get", SHARED_GATEWAY, "oif", WIFI))
        if (ambient_gateway.get("dev") != VPN or uplink_gateway.get("dev") != WIFI
                or uplink_gateway.get("gateway") or uplink_gateway.get("prefsrc") != SHARED):
            raise RuntimeError("expected gateway lookup to require the uplink constraint")
        ip("neigh", "replace", SHARED_WRONG, "lladdr", "02:00:00:00:00:73", "nud", "permanent", "dev", WIFI)
        peer_mac = json.loads(other("-j", "link", "show", "dev", WIFI_PEER))[0]["address"]
        client_mac = json.loads(ip("-j", "link", "show", "dev", WIFI))[0]["address"]
        (work / "net-ready").touch()
        wait_for(lambda: (work / "server-ready").exists(), "independent packet and socket listeners")
        config = work / "config.toml"
        with config.open("w", encoding="utf-8") as f:
            f.write(f'[protected]\naccount = "{account}"\n')
            f.write(f'[protected.direct]\nversion = 3\ninterface = "{WIFI}"\n')
            for name in ("direct", "ambient"):
                policy = "direct" if name == "direct" else "host"
                f.write(f'\n[protected.apps.{name}]\npolicy = "{policy}"\n')
                f.write(f'argv = ["/usr/bin/python3", "{script}", "--shared-app", "{work}", "{name}"]\n')
        # Foreign NAT is refused at real daemon startup, shared-IP included.
        command("nft", "-f", "-", text=f"""
            table ip smoke_foreign {{
                chain post {{
                    type nat hook postrouting priority srcnat; policy accept;
                    ip daddr {PEER} snat to {SHARED}
                }}
            }}
        """)
        try:
            refusal = command(BIN, "--config", str(config), ok=False)
            if "foreign nft/NAT table" not in refusal:
                raise RuntimeError("expected foreign NAT refusal, got: " + refusal)
        finally:
            command("nft", "delete", "table", "ip", "smoke_foreign")
        # Pre-existing ambient socket and conntrack on the shared IP must not
        # veto startup and must keep working throughout.
        ambient_proc = subprocess.Popen(["runuser", "-u", account, "--", sys.executable, str(script), "--shared-ambient", str(work)])
        wait_for(lambda: any(v["event"] == "prebound" for v in seen(work / "user" / "shared-ambient")),
                 "shared-IP ambient socket before daemon")
        (work / "shared-ambient-start").touch()
        wait_for(lambda: any(v["event"] == "probe" and v["tag"] == "shared-ambient-1" and v["answer"]
                             for v in seen(work / "user" / "shared-ambient")),
                 "shared-IP ambient socket replies before daemon")
        with (work / "daemon.log").open("w") as log:
            daemon = subprocess.Popen([BIN, "--config", str(config)], stdout=log, stderr=log)
        def ready():
            if daemon.poll() is not None:
                raise RuntimeError(f"candidate daemon exited ({daemon.returncode}) before readiness")
            return "personal daemon ready" in (work / "daemon.log").read_text()
        wait_for(ready, "normal candidate daemon startup")
        def launch(key):
            output = command("runuser", "-u", account, "--", BIN, "--detach", key)
            emit(work / "cli", key=key, output=output)
        def proof(key, tag, expect=True):
            return wait_for(lambda: any(v["event"] == "probe" and v["tag"] == tag and v["answer"] == expect
                                        for v in seen(work / "user" / key)), tag)
        def wire(tag, event, **exact):
            return wait_for(lambda: next((v for v in seen(work / "wire") if v["event"] == event and
                                           v.get("tag") == tag and all(v.get(k) == val for k, val in exact.items())), None),
                            f"independent wire evidence: {tag} {event}")
        def ambient_round(after=0):
            def later():
                if ambient_proc.poll() is not None:
                    raise RuntimeError(f"shared ambient comparison stopped ({ambient_proc.returncode})")
                for v in seen(work / "user" / "shared-ambient"):
                    m = re.fullmatch(r"shared-ambient-(\d+)", v.get("tag", ""))
                    if m and v["answer"] and int(m[1]) > after:
                        return int(m[1])
            serial = wait_for(later, "continuous shared-IP ambient replies")
            # The shared-IP ambient socket is explicitly bound to SHARED, so its
            # inner source is SHARED and its outer IPIP source is SHARED.
            wire(f"shared-ambient-{serial}", "ipip", device=WIFI_PEER, source=SHARED, dest=SHARED_GATEWAY,
                 inner_source=SHARED, inner_dest=PEER)
            return serial
        def current_round():
            return max((int(v["tag"].split("-")[2]) for v in seen(work / "user" / "shared-ambient")
                        if v.get("tag", "").startswith("shared-ambient-") and v["answer"]), default=0)
        launch("direct")
        for label in ("direct-tcp", "direct-udp", "direct-connected", "mapped"):
            proof("direct", label)
        proof("direct", "direct-v6", False)
        proof("direct", "direct-gateway-destination", False)
        ambient_round(0)
        launch("ambient")
        for label in ("ambient-tcp", "ambient-vpn", "ambient-v6"):
            proof("ambient", label)
        # Bare direct traffic and encapsulated ordinary traffic share the same
        # local IP and the same physical uplink.
        for label in ("direct-tcp", "ambient-tcp"):
            direct = label == "direct-tcp"
            src = SHARED if direct else VPN_LOCAL
            accepted = wire(label, "tcp", source=src, socket=PEER)
            if direct:
                wire(None, "syn", source=src, device=WIFI_PEER, port=accepted["port"], mac=peer_mac)
            else:
                wire(None, "syn", source=src, device=VPN_PEER, port=accepted["port"])
        for label, source, dev in (
            ("direct-udp", SHARED, WIFI_PEER), ("direct-connected", SHARED, WIFI_PEER),
            ("mapped", SHARED, WIFI_PEER), ("ambient-vpn", VPN_LOCAL, VPN_PEER),
        ):
            pkt = wire(label, "datagram", source=source, device=dev, **({"mac": peer_mac} if source == SHARED else {}))
            reply = wire(label, "udp", source=source, port=pkt["port"])
            if source == SHARED and any(v["event"] == "datagram" and v.get("tag") == label and
                                        (v["source"] != source or v["device"] != dev) for v in seen(work / "wire")):
                raise RuntimeError(f"wrong path also observed for {label}")
        # Ordinary encapsulation: outer IPIP on the uplink uses SHARED, inner
        # uses the tunnel address.
        wire("ambient-vpn", "ipip", device=WIFI_PEER, source=SHARED, dest=SHARED_GATEWAY,
             inner_source=VPN_LOCAL, inner_dest=PEER)
        wire("ambient-v6", "udp", source=V6_LOCAL, socket=V6)
        wire("ambient-v6", "datagram6", device=WIFI_PEER, source=V6_LOCAL)
        daemon.send_signal(signal.SIGKILL)
        daemon.wait(timeout=5)
        command("nft", "list", "table", "ip", "byway_personal_direct_v1")
        command("nft", "list", "table", "ip6", "byway_personal_direct_v1")
        (work / "after-death").touch()
        proof("direct", "after-death")
        proof("direct", "after-death-fresh", False)
        wire("after-death", "datagram", source=SHARED, device=WIFI_PEER, mac=peer_mac)
        ambient_round(current_round())
        # Route-only faults must leave the ordinary path operational.
        ip("route", "replace", "default", "via", SHARED_WRONG, "dev", WIFI, "onlink",
           "src", SHARED, "table", "23001", "proto", "240")
        alternate = json.loads(ip("-j", "route", "show", "table", "23001", "default"))
        if len(alternate) != 1 or alternate[0].get("gateway") != SHARED_WRONG or alternate[0].get("dev") != WIFI:
            raise RuntimeError("wrong-gateway fault did not replace the exact marked route")
        (work / "wrong-gateway").touch()
        proof("direct", "wrong-gateway", False)
        proof("direct", "wrong-gateway-fresh", False)
        ambient_round(current_round())
        ip("route", "del", "default", "table", "23001")
        (work / "missing-route").touch()
        proof("direct", "missing-route", False)
        proof("direct", "missing-route-fresh", False)
        ambient_round(current_round())
        ip("route", "replace", "default", "via", SHARED_GATEWAY, "dev", WIFI,
           "src", SHARED, "table", "23001", "proto", "240")
        ip("link", "set", WIFI, "down")
        (work / "link-down").touch()
        proof("direct", "link-down", False)
        proof("direct", "link-down-fresh", False)
        # Physical shared-link loss also removes the ambient path: no continuity
        # claim here, unlike the route-only faults above.
        forbidden = {"direct-v6", "direct-gateway-destination",
                     "after-death-fresh", "wrong-gateway", "wrong-gateway-fresh",
                     "missing-route", "missing-route-fresh", "link-down", "link-down-fresh"}
        if any(v.get("tag") in forbidden for v in seen(work / "wire")):
            raise RuntimeError("forbidden datagram reached the peer")
        print("disposable IPv4 direct v3 shared-IP wire smoke passed; not live uplink evidence")
    except Exception:
        log = work / "daemon.log"
        if log.exists():
            print(f"candidate daemon log tail ({log}):\n{log.read_text(errors='replace')[-4096:]}", file=sys.stderr, flush=True)
        raise
    finally:
        if daemon is not None:
            stop_owned(daemon)
        if ambient_proc is not None:
            stop_owned(ambient_proc)
        stop_owned(peer)


def driver_v4(account):
    isolated()
    if [v["ifname"] for v in json.loads(command("ip", "-j", "link", "show"))] != ["lo"]:
        raise RuntimeError("nonempty synthetic topology")
    for p in ("/run/byway-personal", "/sys/fs/cgroup/byway-personal"):
        if os.path.lexists(p):
            raise RuntimeError(f"refusing to adopt {p}")
    uid = int(command("id", "-u", account))
    gid = int(command("id", "-g", account))
    if uid == 0 or gid == 0 or not re.fullmatch("[a-zA-Z0-9_.-]+", account):
        raise RuntimeError("a configured nonroot account is required")
    work = Path(tempfile.mkdtemp(prefix="byway-direct-fixture-", dir="/run"))
    print(f"retaining diagnostic evidence and intentionally persistent fixture residue: {work}", flush=True)
    work.chmod(0o755)
    (work / "user").mkdir(mode=0o700)
    os.chown(work / "user", uid, gid)
    script = work / "fixture.py"
    shutil.copyfile(__file__, script)
    script.chmod(0o644)
    daemon = ambient_proc = xfrm_sock = None
    peer = subprocess.Popen(["unshare", "--net", "--", sys.executable, str(script), "--peer", str(work)])
    try:
        wait_for(lambda: (work / "peer-ns").exists(), "independent peer namespace")
        peerip = ("nsenter", "--target", str(peer.pid), "--net", "--", "ip")
        def ip(*a):
            return command("ip", *a)
        def other(*a):
            return command(*peerip, *a)
        ip("link", "add", WIFI, "type", "veth", "peer", "name", WIFI_PEER)
        ip("link", "set", WIFI_PEER, "netns", str(peer.pid))
        ip("link", "set", WIFI, "up")
        other("link", "set", WIFI_PEER, "up", "promisc", "on")
        ip("link", "set", "lo", "up")
        other("link", "set", "lo", "up")
        for dev in ("all", WIFI):
            Path(f"/proc/sys/net/ipv4/conf/{dev}/rp_filter").write_text("0\n")
        ip("addr", "add", SHARED + "/24", "dev", WIFI)
        other("addr", "add", SHARED_GATEWAY + "/24", "dev", WIFI_PEER)
        other("addr", "add", PEER + "/32", "dev", "lo")
        # Extra on-peer destinations: the admitted foreign drop matches
        # only the drop target; the control target shares the identical path.
        other("addr", "add", DROP_TARGET + "/32", "dev", "lo")
        other("addr", "add", CTRL_TARGET + "/32", "dev", "lo")
        ip("-6", "addr", "add", V6_LOCAL + "/64", "dev", WIFI, "nodad")
        other("-6", "addr", "add", V6 + "/64", "dev", WIFI_PEER, "nodad")
        ip("tunnel", "add", VPN, "mode", "ipip", "local", SHARED, "remote", SHARED_GATEWAY, "dev", WIFI)
        other("tunnel", "add", VPN_PEER, "mode", "ipip", "local", SHARED_GATEWAY, "remote", SHARED, "dev", WIFI_PEER)
        ip("addr", "add", VPN_LOCAL + "/30", "dev", VPN)
        other("addr", "add", VPN_REMOTE + "/30", "dev", VPN_PEER)
        ip("link", "set", VPN, "up")
        other("link", "set", VPN_PEER, "up")
        ip("route", "add", "default", "dev", VPN)
        ip("route", "add", "default", "via", SHARED_GATEWAY, "dev", WIFI, "metric", "200")
        ip("route", "add", SHARED_GATEWAY + "/32", "dev", VPN)
        ambient_gateway, = json.loads(ip("-j", "-4", "route", "get", SHARED_GATEWAY))
        uplink_gateway, = json.loads(ip("-j", "-4", "route", "get", SHARED_GATEWAY, "oif", WIFI))
        if (ambient_gateway.get("dev") != VPN or uplink_gateway.get("dev") != WIFI
                or uplink_gateway.get("gateway") or uplink_gateway.get("prefsrc") != SHARED):
            raise RuntimeError("expected gateway lookup to require the uplink constraint")
        ip("neigh", "replace", SHARED_WRONG, "lladdr", "02:00:00:00:00:73", "nud", "permanent", "dev", WIFI)
        peer_mac = json.loads(other("-j", "link", "show", "dev", WIFI_PEER))[0]["address"]
        client_mac = json.loads(ip("-j", "link", "show", "dev", WIFI))[0]["address"]
        (work / "net-ready").touch()
        wait_for(lambda: (work / "server-ready").exists(), "independent packet and socket listeners")

        def write_config(path, version):
            with path.open("w", encoding="utf-8") as f:
                f.write(f'[protected]\naccount = "{account}"\n')
                f.write(f'[protected.direct]\nversion = {version}\ninterface = "{WIFI}"\n')
                for name in ("direct", "ambient", "direct-quick", "drop-probe"):
                    policy = "host" if name == "ambient" else "direct"
                    f.write(f'\n[protected.apps.{name}]\npolicy = "{policy}"\n')
                    f.write(f'argv = ["/usr/bin/python3", "{script}", "--shared-app", "{work}", "{name}"]\n')

        config = work / "config.toml"
        v3_config = work / "config-v3.toml"
        write_config(config, 4)
        write_config(v3_config, 3)

        # v3 strictness is unchanged: native-only and legacy-only both refuse.
        command("nft", "-f", "-", text=native_firewall_rules())
        native_listed()
        refusal = command(BIN, "--config", str(v3_config), ok=False)
        if "foreign nft/NAT table" not in refusal:
            raise RuntimeError("expected v3 native refusal, got: " + refusal)
        for table in ("smoke_native", "smoke_drop"):
            command("nft", "delete", "table", "ip", table)
        install_legacy()
        refusal = command(BIN, "--config", str(v3_config), ok=False)
        if "foreign legacy netfilter table" not in refusal:
            raise RuntimeError("expected v3 legacy refusal, got: " + refusal)

        # Best-effort (v4) admits both unrelated legacy and native state.
        command("nft", "-f", "-", text=native_firewall_rules())
        native_listed()

        # An unowned table reusing the reserved direct name is refused in any
        # family (inet here), even though v4 admits every other foreign table.
        command("nft", "add", "table", "inet", "byway_personal_direct_v1")
        try:
            refusal = command(BIN, "--config", str(config), ok=False)
            if "unowned reserved direct table" not in refusal:
                raise RuntimeError("expected v4 reserved-name refusal, got: " + refusal)
        finally:
            command("nft", "delete", "table", "inet", "byway_personal_direct_v1")

        # A global policy still refuses admission, even in v4.
        selector = ("src", SHARED + "/32", "dst", PEER + "/32", "dir", "out")
        command("ip", "xfrm", "policy", "add", *selector, "action", "block")
        try:
            refusal = command(BIN, "--config", str(config), ok=False)
            if "refuses global or unrecognized IPv4 XFRM policy" not in refusal:
                raise RuntimeError("expected v4 global XFRM refusal, got: " + refusal)
        finally:
            command("ip", "xfrm", "policy", "delete", *selector)
        xfrm_sock = socket_xfrm_probe()

        # Pre-existing ambient socket and conntrack on the shared IP must not
        # veto startup and must keep working throughout.
        ambient_proc = subprocess.Popen(["runuser", "-u", account, "--", sys.executable, str(script), "--shared-ambient", str(work)])
        wait_for(lambda: any(v["event"] == "prebound" for v in seen(work / "user" / "shared-ambient")),
                 "shared-IP ambient socket before daemon")
        (work / "shared-ambient-start").touch()
        wait_for(lambda: any(v["event"] == "probe" and v["tag"] == "shared-ambient-1" and v["answer"]
                             for v in seen(work / "user" / "shared-ambient")),
                 "shared-IP ambient socket replies before daemon")
        with (work / "daemon.log").open("w") as log:
            daemon = subprocess.Popen([BIN, "--config", str(config)], stdout=log, stderr=log)
        def ready():
            if daemon.poll() is not None:
                raise RuntimeError(f"candidate daemon exited ({daemon.returncode}) before readiness")
            return "personal daemon ready" in (work / "daemon.log").read_text()
        wait_for(ready, "best-effort shared-IP candidate daemon startup")
        def launch(key, foreground=False, warn=False):
            argv = ["runuser", "-u", account, "--", BIN]
            if not foreground:
                argv.append("--detach")
            argv.append(key)
            result = subprocess.run(argv, capture_output=True, text=True, timeout=8)
            if result.returncode:
                raise RuntimeError(f"launch {key}: {result.returncode}: {result.stdout} {result.stderr}")
            style = "foreground" if foreground else "detach"
            if (result.stderr.splitlines().count(V4_NOTICE) != int(warn)
                    or V4_NOTICE in result.stdout):
                raise RuntimeError(f"incorrect stderr warning on {style} launch of {key}")
            emit(work / "cli", key=key, style=style, stdout=result.stdout, stderr=result.stderr)
        def proof(key, tag, expect=True):
            return wait_for(lambda: any(v["event"] == "probe" and v["tag"] == tag and v["answer"] == expect
                                        for v in seen(work / "user" / key)), tag)
        def wire(tag, event, **exact):
            return wait_for(lambda: next((v for v in seen(work / "wire") if v["event"] == event and
                                           v.get("tag") == tag and all(v.get(k) == val for k, val in exact.items())), None),
                            f"independent wire evidence: {tag} {event}")
        def ambient_round(after=0):
            def later():
                if ambient_proc.poll() is not None:
                    raise RuntimeError(f"shared ambient comparison stopped ({ambient_proc.returncode})")
                for v in seen(work / "user" / "shared-ambient"):
                    m = re.fullmatch(r"shared-ambient-(\d+)", v.get("tag", ""))
                    if m and v["answer"] and int(m[1]) > after:
                        return int(m[1])
            serial = wait_for(later, "continuous shared-IP ambient replies")
            wire(f"shared-ambient-{serial}", "ipip", device=WIFI_PEER, source=SHARED, dest=SHARED_GATEWAY,
                 inner_source=SHARED, inner_dest=PEER)
            return serial
        def current_round():
            return max((int(v["tag"].split("-")[2]) for v in seen(work / "user" / "shared-ambient")
                        if v.get("tag", "").startswith("shared-ambient-") and v["answer"]), default=0)
        def drop_counter():
            m = re.search(r"counter packets (\d+)", command("nft", "list", "table", "ip", "smoke_drop"))
            return int(m.group(1)) if m else 0

        # Both launch styles warn on the launcher's stderr before release:
        # foreground via a short direct-policy payload, detach via the main
        # direct app below.
        launch("direct-quick", foreground=True, warn=True)
        proof("direct-quick", "direct-quick")
        wire("direct-quick", "datagram", source=SHARED, device=WIFI_PEER, mac=peer_mac)

        # The admitted foreign drop still applies: matching counter, no wire,
        # and the identical-path control target (and ambient) unaffected.
        before_drop = drop_counter()
        launch("drop-probe", warn=True)
        proof("drop-probe", "drop-target", False)
        proof("drop-probe", "ctrl-target")
        wait_for(lambda: drop_counter() > before_drop, "admitted foreign drop counter incremented")
        if any(v.get("tag") == "drop-target" or v.get("socket") == DROP_TARGET
               or (v.get("event") == "ipip" and v.get("inner_dest") == DROP_TARGET)
               for v in seen(work / "wire")):
            raise RuntimeError("admitted foreign drop target reached the peer")
        wire("ctrl-target", "udp", source=SHARED, socket=CTRL_TARGET)
        wire("ctrl-target", "datagram", source=SHARED, device=WIFI_PEER, mac=peer_mac)
        ambient_round(0)

        launch("direct", warn=True)
        for label in ("direct-tcp", "direct-udp", "direct-connected", "mapped"):
            proof("direct", label)
        proof("direct", "direct-v6", False)
        proof("direct", "direct-gateway-destination", False)
        ambient_round(0)
        launch("ambient")
        for label in ("ambient-tcp", "ambient-vpn", "ambient-v6"):
            proof("ambient", label)
        # Bare direct traffic and encapsulated ordinary traffic share the same
        # local IP and the same physical uplink.
        for label in ("direct-tcp", "ambient-tcp"):
            direct = label == "direct-tcp"
            src = SHARED if direct else VPN_LOCAL
            accepted = wire(label, "tcp", source=src, socket=PEER)
            if direct:
                wire(None, "syn", source=src, device=WIFI_PEER, port=accepted["port"], mac=peer_mac)
            else:
                wire(None, "syn", source=src, device=VPN_PEER, port=accepted["port"])
        for label, source, dev in (
            ("direct-udp", SHARED, WIFI_PEER), ("direct-connected", SHARED, WIFI_PEER),
            ("mapped", SHARED, WIFI_PEER), ("ambient-vpn", VPN_LOCAL, VPN_PEER),
        ):
            pkt = wire(label, "datagram", source=source, device=dev, **({"mac": peer_mac} if source == SHARED else {}))
            reply = wire(label, "udp", source=source, port=pkt["port"])
            if source == SHARED and any(v["event"] == "datagram" and v.get("tag") == label and
                                        (v["source"] != source or v["device"] != dev) for v in seen(work / "wire")):
                raise RuntimeError(f"wrong path also observed for {label}")
        wire("ambient-vpn", "ipip", device=WIFI_PEER, source=SHARED, dest=SHARED_GATEWAY,
             inner_source=VPN_LOCAL, inner_dest=PEER)
        wire("ambient-v6", "udp", source=V6_LOCAL, socket=V6)
        wire("ambient-v6", "datagram6", device=WIFI_PEER, source=V6_LOCAL)
        daemon.send_signal(signal.SIGKILL)
        daemon.wait(timeout=5)
        command("nft", "list", "table", "ip", "byway_personal_direct_v1")
        command("nft", "list", "table", "ip6", "byway_personal_direct_v1")
        (work / "after-death").touch()
        proof("direct", "after-death")
        proof("direct", "after-death-fresh", False)
        wire("after-death", "datagram", source=SHARED, device=WIFI_PEER, mac=peer_mac)
        ambient_round(current_round())
        # Route-only faults must leave the ordinary path operational.
        ip("route", "replace", "default", "via", SHARED_WRONG, "dev", WIFI, "onlink",
           "src", SHARED, "table", "23001", "proto", "240")
        alternate = json.loads(ip("-j", "route", "show", "table", "23001", "default"))
        if len(alternate) != 1 or alternate[0].get("gateway") != SHARED_WRONG or alternate[0].get("dev") != WIFI:
            raise RuntimeError("wrong-gateway fault did not replace the exact marked route")
        (work / "wrong-gateway").touch()
        proof("direct", "wrong-gateway", False)
        proof("direct", "wrong-gateway-fresh", False)
        ambient_round(current_round())
        ip("route", "del", "default", "table", "23001")
        (work / "missing-route").touch()
        proof("direct", "missing-route", False)
        proof("direct", "missing-route-fresh", False)
        ambient_round(current_round())
        ip("route", "replace", "default", "via", SHARED_GATEWAY, "dev", WIFI,
           "src", SHARED, "table", "23001", "proto", "240")
        ip("link", "set", WIFI, "down")
        (work / "link-down").touch()
        proof("direct", "link-down", False)
        proof("direct", "link-down-fresh", False)
        forbidden = {"direct-v6", "direct-gateway-destination",
                     "after-death-fresh", "wrong-gateway", "wrong-gateway-fresh",
                     "missing-route", "missing-route-fresh", "link-down", "link-down-fresh"}
        if any(v.get("tag") in forbidden for v in seen(work / "wire")):
            raise RuntimeError("forbidden datagram reached the peer")
        print("disposable IPv4 direct v4 best-effort shared-IP wire smoke passed; not live uplink evidence")
    except Exception:
        log = work / "daemon.log"
        if log.exists():
            print(f"candidate daemon log tail ({log}):\n{log.read_text(errors='replace')[-4096:]}", file=sys.stderr, flush=True)
        raise
    finally:
        if daemon is not None:
            stop_owned(daemon)
        if ambient_proc is not None:
            stop_owned(ambient_proc)
        if xfrm_sock is not None:
            xfrm_sock.close()
        stop_owned(peer)


def main():
    args = sys.argv[1:]
    # The normal daemon runs the copied fixture as a nonroot payload. This
    # role can only open client sockets and write its own evidence.
    if len(args) == 3 and args[0] in ("--app", "--shared-app"):
        workload(Path(args[1]), args[2], shared=args[0] == "--shared-app")
        return 0
    if len(args) == 2 and args[0] == "--ordinary":
        ordinary(Path(args[1]))
        return 0
    if len(args) == 2 and args[0] == "--shared-ambient":
        shared_ambient(Path(args[1]))
        return 0
    if os.environ.get("BYWAY_PERSONAL_DISPOSABLE") != "1" or os.getuid() != 0:
        raise RuntimeError("fixture smoke is restricted to an authorized disposable guest")
    if len(args) == 2 and args[0] == "--peer":
        (service_v4 if VERSION == "4" else service_v3 if VERSION == "3" else service)(Path(args[1]))
    elif len(args) == 2 and args[0] == "--driver":
        (driver_v4 if VERSION == "4" else driver_v3 if VERSION == "3" else driver)(args[1])
    elif len(args) == 1:
        if not os.path.isabs(BIN) or not os.access(BIN, os.X_OK):
            raise RuntimeError("set BYWAY_SMOKE_BIN to the absolute path of the normal Byway artifact")
        digest = hashlib.sha256()
        with open(BIN, "rb") as artifact:
            for block in iter(lambda: artifact.read(1024 * 1024), b""):
                digest.update(block)
        print(f"Byway artifact {BIN}, SHA256 {digest.hexdigest()}", flush=True)
        required = ["ip", "nft", "nsenter", "unshare", "runuser"]
        if VERSION == "4":
            required += ["iptables-legacy", "ip6tables-legacy"]
        for tool in required:
            if not shutil.which(tool):
                raise RuntimeError(f"fixture requires existing {tool}")
        return subprocess.run(["unshare", "--net", "--", sys.executable, os.path.abspath(__file__), "--driver", args[0]],
                              timeout=100).returncode
    else:
        raise RuntimeError("usage: BYWAY_PERSONAL_DISPOSABLE=1 BYWAY_SMOKE_BIN=/absolute/byway python3 scripts/personal-direct-fixture-smoke.py ACCOUNT")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
        print(f"fixture failed or unproved: {err}", file=sys.stderr)
        sys.exit(1)
