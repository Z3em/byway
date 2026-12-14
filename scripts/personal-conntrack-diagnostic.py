#!/usr/bin/env python3
"""Disposable-only kernel diagnostic; NOT a Byway CLI or direct-policy test."""

import json
import os
import select
import shutil
import socket
import subprocess
import sys
import time


LOCAL = "198.18.0.1"
PEER = "198.18.0.2"
ORIGINAL = 42000
TRANSLATED = 42001
SCRIPT = os.path.abspath(__file__)


def emit(event, **details):
    print(json.dumps({"event": event, **details}), flush=True)


def different_netns():
    if os.readlink("/proc/self/ns/net") == os.readlink(f"/proc/{os.getppid()}/ns/net"):
        raise RuntimeError("refusing to run outside a fresh diagnostic network namespace")


def command(*args, text=None):
    return subprocess.run(args, input=text, text=True, capture_output=True, check=True, timeout=5).stdout


def peer_main():
    different_netns()
    emit("ready")
    s = None
    try:
        for line in sys.stdin:
            op, value = json.loads(line)
            if op == "bind":
                if s is not None:
                    s.close()
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(2)
                s.bind((PEER, value))
                emit("bound")
            elif op == "observe":
                body, address = s.recvfrom(1024)
                emit("wire", body=body.decode("ascii"), source=address)
            elif op == "reply":
                # The controller requests these only after both outbound
                # datagrams were recorded by this independent peer.
                body, address = value
                s.sendto(body.encode("ascii"), tuple(address))
                emit("sent")
            else:
                raise RuntimeError(f"unknown peer operation {op!r}")
    finally:
        if s is not None:
            s.close()


def peer_response(peer, expected):
    if not select.select([peer.stdout], [], [], 4)[0]:
        raise RuntimeError("peer control response timed out")
    line = peer.stdout.readline()
    if not line:
        raise RuntimeError("peer exited without evidence")
    result = json.loads(line)
    if result.get("event") != expected:
        raise RuntimeError(f"unexpected peer response: {result!r}")
    return result


def tell(peer, op, value, expected):
    peer.stdin.write(json.dumps([op, value]) + "\n")
    peer.stdin.flush()
    return peer_response(peer, expected)


def sender(label, destination):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((LOCAL, ORIGINAL))
        if label == "ambient":
            s.connect(destination)
        s.setblocking(False)
        return s
    except BaseException:
        s.close()
        raise


def trial(peer, labels, port):
    tell(peer, "bind", port, "bound")
    dest = (PEER, port)
    sockets, wire, receipts = {}, {}, []
    try:
        for label in labels:
            s = sockets[label] = sender(label, dest)
            if s.getsockname() != (LOCAL, ORIGINAL):
                raise RuntimeError("sockets did not use the same original source tuple")
            tag = f"{'A' if label == 'ambient' else 'P'}:{port}"
            # The first UDP packet is recorded at the peer before the
            # second socket is even opened. Both send the same original
            # tuple; only the foreign NAT rule sees the payload selector.
            if label == "ambient":
                s.send(tag.encode("ascii"))
            else:
                s.sendto(tag.encode("ascii"), dest)
            observed = tell(peer, "observe", None, "wire")
            if observed["body"] != tag:
                raise RuntimeError(f"wrong outbound tag: {observed}")
            wire[label] = observed["source"]
        reply_tags = [f"reply:{port}:{label}" for label in labels]
        for label, tag in zip(labels, reply_tags):
            tell(peer, "reply", [tag, wire[label]], "sent")
        reverse = {s: label for label, s in sockets.items()}
        deadline = time.monotonic() + 2
        while len(receipts) < len(reply_tags):
            ready, _, _ = select.select(reverse, [], [], max(0, deadline - time.monotonic()))
            if not ready:
                break
            for s in ready:
                body, addr = s.recvfrom(1024)
                receipts.append({"tag": body.decode("ascii"), "socket": reverse[s], "peer": addr})
        emit("trial", order=labels, original=[LOCAL, ORIGINAL, *dest], wire=wire, replies=receipts)
        if sorted(r["tag"] for r in receipts) != sorted(reply_tags) or any(
            r["peer"] != dest for r in receipts
        ):
            raise RuntimeError("reply evidence missing or ambiguous; result unproved")
        return wire, receipts
    finally:
        for s in sockets.values():
            s.close()


def collision_reproduced(ambient_first, plain_first):
    return (
        ambient_first == {"ambient": [LOCAL, TRANSLATED], "plain": [LOCAL, TRANSLATED]}
        and plain_first == {"ambient": [LOCAL, ORIGINAL], "plain": [LOCAL, ORIGINAL]}
    )


def controller():
    different_netns()
    if [link["ifname"] for link in json.loads(command("ip", "-j", "link", "show"))] != ["lo"]:
        raise RuntimeError("refusing to configure a namespace with existing interfaces")
    emit("scope", test="foreign IPv4 NAT collision diagnostic; no Byway execution, VPN, or policy evidence")
    with subprocess.Popen(
        ["unshare", "--net", "--", sys.executable, SCRIPT, "--peer"],
        text=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    ) as peer:
        try:
            peer_response(peer, "ready")
            command("ip", "link", "add", "diag-eth", "type", "veth", "peer", "name", "diag-peer")
            command("ip", "link", "set", "diag-peer", "netns", str(peer.pid))
            command("ip", "addr", "add", f"{LOCAL}/30", "dev", "diag-eth")
            command("ip", "link", "set", "diag-eth", "up")
            peer_ip = ("nsenter", "--target", str(peer.pid), "--net", "--", "ip")
            command(*peer_ip, "addr", "add", f"{PEER}/30", "dev", "diag-peer")
            command(*peer_ip, "link", "set", "diag-peer", "up")
            # Only ambient-tagged packets match this foreign SNAT rule.
            # The plaintext sender has no rule, mark, or routing override.
            command("nft", "-f", "-", text=f"""
                table ip diagnostic {{
                    chain foreign_snat {{
                        type nat hook postrouting priority srcnat; policy accept;
                        oifname "diag-eth" ip saddr {LOCAL} ip daddr {PEER} \
udp sport {ORIGINAL} udp dport 41000-41002 @th,64,8 0x41 snat to {LOCAL}:{TRANSLATED}
                    }}
                }}
            """)
            baseline, got = trial(peer, ["ambient"], 41000)
            if baseline["ambient"] != [LOCAL, TRANSLATED] or got[0]["socket"] != "ambient":
                raise RuntimeError("foreign SNAT control did not work; result unproved")
            ambient_first, _ = trial(peer, ["ambient", "plain"], 41001)
            plain_first, _ = trial(peer, ["plain", "ambient"], 41002)
            if collision_reproduced(ambient_first, plain_first):
                emit("reproduced", ambient_first="plain datagram reused foreign NAT",
                     plain_first="ambient datagram did not get its baseline NAT")
            else:
                raise RuntimeError("predicted collision not induced; result unproved")
        finally:
            peer.stdin.close()
            try:
                peer.wait(timeout=3)
            except subprocess.TimeoutExpired:
                peer.kill()
                peer.wait()
    # Both netns are test-owned and vanish on exit. No global conntrack flush
    # and no cleanup of preexisting network objects.


def main():
    if os.environ.get("BYWAY_PERSONAL_DISPOSABLE") != "1" or os.getuid() != 0:
        raise RuntimeError("run as root only in an authorized disposable guest")
    if sys.argv[1:] == ["--peer"]:
        peer_main()
    elif sys.argv[1:] == ["--controller"]:
        controller()
    elif not sys.argv[1:]:
        for tool in ("unshare", "nsenter", "ip", "nft"):
            if not shutil.which(tool):
                raise RuntimeError(f"offline diagnostic requires existing {tool}")
        return subprocess.run(
            ["unshare", "--net", "--", sys.executable, SCRIPT, "--controller"],
            timeout=50,
        ).returncode
    else:
        raise RuntimeError("the diagnostic takes no arguments")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
        emit("unproved", reason=str(err), stderr=getattr(err, "stderr", None))
        sys.exit(1)
