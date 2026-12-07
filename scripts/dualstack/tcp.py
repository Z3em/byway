"""Fixed fresh-connect fixture. No client bind, mark writes, or retries."""
import os
import re
import runpy
import socket
import struct
import sys
import time
from contextlib import redirect_stdout

V4, V6 = socket.AF_INET, socket.AF_INET6
B = 0x10000
FIRST = 39200
REPLY = b"byway-tcp-v1:ok"
RUNTIME_IDS = range(1, 31)
RUNTIME_PORT = 39400
EPOCHS = {
    "tcp4": {"partial": (True, False)},
    "tcp6": {"partial": (False, True)},
    "tcp0": {"neither": (False, False), "restore6": (False, True),
             "restore4": (True, True), "withdraw6": (True, False)},
    "tcp-host": {"control": (False, False)},
    "tcp-unmanaged": {"control": (False, False)},
}
DEST = {
    V4: ("192.0.2.99", "192.0.2.100", "198.51.100.1"),
    V6: ("2001:db8:99::1", "2001:db8:99::2", "2001:db8:20::1"),
}
SOURCE = {
    V4: ("198.51.100.2", "203.0.113.2"),
    V6: ("2001:db8:20::2", "2001:db8:10::2"),
}


def matrix():
    port = FIRST
    for epoch, stages in EPOCHS.items():
        for stage, (v4, v6) in stages.items():
            for kind in ("native4", "mapped", "native6"):
                wire = V6 if kind == "native6" else V4
                family = V4 if kind == "native4" else V6
                for scope, dst in zip(("hit", "miss", "onlink"), DEST[wire]):
                    direct = scope == "hit" and (v6 if wire == V6 else v4)
                    token = f"byway-tcp-v1:{epoch}:{stage}:{kind}:{scope}".encode("ascii")
                    yield (epoch, stage, port, family, B if family == V6 and v6 else 0,
                           "::ffff:" + dst if kind == "mapped" else dst, token,
                           wire, "directp" if direct else "hostpolp", SOURCE[wire][direct], dst)
                    port += 1


def read_message(sock, want, until=None):
    # TCP is a byte stream; require the entire bounded message and EOF,
    # not a particular segmentation.
    data = b""
    while len(data) <= len(want):
        if until is not None:
            sock.settimeout(max(0.001, until - time.monotonic()))
        part = sock.recv(len(want) + 1 - len(data)) if len(data) < len(want) else sock.recv(1)
        if not part:
            break
        data += part
    if data != want:
        sys.exit(f"TCP message mismatch: {data!r} != {want!r}")


def sender(epoch, uid, gid, pid, group):
    if epoch == "runtime":
        return runtime_sender(uid, gid, pid, group)
    expected = {"tcp-host": "host", "tcp-unmanaged": "control"}.get(epoch, "direct")
    if epoch not in EPOCHS and epoch != "tcp-wrong":
        sys.exit("invalid TCP epoch")
    if not re.fullmatch(r"/byway-dualstack\.[a-zA-Z0-9]{8}/(?:direct|host|control)", group):
        sys.exit("DUALSTACK TCP invalid group")
    expected_group = group.rsplit("/", 1)[0] + "/" + expected
    verify = runpy.run_path("/mnt/identity.py")["verify_identity"]

    def identity():
        with redirect_stdout(sys.stderr):
            verify(epoch, int(uid), int(gid), int(pid), expected_group)
        if group != expected_group or epoch == "tcp-wrong":
            sys.exit("DUALSTACK TCP reason=pre_socket_checks")

    identity()
    print("READY", flush=True)
    for stage in EPOCHS[epoch]:
        if sys.stdin.readline() != stage + "\n":
            sys.exit("invalid TCP stage")
        identity()
        for e, s, port, family, mark, address, token, *_ in matrix():
            if (e, s) != (epoch, stage):
                continue
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(1.5)
                actual = sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)
                if actual != mark:
                    sys.exit(f"TCP pre-connect mark {token!r}: {actual:#x} expected {mark:#x}")
                print(f"DUALSTACK TCP event=pre_connect pid={pid} port={port} "
                      f"family={family.name} mark={actual:#x}", file=sys.stderr, flush=True)
                sock.connect((address, port))
                sock.sendall(token)
                sock.shutdown(socket.SHUT_WR)
                read_message(sock, REPLY)
        print(stage, flush=True)


def initial_syn(packet):
    """Decode fixed fixture IPv4/IPv6 traffic, not a general packet parser."""
    if len(packet) >= 20 and packet[0] >> 4 == 4 and packet[9] == socket.IPPROTO_TCP:
        family, offset = V4, (packet[0] & 15) * 4
        if offset < 20 or int.from_bytes(packet[6:8], "big") & 0x3fff:
            return None
        src, dst = packet[12:16], packet[16:20]
    elif len(packet) >= 40 and packet[0] >> 4 == 6 and packet[6] == socket.IPPROTO_TCP:
        family, offset = V6, 40
        src, dst = packet[8:24], packet[24:40]
    else:
        return None
    if len(packet) < offset + 20 or packet[offset + 13] & 0x17 != 0x02:
        return None
    sport, dport, seq = struct.unpack_from("!HHI", packet, offset)
    return family, socket.inet_ntop(family, src), socket.inet_ntop(family, dst), sport, dport, seq


def runtime_target(i):
    family = V4 if i % 2 else V6
    return family, DEST[family][0], RUNTIME_PORT + i, f"byway-runtime:{i}".encode("ascii")


def runtime_sender(uid, gid, pid, group):
    if not re.fullmatch(r"/byway-dualstack\.[a-zA-Z0-9]{8}/direct", group):
        sys.exit("invalid runtime placement")
    verify = runpy.run_path("/mnt/identity.py")["verify_identity"]

    def identity():
        with redirect_stdout(sys.stderr):
            verify("runtime", int(uid), int(gid), int(pid), group)

    identity()
    print("READY", flush=True)
    for i in RUNTIME_IDS:
        command = sys.stdin.readline()
        if not command:
            return
        if command != f"attempt {i}\n":
            sys.exit("bad runtime attempt ID")
        identity()
        family, dst, port, token = runtime_target(i)
        try:
            # One deadline across connect, send and reply; no reconnect.
            until = time.monotonic() + 0.6
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(max(0.001, until - time.monotonic()))
                sock.connect((dst, port))
                sock.settimeout(max(0.001, until - time.monotonic()))
                sock.sendall(token)
                sock.shutdown(socket.SHUT_WR)
                sock.settimeout(max(0.001, until - time.monotonic()))
                read_message(sock, REPLY, until)
            result = "complete"
        except TimeoutError:
            result = "timeout"
        print(f"{i} {result}", flush=True)
    if sys.stdin.read(1):
        sys.exit("runtime permits exceeded fixed budget")


def runtime_peer(done):
    from contextlib import ExitStack
    targets, syns, accepted = {}, {}, set()
    deadline = time.monotonic() + 21
    quiet = None
    with ExitStack() as stack:
        capture = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)))
        capture.settimeout(0.03)
        for i in RUNTIME_IDS:
            family, dst, port, token = runtime_target(i)
            listener = stack.enter_context(socket.socket(family, socket.SOCK_STREAM))
            if family == V6:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            listener.bind((dst, port))
            listener.listen(1)
            listener.settimeout(0.12)
            targets[port] = (i, family, dst, token, listener)
        print("DUALSTACK event=peer_ready", flush=True)
        while time.monotonic() < deadline:
            if os.path.isfile(done):
                if quiet is None:
                    quiet = time.monotonic() + 0.25
                elif time.monotonic() >= quiet:
                    print(f"DUALSTACK event=runtime_peer_done pid={os.getpid()}", flush=True)
                    return
            try:
                packet, addr = capture.recvfrom(65535)
            except TimeoutError:
                continue
            if addr[0] not in ("directp", "hostpolp") or addr[2] == socket.PACKET_OUTGOING:
                continue
            syn = initial_syn(packet)
            if syn is None:
                continue
            family, src, dst, sport, port, seq = syn
            if port not in targets:
                sys.exit("unexpected SYN outside fixed runtime attempts")
            i, expected, target, token, listener = targets[port]
            direct = addr[0] == "directp"
            if family != expected or dst != target or src != SOURCE[family][direct]:
                sys.exit("runtime SYN tuple not from either fixture path")
            identity = (family, src, dst, sport, seq, addr[0])
            if i not in syns:
                syns[i] = identity
                print(f"DUALSTACK event=runtime_syn id={i} family={4 if family == V4 else 6} "
                      f"dev={addr[0]} source={src} time={time.monotonic_ns()}", flush=True)
            elif syns[i] != identity:
                sys.exit("second distinct SYN identity for runtime attempt")
            if i in accepted:
                continue
            try:
                conn, remote = listener.accept()
            except TimeoutError:
                continue  # retain SYN evidence even without a completion
            with conn:
                conn.settimeout(0.15)
                if remote[:2] != (src, sport) or conn.getsockname()[:2] != (dst, port):
                    sys.exit("runtime accepted tuple differs from SYN")
                try:
                    read_message(conn, token)
                    conn.sendall(REPLY)
                except (TimeoutError, ConnectionResetError, BrokenPipeError):
                    continue
            accepted.add(i)
            print(f"DUALSTACK event=runtime_peer_complete id={i}", flush=True)
    sys.exit("runtime observer deadline")


def peer(done):
    from contextlib import ExitStack
    pending = {}
    seen = {}
    retransmits = 0
    deadline = time.monotonic() + 21
    quiet = None
    with ExitStack() as stack:
        # SOCK_DGRAM on AF_PACKET strips Ethernet. Only incoming initial SYNs
        # on the two peer links are evidence; SYN/ACKs are not.
        capture = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM,
                                                    socket.htons(3)))  # ETH_P_ALL
        capture.settimeout(0.05)
        for _, _, port, _, _, _, token, wire, dev, src, dst in matrix():
            listener = stack.enter_context(socket.socket(wire, socket.SOCK_STREAM))
            if wire == V6:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            listener.bind((dst, port))
            listener.listen(1)
            listener.settimeout(1.5)
            pending[port] = ((wire, dev, src, dst), token, listener)
        if len(pending) != 72:
            sys.exit("invalid TCP matrix size")
        print("DUALSTACK event=peer_ready", flush=True)
        while time.monotonic() < deadline:
            try:
                packet, addr = capture.recvfrom(65535)
            except TimeoutError:
                pass
            else:
                if addr[0] not in ("directp", "hostpolp") or addr[2] == socket.PACKET_OUTGOING:
                    continue
                syn = initial_syn(packet)
                if syn is None:
                    continue
                wire, src, dst, sport, port, seq = syn
                received = (wire, addr[0], src, dst)
                if port in seen and seen[port] == (received, sport, seq):
                    retransmits += 1
                    continue
                if port not in pending or received != pending[port][0]:
                    sys.exit(f"DUALSTACK TCP unexpected SYN port={port} ingress={received!r}")
                _, token, listener = pending.pop(port)
                seen[port] = (received, sport, seq)
                print(f"DUALSTACK TCP event=initial_syn family={wire.name} dev={addr[0]} "
                      f"src={src} sport={sport} dst={dst} port={port}", flush=True)
                conn, remote = listener.accept()
                with conn:
                    conn.settimeout(1.5)
                    if remote[:2] != (src, sport) or conn.getsockname()[:2] != (dst, port):
                        sys.exit("DUALSTACK TCP accepted tuple differs from initial SYN")
                    read_message(conn, token)
                    conn.sendall(REPLY)
                print(f"DUALSTACK TCP event=accepted token={token.decode()}", flush=True)
            if not pending and os.path.isfile(done):
                if quiet is None:
                    quiet = time.monotonic() + 0.5
                elif time.monotonic() >= quiet:
                    print(f"DUALSTACK TCP peer complete: {len(seen)} accepted; "
                          f"{retransmits} duplicate SYNs", flush=True)
                    return
    sys.exit(f"DUALSTACK TCP peer timed out; missing ports {sorted(pending)}")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "peer":
        peer(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "runtime-peer":
        runtime_peer(sys.argv[2])
    elif len(sys.argv) == 7 and sys.argv[1] == "send":
        sender(*sys.argv[2:])
    else:
        sys.exit("fixed TCP probe arguments required")
