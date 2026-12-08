"""Independent initial TCP SYN and UDP ingress witness for the v4 guest phase."""
import os
import runpy
import socket
import struct
import sys
import time
from contextlib import ExitStack

tcp_helpers = runpy.run_path("/mnt/tcp.py")
initial_syn, read_message = tcp_helpers["initial_syn"], tcp_helpers["read_message"]


def udp_tuple(packet):
    if len(packet) >= 28 and packet[0] >> 4 == 4 and packet[9] == socket.IPPROTO_UDP:
        family, offset = socket.AF_INET, (packet[0] & 15) * 4
        if offset < 20 or int.from_bytes(packet[6:8], "big") & 0x3fff:
            return None
        src, dst = packet[12:16], packet[16:20]
    elif len(packet) >= 48 and packet[0] >> 4 == 6 and packet[6] == socket.IPPROTO_UDP:
        family, offset = socket.AF_INET6, 40
        src, dst = packet[8:24], packet[24:40]
    else:
        return None
    if len(packet) < offset + 8:
        return None
    sport, port, size = struct.unpack_from("!HHH", packet, offset)
    if size != len(packet) - offset:
        return None
    return (family, socket.inet_ntop(family, src), socket.inet_ntop(family, dst),
            sport, port, packet[offset + 8:])


def peer(done):
    pending = {}
    seen = {}
    quiet = None
    end = time.monotonic() + 21
    with ExitStack() as stack:
        capture = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM,
                                                    socket.htons(3)))
        capture.settimeout(.05)
        for epoch in range(5):
            direct = epoch in (1, 2, 4)
            for tcp in (False, True):
                for kind in range(3):
                    port = 39600 + epoch * 6 + tcp * 3 + kind
                    v6 = kind == 2       # mapped IPv4 is native IPv4 on the wire
                    family = socket.AF_INET6 if v6 else socket.AF_INET
                    dst = "2001:db8:99::1" if v6 else "192.0.2.99"
                    src = (("2001:db8:20::2", "2001:db8:10::2") if v6 else
                           ("198.51.100.2", "203.0.113.2"))[direct]
                    dev = "directp" if direct else "hostpolp"
                    listener = stack.enter_context(socket.socket(
                        family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM))
                    if v6:
                        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    listener.bind((dst, port))
                    listener.settimeout(1)
                    if tcp:
                        listener.listen(1)
                    pending[port] = ((tcp, family, dev, src, dst), listener,
                                     f"byway-v4:{port}".encode())
        print("DUALSTACK event=peer_ready", flush=True)
        while time.monotonic() < end:
            try:
                packet, addr = capture.recvfrom(65535)
            except TimeoutError:
                if not pending and os.path.isfile(done):
                    quiet = quiet or time.monotonic()
                    if time.monotonic() - quiet > .25:
                        print(f"V4 event=peer_done count={sum(seen.values())}", flush=True)
                        return
                continue
            if addr[0] not in ("directp", "hostpolp") or addr[2] == socket.PACKET_OUTGOING:
                continue
            tcp = initial_syn(packet)
            parsed = tcp or udp_tuple(packet)
            if parsed is None:
                continue
            family, src, dst, sport, port, payload = parsed
            if not 39600 <= port < 39630:
                continue
            if port not in pending:
                sys.exit(f"duplicate v4 launch ingress: {port}")
            want, listener, token = pending[port]
            if (bool(tcp), family, addr[0], src, dst) != want:
                sys.exit(f"unexpected v4 launch ingress: {port} {addr[0]} {src} {dst}")
            if tcp:
                conn, remote = listener.accept()
                with conn:
                    conn.settimeout(1)
                    if remote[:2] != (src, sport) or conn.getsockname()[:2] != (dst, port):
                        sys.exit("TCP accepted tuple differs from first SYN")
                    read_message(conn, token)
                    conn.sendall(b"A")
            else:
                data, remote = listener.recvfrom(64)
                if data != token or payload != token or remote[:2] != (src, sport):
                    sys.exit("UDP socket tuple or payload differs from ingress")
                listener.sendto(b"A", remote)
            sample = seen.get(port, 0) + 1
            seen[port] = sample
            # The host probe also executes once with its post-commit reply
            # withheld; all other fixed probe/port combinations run once.
            if sample == (2 if 39618 <= port <= 39623 else 1):
                del pending[port]
            print(f"V4 event=ingress port={port} sample={sample} device={addr[0]} source={src}", flush=True)
    sys.exit(f"v4 launch peer missing ports: {sorted(pending)}")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "launch-v4-peer":
        sys.exit("fixed guest v4 observer only")
    peer(sys.argv[2])
