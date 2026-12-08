"""Independent first eligible packet witness for the two v7 executions."""
import os
import runpy
import socket
import sys
import time
from contextlib import ExitStack

v4 = runpy.run_path("/mnt/launch-v4-peer.py")
initial_syn, udp_tuple, read_message = (v4[k] for k in ("initial_syn", "udp_tuple", "read_message"))


def peer(done):
    states = {}
    quiet = None
    end = time.monotonic() + 77
    with ExitStack() as stack:
        capture = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM,
                                                    socket.htons(3)))
        capture.settimeout(.05)
        for tcp in (False, True):
            for kind in range(3):
                port = 39660 + tcp * 3 + kind
                v6 = kind == 2  # mapped IPv4 remains IPv4 on the wire
                family = socket.AF_INET6 if v6 else socket.AF_INET
                dst = "2001:db8:99::1" if v6 else "192.0.2.99"
                listener = stack.enter_context(socket.socket(
                    family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM))
                if v6:
                    listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                listener.bind((dst, port))
                listener.settimeout(1)
                if tcp:
                    listener.listen(1)
                states[port] = [tcp, family, dst, listener, 0]
        print("DUALSTACK event=peer_ready", flush=True)
        while time.monotonic() < end:
            try:
                packet, addr = capture.recvfrom(65535)
            except TimeoutError:
                if os.path.isfile(done):
                    if any(s[4] != 2 for s in states.values()):
                        sys.exit("v7 peer matrix incomplete")
                    quiet = quiet or time.monotonic()
                    if time.monotonic() - quiet > .25:
                        print("V7 event=peer_done count=12", flush=True)
                        return
                continue
            if addr[0] not in ("directp", "hostpolp") or addr[2] == socket.PACKET_OUTGOING:
                continue
            syn = initial_syn(packet)
            parsed = syn or udp_tuple(packet)
            if parsed is None:
                continue
            family, src, dst, sport, port, payload = parsed
            if port not in states:
                continue
            tcp, want_family, want_dst, listener, sample = states[port]
            if sample == 2:
                sys.exit(f"extra v7 ingress port={port}")
            dev = ("hostpolp", "directp")[sample]
            source = (("2001:db8:20::2", "2001:db8:10::2") if
                      want_family == socket.AF_INET6 else ("198.51.100.2", "203.0.113.2"))[sample]
            if (bool(syn), family, dst, addr[0], src) != (tcp, want_family, want_dst, dev, source):
                sys.exit(f"wrong v7 ingress port={port} device={addr[0]} source={src}")
            token = f"byway-v7:{port}".encode()
            if tcp:
                conn, remote = listener.accept()
                with conn:
                    conn.settimeout(1)
                    if remote[:2] != (src, sport) or conn.getsockname()[:2] != (dst, port):
                        sys.exit("v7 accepted TCP tuple differs from first SYN")
                    read_message(conn, token)
                    conn.sendall(b"A")
            else:
                data, remote = listener.recvfrom(64)
                if data != token or payload != token or remote[:2] != (src, sport):
                    sys.exit("v7 UDP socket tuple/payload differs from ingress")
                listener.sendto(b"A", remote)
            states[port][4] += 1
            case = ("ordinary", "shortcut")[sample]
            kind = ("native-v4", "mapped-v4", "native-v6")[(port-39660) % 3]
            print(f"V7 event=ingress case={case} transport={'tcp' if tcp else 'udp'} "
                  f"socket={kind} port={port} device={dev} source={src}", flush=True)
    sys.exit("v7 launch peer deadline expired")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "launch-v7-peer":
        sys.exit("fixed guest v7 observer only")
    peer(sys.argv[2])
