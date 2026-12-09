"""Narrow offline HTTP peer and first-SYN witness for two fixed launches."""
import runpy
import socket
import sys
import time
from pathlib import Path

REQUEST = (b"GET /byway-v8 HTTP/1.1\r\nHost: 192.0.2.99:39666\r\n"
           b"User-Agent: byway-v8\r\nAccept: */*\r\n\r\n")
BODY = b"byway-v8 offline fixture\n"
RESPONSE = (b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
            + str(len(BODY)).encode("ascii") + b"\r\n\r\n" + BODY)
DST, PORT = "192.0.2.99", 39666
CASES = (("ordinary", "hostpolp", "198.51.100.2"),
         ("shortcut", "directp", "203.0.113.2"))


def read_request(conn):
    end = time.monotonic() + 1
    got = b""
    while got != REQUEST:
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise ValueError("v8 request deadline")
        conn.settimeout(remaining)
        part = conn.recv(len(REQUEST) + 1 - len(got))
        got += part
        if not part or not REQUEST.startswith(got):
            raise ValueError("unexpected fixed v8 HTTP request")
    # A Python socket with a positive timeout still does a readiness wait
    # before recv(), even with MSG_DONTWAIT. Curl leaves the write side open
    # while awaiting the response, so the peek itself must be nonblocking.
    conn.setblocking(False)
    try:
        extra = conn.recv(1, socket.MSG_PEEK)
    except BlockingIOError:
        return
    if extra:
        raise ValueError("extra data after fixed v8 HTTP request")


def peer(done, initial_syn):
    end = time.monotonic() + 77
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)) as capture, \
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        capture.settimeout(.05)
        listener.bind((DST, PORT))
        listener.listen(1)
        listener.settimeout(1)
        count, quiet = 0, None
        print("DUALSTACK event=peer_ready", flush=True)
        while time.monotonic() < end:
            try:
                packet, addr = capture.recvfrom(65535)
            except TimeoutError:
                if done.is_file():
                    if count != len(CASES):
                        raise ValueError("v8 missing HTTP observations")
                    quiet = quiet or time.monotonic()
                    if time.monotonic() - quiet > .25:
                        print("V8 event=peer_done count=2", flush=True)
                        return
                continue
            if addr[0] not in ("hostpolp", "directp") or addr[2] == socket.PACKET_OUTGOING:
                continue
            syn = initial_syn(packet)
            if syn is None or syn[4] != PORT:
                continue
            family, src, dst, sport, _, _ = syn
            if count >= len(CASES):
                raise ValueError("extra v8 ingress")
            case, dev, source = CASES[count]
            if (family, src, dst, addr[0]) != (socket.AF_INET, source, DST, dev):
                raise ValueError("wrong v8 SYN tuple or device")
            conn, remote = listener.accept()
            with conn:
                if remote != (src, sport) or conn.getsockname() != (DST, PORT):
                    raise ValueError("v8 request socket differs from first SYN")
                read_request(conn)
                print(f"V8 event=http case={case} device={dev} source={src} sport={sport} "
                      f"destination={DST}:{PORT} request=exact", flush=True)
                ack = done.with_name("curl-" + case)
                until = time.monotonic() + 3
                while not ack.is_file():
                    if time.monotonic() >= until:
                        raise ValueError("v8 exact curl audit missing")
                    time.sleep(.01)
                conn.settimeout(1)
                conn.sendall(RESPONSE)
                print(f"V8 event=response case={case} status=200", flush=True)
            count += 1
    raise ValueError("v8 peer deadline")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "launch-v8-peer":
        sys.exit("fixed guest v8 observer only")
    peer(Path(sys.argv[2]), runpy.run_path("/mnt/tcp.py")["initial_syn"])
