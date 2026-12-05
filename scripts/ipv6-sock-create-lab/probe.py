import selectors
import socket
import sys

PORT = 18443
TARGET = "2001:db8:99::1"
OTHER = "2001:db8:99::2"
ONLINK = "2001:db8:20::1"
LINKLOCAL = "fe80::1"
V4 = "192.0.2.99"
MARK = 0x10000
EXACT = 0xCA6C
UNRELATED = 0x20


def endpoint(family, addr, dev=None):
    if family == socket.AF_INET:
        return (addr, PORT)
    return (addr, PORT, 0, socket.if_nametoindex(dev) if dev else 0)


def server():
    mux = selectors.DefaultSelector()
    for dev, endpoints in (
        ("directp", (TARGET, OTHER, V4)),
        ("vpnp", (TARGET, OTHER, V4, ONLINK, LINKLOCAL)),
    ):
        for addr in endpoints:
            family = socket.AF_INET if addr == V4 else socket.AF_INET6
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                sock = socket.socket(family, kind)
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode() + b"\0")
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(endpoint(family, addr, dev if addr == LINKLOCAL else None))
                if kind == socket.SOCK_STREAM:
                    sock.listen()
                mux.register(sock, selectors.EVENT_READ, dev)
    print("ready", flush=True)
    while True:
        for key, _ in mux.select():
            sock, dev = key.fileobj, key.data
            if sock.type == socket.SOCK_STREAM:
                conn, sender = sock.accept()
                with conn:
                    conn.sendall(f"{dev} {sender[0]}".encode())
            else:
                _, sender = sock.recvfrom(1024)
                sock.sendto(f"{dev} {sender[0]}".encode(), sender)


def exchange(sock, mode, addr, expected):
    if mode == "sendto":
        sock.sendto(b"probe", addr)
        reply, sender = sock.recvfrom(256)
        assert sender[:2] == addr[:2], (sender, addr)
    else:
        sock.connect(addr)
        if mode == "udp":
            sock.send(b"probe")
        # TCP payload must survive fragmentation.
        if mode == "tcp":
            with sock.makefile("rb") as stream:
                reply = stream.read(256)
        else:
            reply = sock.recv(256)
    actual = reply.decode()
    assert actual == expected, (mode, addr, actual, expected)
    print(f"{mode} {addr[0]} -> {actual}", flush=True)


def client(role, phase):
    # Verify the actual client process lacks the privilege to apply a mark.
    import os
    status = dict(line.rstrip().split(":", 1) for line in open("/proc/self/status"))
    assert os.getuid() == os.geteuid() == 65534
    assert all(int(status[key], 16) == 0 for key in ("CapEff", "CapPrm", "CapBnd"))
    assert int(status["NoNewPrivs"]) == 1
    print(f"role={role} uid={os.getuid()} phase={phase}", flush=True)
    v6, v4 = socket.AF_INET6, socket.AF_INET
    host = "vpnp 2001:db8:20::2"
    direct = "directp 2001:db8:10::2"
    v4_host = "vpnp 198.51.100.2"
    v4_direct = "directp 203.0.113.2"
    # Independent expectations: /128 eligibility and exact VPN exemption
    # are distinct reasons to take direct egress in this synthetic topology.
    expected_mark, selected, other, mapped = {
        "baseline": (MARK, direct, host, v4_host),
        "unmarked": (0, host, host, v4_host),
        "withdraw": (MARK, host, host, v4_host),
        "seed-exact": (EXACT, direct, direct, v4_direct),
        "seed-other": (UNRELATED, host, host, v4_host),
        "replace": (EXACT, direct, direct, v4_direct),
        "merge": (MARK | EXACT, direct, host, v4_host),
    }[phase]
    cases = (
        (v6, TARGET, selected),
        (v6, OTHER, other),
        (v6, ONLINK, host),
        (v6, LINKLOCAL, "vpnp fe80::2"),
        (v4, V4, v4_host),
        (v6, "::ffff:" + V4, mapped),
    )

    def open_probe(family, mode):
        sock = socket.socket(family, socket.SOCK_STREAM if mode == "tcp" else socket.SOCK_DGRAM)
        sock.settimeout(2)
        mark = sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)
        want = expected_mark if family == v6 else 0
        assert mark == want, (phase, family, mode, hex(mark), hex(want))
        print(f"socket family={family.name} mode={mode} mark={mark:#x}", flush=True)
        return sock

    for family, addr, expected in cases:
        for mode in ("tcp", "udp", "sendto"):
            with open_probe(family, mode) as sock:
                exchange(sock, mode, endpoint(family, addr, "vpn" if addr == LINKLOCAL else None), expected)
    with open_probe(v6, "sendto") as sock:
        for addr, expected in ((TARGET, selected), (OTHER, other), (TARGET, selected), (OTHER, other)):
            exchange(sock, "sendto", endpoint(v6, addr), expected)


if __name__ == "__main__":
    if sys.argv[1:] == ["server"]:
        server()
    else:
        role, phase = sys.argv[1:]
        client(role, phase)
