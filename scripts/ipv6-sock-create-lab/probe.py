from concurrent.futures import ThreadPoolExecutor
import os
import selectors
import socket
import sys

PORT = 18443
TARGET = "2001:db8:99::1"
OTHER = "2001:db8:99::2"
ONLINK = "2001:db8:20::1"
LINKLOCAL = "fe80::1"
V4 = "192.0.2.99"
V4_CONTROL = "192.0.2.100"
MARK = 0x10000
EXACT = 0xCA6C
UNRELATED = 0x20


def endpoint(family, addr, dev=None):
    if family == socket.AF_INET:
        return (addr, PORT)
    return (addr, PORT, 0, socket.if_nametoindex(dev) if dev else 0)


def server(wireguard=False):
    mux = selectors.DefaultSelector()
    paths = (("wgpeer", (TARGET, OTHER, V4, V4_CONTROL)),) if wireguard else (
        ("directp", (TARGET, OTHER, V4, V4_CONTROL)),
        ("vpnp", (TARGET, OTHER, V4, V4_CONTROL, ONLINK, LINKLOCAL)),
    )
    for dev, endpoints in paths:
        for addr in endpoints:
            family = socket.AF_INET if addr in (V4, V4_CONTROL) else socket.AF_INET6
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                sock = socket.socket(family, kind)
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode() + b"\0")
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(endpoint(family, addr, dev if addr == LINKLOCAL else None))
                if kind == socket.SOCK_STREAM:
                    sock.listen()
                mux.register(
                    sock, selectors.EVENT_READ,
                    ("listen" if kind == socket.SOCK_STREAM else "udp", dev),
                )
    print("ready", flush=True)
    while True:
        for key, _ in mux.select():
            sock = key.fileobj
            kind, dev = key.data
            if kind == "listen":
                conn, sender = sock.accept()
                conn.settimeout(1)
                mux.register(conn, selectors.EVENT_READ, ("tcp", f"{dev} {sender[0]}".encode()))
            elif kind == "tcp":
                try:
                    token = sock.recv(1)
                    if token:
                        sock.sendall(token + dev + b"\n")
                        continue
                except OSError:
                    pass  # A held connection can fail during the transitions.
                mux.unregister(sock)
                sock.close()
            else:
                token, sender = sock.recvfrom(1)
                try:
                    sock.sendto(token + f"{dev} {sender[0]}\n".encode(), sender)
                except OSError as err:
                    # A held flow may retain a source that is not reachable
                    # via this ingress. Keep serving the fresh controls.
                    print(f"peer UDP reply on {dev} to {sender}: {err}", file=sys.stderr, flush=True)


def observe(sock, mode, addr, token=b"x"):
    if mode == "sendto":
        sock.sendto(token, addr)
        reply, sender = sock.recvfrom(256)
        if sender[:2] != addr[:2]:
            raise ValueError(f"unexpected reply endpoint {sender!r}, want {addr!r}")
    else:
        sock.sendall(token)
        if mode == "tcp":
            reply = bytearray()
            while not reply.endswith(b"\n") and len(reply) < 256:
                part = sock.recv(1)
                if not part:
                    break
                reply.extend(part)
        else:
            reply = sock.recv(256)
    if not reply.startswith(token) or not reply.endswith(b"\n"):
        raise ValueError(f"missing, partial or stale echo: {reply!r}")
    return reply[1:-1].decode()


def exchange(sock, mode, addr, expected):
    if mode != "sendto":
        sock.connect(addr)
    actual = observe(sock, mode, addr)
    assert actual == expected, (mode, addr, actual, expected)
    print(f"{mode} {addr[0]} -> {actual}", flush=True)


def check_client(group):
    # Verify the actual client process lacks the privilege to apply a mark.
    status = dict(line.rstrip().split(":", 1) for line in open("/proc/self/status"))
    assert os.getuid() == os.geteuid() == 65534
    assert all(int(status[key], 16) == 0 for key in ("CapEff", "CapPrm", "CapBnd"))
    assert int(status["NoNewPrivs"]) == 1
    assert group.startswith("/sys/fs/cgroup/")
    with open("/proc/self/cgroup") as membership:
        assert membership.read().strip() == "0::" + group[len("/sys/fs/cgroup"):]


def open_probe(family, mode, want, output=sys.stdout):
    sock = socket.socket(family, socket.SOCK_STREAM if mode == "tcp" else socket.SOCK_DGRAM)
    sock.settimeout(2)
    mark = sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)
    assert mark == want, (family, mode, hex(mark), hex(want))
    print(f"socket family={family.name} mode={mode} mark={mark:#x}", file=output, flush=True)
    return sock


def held():
    addr = endpoint(socket.AF_INET6, TARGET)
    modes = ("tcp", "udp", "sendto")
    sockets = []
    try:
        for mode in modes:
            sock = open_probe(socket.AF_INET6, mode, MARK, sys.stderr)
            sockets.append(sock)
            if mode != "sendto":
                sock.connect(addr)

        def sample(mode, sock, token):
            try:
                actual = observe(sock, mode, addr, token)
                kind = "accepted-path" if mode == "tcp" else "datagram-ingress"
                return f"observed {kind}={actual!r}"
            except (OSError, ValueError) as err:
                return f"observed error={type(err).__name__} {err}"

        with ThreadPoolExecutor(max_workers=len(modes)) as workers:
            for step, line in enumerate(sys.stdin):
                stage = line.strip()
                if stage == "quit":
                    return
                token = bytes([step + 1])
                samples = [
                    workers.submit(sample, mode, sock, token)
                    for mode, sock in zip(modes, sockets)
                ]
                for mode, sock, result in zip(modes, sockets, samples):
                    print(f"LIFECYCLE held stage={stage} mode={mode} local={sock.getsockname()} "
                          f"{result.result()}", file=sys.stderr, flush=True)
                print(f"done {stage}", flush=True)
        raise RuntimeError("held probe control pipe closed before quit")
    finally:
        for sock in sockets:
            sock.close()


def client(role, phase, group):
    check_client(group)
    print(f"role={role} uid={os.getuid()} phase={phase} cgroup={group}", flush=True)
    v6, v4 = socket.AF_INET6, socket.AF_INET
    host = "vpnp 2001:db8:20::2"
    direct = "directp 2001:db8:10::2"
    v4_host = "vpnp 198.51.100.2"
    v4_direct = "directp 203.0.113.2"
    # Independent expectations: /128 eligibility and exact VPN exemption
    # are distinct reasons to take direct egress in this synthetic topology.
    expected_mark, selected, other, native, mapped = {
        "baseline": (MARK, direct, host, v4_host, v4_host),
        "unmarked": (0, host, host, v4_host, v4_host),
        "m1-fallback": (MARK, host, host, v4_direct, v4_direct),
        "m1-eligible": (MARK, direct, host, v4_direct, v4_direct),
        "seed-exact": (EXACT, direct, direct, v4_host, v4_direct),
        "seed-other": (UNRELATED, host, host, v4_host, v4_host),
        "replace": (EXACT, direct, direct, v4_host, v4_direct),
        "merge": (MARK | EXACT, direct, host, v4_host, v4_host),
    }[phase]
    cases = (
        (v6, TARGET, selected),
        (v6, OTHER, other),
        (v6, ONLINK, host),
        (v6, LINKLOCAL, "vpnp fe80::2"),
        (v4, V4, native),
        (v6, "::ffff:" + V4, mapped),
    )

    if phase.startswith("m1-"):
        cases += ((v4, V4_CONTROL, v4_host), (v6, "::ffff:" + V4_CONTROL, v4_host))

    for family, addr, expected in cases:
        for mode in ("tcp", "udp", "sendto"):
            with open_probe(family, mode, expected_mark if family == v6 else 0) as sock:
                exchange(sock, mode, endpoint(family, addr, "vpn" if addr == LINKLOCAL else None), expected)
    with open_probe(v6, "sendto", expected_mark) as sock:
        for addr, expected in ((TARGET, selected), (OTHER, other), (TARGET, selected), (OTHER, other)):
            exchange(sock, "sendto", endpoint(v6, addr), expected)


def wg_client(role, phase, group):
    check_client(group)
    app = role == "explicit-app"
    v6, v4 = socket.AF_INET6, socket.AF_INET
    tunnel6, tunnel4 = "wgpeer 2001:db8:31::2", "wgpeer 192.0.2.2"
    print(f"WG PROBE phase={phase} role={role}", flush=True)
    for family, addr, expected in (
        (v6, TARGET, "directp 2001:db8:10::2" if app else tunnel6),
        (v6, OTHER, tunnel6),
        (v4, V4, "directp 203.0.113.2" if app else tunnel4),
        (v6, "::ffff:" + V4, "directp 203.0.113.2" if app else tunnel4),
        (v4, V4_CONTROL, tunnel4),
        (v6, "::ffff:" + V4_CONTROL, tunnel4),
    ):
        for mode in ("tcp", "udp", "sendto"):
            with open_probe(family, mode, MARK if app and family == v6 else 0) as sock:
                exchange(sock, mode, endpoint(family, addr), expected)


def wg_held(group):
    check_client(group)
    addr = endpoint(socket.AF_INET6, OTHER)
    with open_probe(socket.AF_INET6, "udp", MARK, sys.stderr) as sock:
        sock.connect(addr)
        local = sock.getsockname()
        for stage, token in (("outer4", b"4"), ("outer6", b"6")):
            assert sys.stdin.readline().strip() == stage
            actual = observe(sock, "udp", addr, token)
            assert actual == "wgpeer 2001:db8:31::2", actual
            assert sock.getsockname() == local
            print(f"WG HELD phase={stage} connected-udp local={local} ingress={actual}",
                  flush=True, file=sys.stderr)
            print(f"done {stage}", flush=True)
        assert sys.stdin.readline().strip() == "quit"


if __name__ == "__main__":
    if sys.argv[1:] in (["server"], ["wg-server"]):
        server(wireguard=sys.argv[1] == "wg-server")
    else:
        role, phase, group = sys.argv[1:]
        if phase == "held":
            check_client(group)
            held()
        elif phase == "wg-held":
            wg_held(group)
        elif phase in ("wg-outer4", "wg-outer6"):
            wg_client(role, phase, group)
        else:
            client(role, phase, group)
