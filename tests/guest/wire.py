"""Disposable Linux network fixture; run only through run.sh in a VM."""

import errno
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path

PUBLIC = ("198.18.0.1", "2001:db8:ffff::1")
LAN_A = ("192.0.2.1", "2001:db8:a::1")
LAN_B = ("198.51.100.1", "2001:db8:b::1")
LOOP = ("127.0.0.1", "::1")
CLIENT_A = ("192.0.2.2", "2001:db8:a::2")
CLIENT_B = ("198.51.100.2", "2001:db8:b::2")
SHARED_B = ("192.0.2.3", "")
OPEN, DENIED, LISTEN_ANY = range(41000, 41003)
FAMILIES = ("v4", "v6", "mapped")
PROTOS = ("tcp", "udp")
PATHS = ("pa", "pb", "wg0")
SCRIPT = os.path.abspath(__file__)


def cmd(*args, ns=(), data=None):
    p = subprocess.run([*ns, *args], input=data, text=True, capture_output=True, timeout=5)
    if p.returncode:
        # Never include arguments/input from key operations in diagnostics.
        raise RuntimeError(f"{args[0]} failed ({p.returncode}): {p.stderr.strip()}")
    return p.stdout


def ip(*args, ns=()):
    return cmd("ip", *args, ns=ns)


def sock(family, proto):
    s = socket.socket(socket.AF_INET if family == "v4" else socket.AF_INET6,
                      socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    try:
        if family != "v4":
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, int(family == "v6"))
    except OSError:
        s.close()
        raise
    return s


def endpoint(pair, family, port, scope=0):
    if family == "v4":
        return (pair[0], port)
    if family == "mapped":
        return ("::ffff:" + pair[0], port, 0, 0)
    return (pair[1], port, 0, scope)


def addr(ep):
    return f"[{ep[0]}%{ep[3]}]:{ep[1]}" if len(ep) == 4 and ep[3] else f"[{ep[0]}]:{ep[1]}"


def serve(s, proto):
    while True:
        if proto == "udp":
            payload, remote = s.recvfrom(256)
            s.sendto(payload + b" " + addr(remote).encode(), remote)
        else:
            conn, remote = s.accept()
            with conn:
                conn.settimeout(1)
                try:
                    # The TCP handshake itself is the request.
                    conn.sendall(addr(remote).encode() + b"\n")
                except OSError:
                    pass


def listener(host, port, scope=0):
    family = "v6" if ":" in host else "v4"
    for proto in PROTOS:
        s = sock(family, proto)
        if family == "v6" and host == "::":
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.bind((host, port, 0, scope) if family == "v6" else (host, port))
        if proto == "tcp":
            s.listen()
        threading.Thread(target=serve, args=(s, proto), daemon=True).start()


def server(kind):
    if kind in ("peer", "shared-peer"):
        if kind == "shared-peer":
            listener("172.30.0.2", OPEN)
        for pair in (PUBLIC, LAN_A, LAN_B):
            for host in pair:
                listener(host, OPEN)
        listener("fe80::1", OPEN, socket.if_nametoindex("pb"))
        for host in PUBLIC:
            listener(host, DENIED)
    else:
        listener("::", OPEN)
        listener("::", LISTEN_ANY)
    print("ready", flush=True)
    sys.stdin.buffer.read()


def exchange(s, proto, dst, tag, connect=True, connected=False):
    s.settimeout(0.7)
    try:
        if connect and not connected:
            s.connect(dst)
        if proto == "tcp":
            with s.makefile("rb") as stream:
                line = stream.readline(256)
            if not line.endswith(b"\n"):
                return "bad-reply"
            remote, observed = s.getpeername(), line.strip().decode()
        else:
            token = tag.encode()
            if connect:
                s.send(token)
            else:
                s.sendto(token, dst)
            payload, remote = s.recvfrom(256)
            prefix, _, observed = payload.decode().partition(" ")
            if prefix != tag or not observed:
                return "bad-reply"
        return f"ok peer-saw={observed} reply-from={addr(remote)}"
    except OSError as e:
        return "timeout" if isinstance(e, TimeoutError) else errno.errorcode.get(e.errno, str(e))


def counters(peer):
    rows = json.loads(cmd("nft", "-j", "list", "counters", ns=peer))["nftables"]
    return {c["name"]: c["packets"] for row in rows if (c := row.get("counter"))}


def uplinks(peer, pid, devices):
    for dev, local, remote in devices:
        far = "p" + dev
        ip("link", "add", "name", dev, "type", "veth", "peer", "name", far)
        ip("link", "set", far, "netns", str(pid))
        for link, pair, ns in ((dev, local, ()), (far, remote, peer)):
            ip("link", "set", "dev", link, "addrgenmode", "none", ns=ns)
            ip("addr", "add", pair[0] + "/24", "dev", link, ns=ns)
            ip("-6", "addr", "add", pair[1] + "/64", "dev", link, "nodad", ns=ns)
            ip("link", "set", "dev", link, "up", ns=ns)
        for flag, gateway in zip(("-4", "-6"), remote):
            ip(flag, "route", "add", "default", "via", gateway, "dev", dev,
               "metric", "100" if dev == "a" else "200")


def configure(peer, pid, shared=False):
    for ns in ((), peer):
        ip("link", "set", "lo", "up", ns=ns)
    uplinks(peer, pid, (("a", CLIENT_A, LAN_A), ("b", CLIENT_B, LAN_B)))
    ip("-6", "addr", "add", "fe80::a2/64", "dev", "a", "nodad")
    ip("-6", "addr", "add", "fe80::a1/64", "dev", "pa", "nodad", ns=peer)
    ip("-6", "addr", "add", "fe80::2/64", "dev", "b", "nodad")
    ip("-6", "addr", "add", "fe80::1/64", "dev", "pb", "nodad", ns=peer)
    ip("addr", "add", PUBLIC[0] + "/32", "dev", "lo", ns=peer)
    ip("-6", "addr", "add", PUBLIC[1] + "/128", "dev", "lo", "nodad", ns=peer)
    if shared:
        # Keep the existing listener addresses on the peer, but terminate
        # both physical ports on one L2 segment. Count before bridge input.
        ip("link", "add", "lan", "type", "bridge", ns=peer)
        ip("link", "set", "lan", "up", ns=peer)
        for dev, local, remote, metric in (("a", CLIENT_A, LAN_A, "100"),
                                           ("b", CLIENT_B, LAN_B, "600")):
            far = "p" + dev
            ip("link", "set", far, "master", "lan", ns=peer)
            ip("addr", "del", remote[0] + "/24", "dev", far, ns=peer)
            ip("addr", "add", remote[0] + "/24", "dev", "lan", ns=peer)
            ip("addr", "del", local[0] + "/24", "dev", dev)
            ip("-6", "route", "del", "default", "dev", dev)
            ip("-6", "addr", "del", local[1] + "/64", "dev", dev)
            ip("-6", "route", "add", "default", "via", "fe80::1", "dev", dev,
               "proto", "ra", "metric", metric, "pref", "low")
            source = CLIENT_A[0] if dev == "a" else SHARED_B[0]
            ip("addr", "add", source + "/24", "metric", metric, "dev", dev)
            ip("route", "add", "default", "via", LAN_A[0], "dev", dev,
               "metric", metric, "src", source, "proto", "dhcp")
            cmd("nft", "-f", "-", ns=peer, data=f"""table netdev observe_{far} {{
 counter {far} {{ }}
 chain receive {{
  type filter hook ingress device "{far}" priority -10; policy accept;
  meta l4proto {{ tcp, udp }} th dport {OPEN}-{DENIED} counter name {far}
 }}
}}
""")
    # Keep the client reverse-path setting consistent with the earlier lab.
    for link in ("all", "default", "a", "b"):
        with open(f"/proc/sys/net/ipv4/conf/{link}/rp_filter", "w") as f:
            f.write("0\n")
    paths = ("wg0",) if shared else PATHS
    observe = "\n".join(f' iifname "{dev}" {proto} dport {OPEN}-{DENIED} counter name {dev}'
                        for dev in paths for proto in PROTOS)
    declared = "\n".join(f" counter {dev} {{ }}" for dev in paths)
    cmd("nft", "-f", "-", ns=peer, data=f"""
table inet observe {{
{declared}
 chain input {{
  type filter hook input priority -10; policy accept;
{observe}
 }}
}}
table inet foreign {{
 counter blocked {{ }}
 chain input {{
  type filter hook input priority 0; policy accept;
  tcp dport {DENIED} counter name blocked drop
  udp dport {DENIED} counter name blocked drop
 }}
}}
""")


def tunnel(peer):
    client_key, peer_key = (cmd("wg", "genkey") for _ in range(2))
    client_pub = cmd("wg", "pubkey", data=client_key).strip()
    peer_pub = cmd("wg", "pubkey", data=peer_key).strip()
    for ns, v4, v6 in (((), "10.77.0.2", "fd77::2"), (peer, "10.77.0.1", "fd77::1")):
        ip("link", "add", "wg0", "type", "wireguard", ns=ns)
        ip("addr", "add", v4 + "/24", "dev", "wg0", ns=ns)
        ip("-6", "addr", "add", v6 + "/64", "dev", "wg0", "nodad", ns=ns)
    cmd("wg", "set", "wg0", "private-key", "/dev/stdin", "listen-port", "51820",
        "peer", client_pub, "allowed-ips", "10.77.0.2/32,fd77::2/128", ns=peer, data=peer_key)
    cmd("wg", "set", "wg0", "private-key", "/dev/stdin", "fwmark", "51820",
        "peer", peer_pub, "allowed-ips", "0.0.0.0/0,::/0",
        "endpoint", LAN_A[0] + ":51820", data=client_key)
    for ns in ((), peer):
        ip("link", "set", "wg0", "up", ns=ns)
    for flag in ("-4", "-6"):
        ip(flag, "route", "add", "default", "dev", "wg0", "table", "51820")
        ip(flag, "rule", "add", "pref", "32764", "lookup", "main", "suppress_prefixlength", "0")
        ip(flag, "rule", "add", "pref", "32765", "not", "fwmark", "51820", "lookup", "51820")


def start(children, *args):
    proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    children.append(proc)
    if proc.stdout.readline().strip() != "ready":
        raise RuntimeError("fixture child failed to start")
    return proc


@contextmanager
def network(*, shared_setup=None):
    if (not __debug__ or os.getuid() or subprocess.call(["systemd-detect-virt", "--vm", "--quiet"])
            or os.stat("/proc/self/ns/net") == os.stat("/proc/1/ns/net")
            or [x["ifname"] for x in json.loads(ip("-j", "link"))] != ["lo"]):
        raise RuntimeError("requires an empty network namespace in a disposable VM")
    children = []
    try:
        keeper = start(children, "unshare", "--net", "python3", "-IBu", SCRIPT, "keep")
        assert os.stat(f"/proc/{keeper.pid}/ns/net") != os.stat("/proc/self/ns/net")
        peer = ("nsenter", "-t", str(keeper.pid), "-n", "--")
        configure(peer, keeper.pid, shared_setup is not None)
        if shared_setup is not None:
            shared_setup(peer)
        start(children, *peer, "python3", "-IBu", SCRIPT, "shared-peer" if shared_setup else "peer")
        start(children, "python3", "-IBu", SCRIPT, "client")
        tunnel(peer)
        yield peer
    finally:
        for child in reversed(children):
            child.stdin.close()
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            child.stdout.close()


def probe(managed):
    assert os.getresuid() == os.getresgid() == (65534,) * 3
    assert not os.getgroups()
    if managed:
        status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
        assert status["NoNewPrivs"].strip() == "1"
        assert not any(int(status[k], 16) for k in ("CapEff", "CapPrm", "CapAmb", "CapInh"))
        assert not any(int(n) > 2 and os.path.exists("/proc/self/fd/" + n)
                       for n in os.listdir("/proc/self/fd"))
        assert "byway" in Path("/proc/self/cgroup").read_text().lower()
    print("ready", flush=True)
    mixed = {}
    retained, saved = {}, {}
    for line in sys.stdin:
        family, mode, dst = json.loads(line)
        proto = "tcp" if mode == "tcp" else "udp"
        if mode == "sample":
            # Observe the socket's actual classification, not the mark
            # expected from a status report or a separate route lookup.
            with sock(family, "udp") as s:
                mark = s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) & 0xffffffff
                result = json.dumps([mark, exchange(s, "udp", tuple(dst), "sample", connect=False)])
        elif mode == "swap-held":
            retained, saved = saved, retained
            result = "swapped"
        elif mode == "held-marks":
            result = json.dumps([s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) & 0xffffffff
                                 for s in (retained[family], retained[family, "delayed"])])
        elif mode == "reset-mixed":
            if family in mixed:
                mixed.pop(family).close()
            result = "reset"
        elif mode in ("hold", "retain", "delayed"):
            if mode == "hold":
                retained[family] = sock(family, "udp")
                retained[family].connect(tuple(dst))
                retained[family, "delayed"] = sock(family, "udp")
            if mode == "delayed":
                result = exchange(retained[family, "delayed"], "udp", tuple(dst), "late", connect=False)
            else:
                result = exchange(retained[family], "udp", tuple(dst), "hold", connected=True)
        elif mode == "mixed":
            if family not in mixed:
                mixed[family] = sock(family, proto)
            result = exchange(mixed[family], proto, tuple(dst), str(dst[0]), connect=False)
        else:
            with sock(family, proto) as s:
                result = exchange(s, proto, tuple(dst), "echo", connect=mode != "first")
        print(result, flush=True)


def request(app, family, mode, dst):
    print(json.dumps([family, mode, dst]), file=app.stdin, flush=True)
    return app.stdout.readline().strip()


def check(peer, app, family, mode, pair, expected, port=OPEN, scope=0, source=None):
    before = counters(peer)
    dst = endpoint(pair, family, port, scope)
    result = request(app, family, mode, dst)
    after = counters(peer)
    seen = [p for p in (*PATHS, "alt") if p in after and after[p] > before[p]]
    detail = family, mode, dst, expected, seen, result
    assert seen == ([expected] if expected else []), detail
    if port == DENIED:
        assert after["blocked"] > before["blocked"] and result == "timeout", detail
    else:
        assert after["blocked"] == before["blocked"] and result.startswith("ok "), detail
        if pair == PUBLIC or source:
            source = source or {"pa": CLIENT_A, "alt": CLIENT_A, "pb": CLIENT_B,
                                "wg0": ("10.77.0.2", "fd77::2")}[expected]
            assert result.startswith(f"ok peer-saw=[{source[int(family == 'v6')]}]:"), detail


def matrix(peer, app, v4, v6):
    for family in FAMILIES:
        assert request(app, family, "reset-mixed", None) == "reset"
        path = v6 if family == "v6" else v4
        for mode in ("first", "tcp", "udp"):
            check(peer, app, family, mode, PUBLIC, path)
        for pair, expected in ((PUBLIC, path), (LAN_A, "pa"), (LOOP, None),
                               (LAN_B, "pb"), (PUBLIC, path)):
            check(peer, app, family, "mixed", pair, expected)
    check(peer, app, "v6", "mixed", ("", "fe80::1"), "pb", scope=socket.if_nametoindex("b"))
    check(peer, app, "v4", "first", PUBLIC, v4, DENIED)
    check(peer, app, "v6", "tcp", PUBLIC, v6, DENIED)
    print(f"PASS wire matrix IPv4/mapped={v4} IPv6={v6}, local traffic and foreign drops")


CONFIG = Path("/etc/byway/config.toml")
BINARY = Path(SCRIPT).with_name("byway")
PYTHON = Path(sys.executable).resolve()


@contextmanager
def application(name=None, *, lose_broker=False):
    with tempfile.TemporaryFile() as status:
        fd = status.fileno()
        command = [PYTHON] if not name else [BINARY, "--status-fd", str(fd), name]
        mode = "managed" if name == "direct" else "probe"
        with subprocess.Popen([*command, "-IBu", SCRIPT, mode], user=65534,
                              group=65534, extra_groups=[], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True,
                              pass_fds=(fd,) if name else ()) as app:
            assert app.stdout.readline().strip() == "ready"
            report = os.pread(fd, 8192, 0)
            if name:
                assert name.encode() in report, report
            yield app, report
            app.stdin.close()
            assert app.wait(timeout=3) == (125 if lose_broker else 0)


def ordinary(peer):
    CONFIG.parent.mkdir()
    try:
        CONFIG.write_text(f'version = 1\n[apps.host]\npath = "{PYTHON}"\n'
                          'policy = "host"\nuids = [65534]\n')
        for name in (None, "host"):
            with application(name) as (app, _):
                matrix(peer, app, "wg0", "wg0")
    finally:
        CONFIG.unlink(missing_ok=True)
        CONFIG.parent.rmdir()


if __name__ == "__main__":
    mode = sys.argv[1:]
    if mode == ["keep"]:
        print("ready", flush=True)
        sys.stdin.read()
    elif mode in (["peer"], ["shared-peer"], ["client"]):
        server(mode[0])
    elif mode in (["probe"], ["managed"]):
        probe(mode == ["managed"])
    elif not mode:
        with network() as peer:
            ordinary(peer)
    else:
        sys.exit("unknown fixture mode")
