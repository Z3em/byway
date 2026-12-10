"""Strict, read-only socket/zone-0 conntrack evidence for the offline CD."""
import os
import re
import socket
import struct
from pathlib import Path


ENDPOINT = ("192.0.2.99", 39666)


def check(ok, why):
    if not ok:
        raise RuntimeError(why)


def attribute(key, data):
    n = 4 + len(data)
    return struct.pack("=HH", n, key) + data + b"\0" * (-n % 4)


def attributes(raw, sizes, extras=False):
    check(len(raw) % 4 == 0, "misaligned conntrack attributes")
    result = {}
    while raw:
        check(len(raw) >= 4, "short conntrack attribute")
        n, kind = struct.unpack_from("=HH", raw)
        stride = (n + 3) & ~3
        check(4 <= n and stride <= len(raw), "invalid conntrack attribute length")
        key, flags = kind & 0x3fff, kind & 0xc000
        if key in sizes:
            size = sizes[key]
            check(key not in result and n > 4 and
                  (size == -1 or n == 4 + size) and
                  flags in (0, 0x8000 if size == -1 else 0x4000),
                  "duplicate or invalid conntrack attribute")
            result[key] = raw[4:n]
        else:
            check(extras, "unexpected tuple attribute")
        raw = raw[stride:]
    return result


def tuple_wire(flow):
    source, dest = flow
    a = attribute(1, socket.inet_aton(source[0])) + attribute(2, socket.inet_aton(dest[0]))
    p = attribute(1, b"\x06") + attribute(2, struct.pack("!H", source[1])) + attribute(3, struct.pack("!H", dest[1]))
    return attribute(0x8001, a) + attribute(0x8002, p)


def tuple_read(raw):
    t = attributes(raw, {1: -1, 2: -1, 3: 2})
    check(t.get(3, b"\0\0") == b"\0\0", "tuple not in default zone")
    a = attributes(t[1], {1: 4, 2: 4})
    p = attributes(t[2], {1: 1, 2: 2, 3: 2})
    check(p[1] == b"\x06", "conntrack protocol not TCP")
    return tuple((socket.inet_ntoa(a[i]), struct.unpack("!H", p[i + 1])[0]) for i in (1, 2))


def ct_verify(raw, flags, sender, seq, port, original, wire):
    check(flags == 0 and sender == (0, 0) and len(raw) >= 20, "conntrack reply not intact kernel unicast")
    length, kind, opts, req, pid = struct.unpack_from("=IHHII", raw)
    check(length == len(raw) and length % 4 == 0 and kind == 0x100 and opts == 2 and
          seq == req and pid == port and raw[16:20] == b"\x02\0\0\0",
          "unexpected exact conntrack GET envelope")
    a = attributes(raw[20:], {1: -1, 2: -1, 18: 2}, extras=True)
    check(a.get(18, b"\0\0") == b"\0\0" and tuple_read(a[1]) == original and tuple_read(a[2])[::-1] == wire,
          "conntrack original or translated reply tuple mismatch")


def conntrack(original, wire):
    # One non-dump CT_GET. The Linux handler returns one CT_NEW|MULTI
    # unicast and does not send DONE for this exact query.
    b = b"\x02\0\0\0" + attribute(0x8001, tuple_wire(original)) + attribute(18, b"\0\0")
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as s:
        s.settimeout(.3)
        s.bind((0, 0))
        port = s.getsockname()[0]
        req = struct.pack("=IHHII", 16 + len(b), 0x101, 1, 1, port) + b
        check(s.sendto(req, (0, 0)) == len(req), "short exact conntrack query")
        raw, _, flags, sender = s.recvmsg(8192)
    ct_verify(raw, flags, sender, 1, port, original, wire)


def proc_endpoint(text):
    check(re.fullmatch(r"[0-9A-F]{8}:[0-9A-F]{4}", text) is not None, "malformed proc TCP endpoint")
    host, port = (int(f, 16) for f in text.split(":"))
    return socket.inet_ntoa(struct.pack("=I", host)), port


def curl_socket(proc):
    matches = []
    links = {}
    for path in (proc / "fd").iterdir():
        target = os.readlink(path)
        match = re.fullmatch(r"socket:\[([1-9][0-9]*)\]", target)
        if match:
            check(match[1] not in links, "ambiguous curl FD")
            links[match[1]] = path.name
    for line in (proc / "net/tcp").read_text().splitlines()[1:]:
        f = line.split()
        if len(f) < 10 or f[9] not in links:
            continue
        if f[3] == "01" and proc_endpoint(f[2]) == ENDPOINT:
            matches.append((links[f[9]], f[9], (proc_endpoint(f[1]), ENDPOINT)))
    check(len(matches) == 1, "expected exactly one established curl socket")
    return matches[0]


def children(proc):
    result = []
    for task in (proc / "task").iterdir():
        try:
            result.extend(map(int, (task / "children").read_text().split()))
        except FileNotFoundError:
            pass
    return result


def identity(proc, image, parent, membership):
    check(os.path.samefile(proc / "exe", image), "unexpected executable identity")
    status = {k: " ".join(v.split()) for k, _, v in
              (row.partition(":") for row in (proc / "status").read_text().splitlines())}
    expected = {"PPid": str(parent), "Uid": "1000 1000 1000 1000", "Gid": "1000 1000 1000 1000",
                "Groups": "", "NoNewPrivs": "1"}
    expected.update({k: "0000000000000000" for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")})
    check(all(status.get(k) == v for k, v in expected.items()), "process privileges or parent differ")
    check((proc / "cgroup").read_text() == membership and
          os.path.samefile(proc / "ns/net", "/proc/self/ns/net"), "process placement or network namespace differs")


def audit(parent, supervisor, member, wire, direct, live):
    proc = Path("/proc") / str(parent)
    with FD(os.pidfd_open(parent)) as pfd:
        check(live(pfd), "workflow exited before HTTP audit")
        identity(proc, "/mnt/v11-workflow", supervisor, member)
        pids = children(proc)
        check(len(pids) == 1 and pids[0] != parent, "expected one exact curl child")
        child = proc.parent / str(pids[0])
        with FD(os.pidfd_open(pids[0])) as cfd:
            check(live(cfd), "curl exited before HTTP audit")
            identity(child, "/usr/bin/curl", parent, member)
            fd, inode, original = curl_socket(child)
            if direct:
                check(original[0][0] == "198.51.100.2" and wire[0][0] == "203.0.113.2",
                      "direct flow does not positively demonstrate source translation")
                conntrack(original, wire)
            else:
                check(original == wire, "ordinary curl original tuple differs from peer")
            check(curl_socket(child) == (fd, inode, original) and children(proc) == pids and
                  live(pfd) and live(cfd), "curl/socket changed during audit")
            identity(child, "/usr/bin/curl", parent, member)
            identity(proc, "/mnt/v11-workflow", supervisor, member)
    return pids[0], original


class FD:
    def __init__(self, fd):
        self.fd = fd

    def __enter__(self):
        return self.fd

    def __exit__(self, *_):
        os.close(self.fd)
