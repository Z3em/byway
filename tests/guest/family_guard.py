"""M8 kernel experiment only. Does not run the Byway owner or classifier."""

import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wire


MARK = 0xb780
TABLE = "707"
THROWS = {
    "-4": ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"),
    "-6": ("::/127", "fe80::/10", "ff00::/8"),
}


def install(flag):
    wire.ip(flag, "route", "add", "unreachable", "default", "table", TABLE, "metric", "2", "proto", "static")
    for prefix in THROWS[flag]:
        wire.ip(flag, "route", "add", "throw", prefix, "table", TABLE, "metric", "1", "proto", "static")
    wire.ip(flag, "rule", "add", "pref", "80", "fwmark", str(MARK), "lookup", "main", "suppress_prefixlength", "0")
    wire.ip(flag, "rule", "add", "pref", "81", "fwmark", str(MARK), "lookup", TABLE)


def forwarding(flag, action):
    wire.ip(flag, "route", action, "default", "via", wire.LAN_A[int(flag == "-6")],
            "dev", "a", "table", TABLE, "metric", "1", "proto", "static")


def check(peer, family, proto, path, pair=wire.PUBLIC, scope=0, mark=MARK):
    before = wire.counters(peer)
    with wire.sock(family, proto) as sock:
        if mark:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        dst = wire.endpoint(pair, family, wire.OPEN, scope)
        result = wire.exchange(sock, proto, dst, "guard", connect=proto == "tcp")
    after = wire.counters(peer)
    seen = {p for p in wire.PATHS if after[p] > before[p]}
    detail = family, proto, path, seen, result
    if path == "blocked":
        assert not seen and result in ("EHOSTUNREACH", "ENETUNREACH"), detail
    else:
        assert seen == ({path} if path else set()) and result.startswith("ok "), detail


def exercise(peer):
    for flag in THROWS:
        install(flag)
    ready = set()
    for flag, action in ((None, None), ("-4", "add"), ("-6", "add"), ("-4", "del"), ("-6", "del")):
        if flag:
            forwarding(flag, action)
            (ready.add if action == "add" else ready.remove)(flag)
        for family in wire.FAMILIES:
            active = ("-6" if family == "v6" else "-4") in ready
            for proto in wire.PROTOS:
                check(peer, family, proto, "wg0", mark=0)
                check(peer, family, proto, "pa" if active else "blocked")
            check(peer, family, "udp", "pb", wire.LAN_B)
            check(peer, family, "udp", None, wire.LOOP)
        check(peer, "v6", "udp", "pb", ("", "fe80::1"), socket.if_nametoindex("b"))
        print("PASS guarded defaults; forwarding:", sorted(ready))


if __name__ == "__main__":
    with wire.network() as peer:
        exercise(peer)
