#!/usr/bin/env python3
"""Verify the offline serial evidence. Dialog screenshots are separate."""
import re
import sys
from pathlib import Path


def verify(text):
    rows = text.splitlines()

    def one(pattern, source=rows):
        hits = [(i, m) for i, row in enumerate(source) if (m := re.fullmatch(pattern, row))]
        if len(hits) != 1:
            raise ValueError(f"expected exactly one {pattern}")
        return hits[0]

    b, _ = one(r"BYWAY_LAUNCH_V11_BEGIN")
    e, _ = one(r"BYWAY_LAUNCH_V11_END rc=0")
    if b >= e:
        raise ValueError("invalid serial frame")
    rows = rows[b + 1:e]
    b, _ = one(r"V11 event=before admission=absent", rows)
    ordinary, _ = one(r"V11 event=ordinary_ready capture=ordinary", rows)
    shortcut, _ = one(r"V11 event=shortcut_ready capture=direct launch=gio", rows)
    closed, _ = one(r"V11 event=closed_clean admission=absent foreign=unchanged", rows)
    audited = {}
    seen = []
    for case, addr, dev, method in (("ordinary", "198.51.100.2", "hostpolp", "equality"),
                                    ("shortcut", "203.0.113.2", "directp", "conntrack-zone0")):
        dest, src, wire = map(re.escape, ("192.0.2.99:39666", "198.51.100.2", addr))
        idx, match = one(
            rf"V11 event=curl case={case} parent=([1-9][0-9]*) pid=([1-9][0-9]*) "
            rf"original={src}:([1-9][0-9]{{0,4}})->{dest} wire={wire}:([1-9][0-9]{{0,4}})->{dest} "
            rf"correlation={method} pinned=true dropped=true", rows)
        i, syn = one(rf"V8 event=http case={case} device={dev} source={wire} sport=([1-9][0-9]{{0,4}}) "
                     rf"destination={dest} request=exact", rows)
        response, _ = one(rf"V8 event=response case={case} status=200", rows)
        if not (i < response and match[4] == syn[1] and max(int(match[3]), int(match[4])) <= 65535 and
                match[1] != match[2] and (case != "ordinary" or match[3] == match[4])):
            raise ValueError(f"{case} peer or tuple chronology mismatch")
        seen.append((i, response))
        audited[case] = (idx, match[1])
    done, _ = one(r"V8 event=peer_done count=2", rows)
    states = [m for row in rows if (m := re.fullmatch(r'.* msg="offline launch" state=([a-z]+)(.*)', row))]
    if [m[1] for m in states] != ["before", "listening", "released", "drained", "cleanup"]:
        raise ValueError("unexpected actual-daemon lifecycle")
    if not (b < ordinary < audited["ordinary"][0] < shortcut < audited["shortcut"][0] < closed and
            seen[0][1] < seen[1][0] < seen[1][1] < done and states[2][2] == " pid=" + audited["shortcut"][1] and
            states[-1][2] == " verified=true"):
        raise ValueError("independent audit or release/cleanup correlation mismatch")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} SERIAL")
    try:
        verify(Path(sys.argv[1]).read_text(errors="replace"))
    except (OSError, ValueError) as error:
        sys.exit(f"V11 evidence rejected: {error}")
    print("V11 serial evidence verified; confirm both dialog captures separately")
