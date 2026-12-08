#!/usr/bin/env python3
"""Verify the mechanical v7 frame; a separate screen capture is required."""
import re
import sys
from pathlib import Path


def validate(text):
    frames = re.findall(r"^BYWAY_LAUNCH_V7_BEGIN\n(.*?)^BYWAY_LAUNCH_V7_END rc=(\d+)$",
                        text.replace("\r\n", "\n"), re.M | re.S)
    if len(frames) != 1 or frames[0][1] != "0":
        raise ValueError("need exactly one complete successful v7 frame")
    frame = frames[0][0]
    sequence = [
        "V7 event=turn refused=account",
        *["V7 event=turn refused=record"] * 3,
        "V7 event=turn refused=families-unready",
        "V7 event=ordinary_begin session=gnome-wayland",
        "V7 event=ordinary_exit status=0 admission=absent",
        r"V7 event=turn permit pid=(\d+) placement=direct precommit_uid=0",
        "V7 event=postcommit_stop native_exit=126 lost_reply=unknown direct_empty=true",
        r"V7 event=shortcut_ready: as ordinary guest account run gio launch /mnt/byway-v7\.desktop once",
        r"V7 event=turn permit pid=(\d+) placement=direct precommit_uid=0",
        r"V7 event=exec pid=(\d+) image=pinned uid=1000 gid=1000 groups=empty caps=zero nnp=1 placement=direct",
        "V7 event=direct_exit status=0 admission=closed",
        "V7 event=independent_cleanup groups=empty policy=absent admission=absent foreign=unchanged",
        "V7 event=mechanical_pass visual_readback=external",
    ]
    ordered = [line[line.index("V7 event="):] for line in frame.splitlines()
               if "V7 event=" in line and not re.search(r"V7 event=(?:ingress|peer_done)\b", line)]
    if len(ordered) != len(sequence):
        raise ValueError("missing or extra control events")
    seen = []
    for expr, line in zip(sequence, ordered):
        m = re.fullmatch(expr, line)
        if m is None:
            raise ValueError(f"unexpected control event: {line}")
        if m.groups():
            seen.append(int(m[1]))
    if seen[0] <= 1 or seen[1] <= 1 or seen[0] == seen[1] or seen[1] != seen[2]:
        raise ValueError("permit, postcommit failure and exact exec did not correlate")
    samples = [line for line in frame.splitlines() if line.startswith("V7 event=ingress ")]
    expected = []
    for name, dev, v4, v6 in (("ordinary", "hostpolp", "198.51.100.2", "2001:db8:20::2"),
                               ("shortcut", "directp", "203.0.113.2", "2001:db8:10::2")):
        for transport, offset in (("udp", 0), ("tcp", 3)):
            for kind, step, source in (("native-v4", 0, v4), ("mapped-v4", 1, v4), ("native-v6", 2, v6)):
                expected.append(f"V7 event=ingress case={name} transport={transport} "
                                f"socket={kind} port={39660+offset+step} device={dev} source={source}")
    if samples != expected or frame.splitlines().count("V7 event=peer_done count=12") != 1:
        raise ValueError("wrong, missing, duplicate or out-of-order independent ingress observations")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} SERIAL_CAPTURE")
    try:
        validate(Path(sys.argv[1]).read_text(errors="replace"))
    except (OSError, ValueError) as err:
        sys.exit(f"v7 mechanical evidence unverified: {err}")
    print("v7 mechanical frame verified; also require independent VM-screen evidence")
