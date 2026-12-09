#!/usr/bin/env python3
"""Verify v8 mechanically, not visually, from one successful serial frame."""
import re
import sys
from pathlib import Path

PID = r"([1-9][0-9]*)"
PORT = r"([1-9][0-9]{0,4})"
DST = "192.0.2.99:39666"
CASES = (("ordinary", "hostpolp", "198.51.100.2", "control"),
         ("shortcut", "directp", "203.0.113.2", "direct"))


def validate(text):
    text = text.replace("\r\n", "\n")
    if (len(re.findall(r"^BYWAY_LAUNCH_V8_BEGIN$", text, re.M)) != 1 or
            len(re.findall(r"^BYWAY_LAUNCH_V8_END\b.*$", text, re.M)) != 1):
        raise ValueError("need exactly one v8 frame")
    frame = re.search(r"^BYWAY_LAUNCH_V8_BEGIN\n(.*?)^BYWAY_LAUNCH_V8_END rc=0$",
                      text, re.M | re.S)
    if not frame:
        raise ValueError("need a complete successful v8 frame")
    peer = []
    curl = []
    for (case, dev, src, group), method in zip(CASES, ("equality", "conntrack-zone0")):
        peer += [re.escape(f"V8 event=http case={case} device={dev} source={src} sport=") +
                 PORT + re.escape(f" destination={DST} request=exact"),
                 re.escape(f"V8 event=response case={case} status=200")]
        origin = r"(198\.51\.100\.2|203\.0\.113\.2)"
        curl.append(re.escape(f"V8 event=curl case={case} parent=") + PID + " pid=" + PID +
                    " original=" + origin + ":" + PORT + re.escape(f"->{DST} wire={src}:") +
                    PORT + re.escape(f"->{DST} correlation={method} placement={group} dropped=true"))
    permit = "V8 event=turn permit pid=" + PID + " placement=direct precommit_uid=0"
    controls = [
        "V8 event=turn refused=account", *["V8 event=turn refused=record"] * 3,
        "V8 event=turn refused=families-unready",
        "V8 event=ordinary_begin session=gnome-wayland", curl[0],
        "V8 event=ordinary_exit status=0 admission=absent", permit,
        "V8 event=postcommit_stop native_exit=126 lost_reply=unknown direct_empty=true",
        re.escape("V8 event=shortcut_ready: as ordinary guest account run gio launch /mnt/byway-v8.desktop once"),
        permit, "V8 event=exec pid=" + PID +
        " image=pinned uid=1000 gid=1000 groups=empty caps=zero nnp=1 placement=direct",
        curl[1], "V8 event=direct_exit status=0 admission=closed",
        "V8 event=independent_cleanup groups=empty policy=absent admission=absent foreign=unchanged",
        "V8 event=mechanical_pass visual_readback=external",
    ]
    peer.append("V8 event=peer_done count=2")
    events = [line[line.index("V8 event="):] for line in frame[1].splitlines()
              if "V8 event=" in line]
    expressions = controls + peer  # shell appends independently buffered peer log
    if len(expressions) != len(events):
        raise ValueError("missing or extra v8 events")
    values = []
    for expr, event in zip(expressions, events):
        m = re.fullmatch(expr, event)
        if not m:
            raise ValueError(f"unexpected v8 evidence: {event}")
        values.append(m.groups())
    ordinary, curl1 = map(int, values[6][:2])
    failed, permit_pid, pinned = (int(values[i][0]) for i in (8, 11, 12))
    direct, curl2 = map(int, values[13][:2])
    if direct != permit_pid or direct != pinned:
        raise ValueError("v8 final permit, pinned exec and curl parent differ")
    if len({ordinary, failed, direct, curl1, curl2}) != 5 or min(ordinary, failed, direct, curl1, curl2) <= 1:
        raise ValueError("v8 recorded process identities not distinct")
    for i, peer_at in ((6, 17), (13, 19)):
        origin, original_port, wire_port = values[i][2:]
        if (wire_port,) != values[peer_at] or max(int(original_port), int(wire_port)) > 65535:
            raise ValueError("v8 wire tuples do not correlate with the independent first SYN/request")
        if i == 6 and (origin != "198.51.100.2" or original_port != wire_port):
            raise ValueError("ordinary v8 original and wire tuples differ")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} SERIAL_CAPTURE")
    try:
        validate(Path(sys.argv[1]).read_text(errors="replace"))
    except (OSError, ValueError) as err:
        sys.exit(f"v8 mechanical evidence unverified: {err}")
    print("v8 mechanical frame verified; require separate ordinary and direct VM-screen captures")
