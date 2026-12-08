#!/usr/bin/env python3
"""Verify the standalone v7 pending-controller-death frame."""
import re
import sys
from pathlib import Path

BEGIN = "BYWAY_LAUNCH_V7_DEATH_BEGIN"
END = "BYWAY_LAUNCH_V7_DEATH_END"
EVENT = "V7_DEATH event="


def validate(text):
    lines = text.splitlines()
    starts = [i for i, line in enumerate(lines) if line.startswith(BEGIN)]
    ends = [i for i, line in enumerate(lines) if line.startswith(END)]
    if len(starts) != 1 or len(ends) != 1:
        raise ValueError("need exactly one death frame")
    start, end = starts[0], ends[0]
    if lines[start] != BEGIN or lines[end] != END + " rc=0" or end - start != 6:
        raise ValueError("incomplete or unsuccessful death frame")
    frame = lines[start + 1:end]
    m = re.fullmatch(EVENT + r"pending daemon=([1-9][0-9]*) child=([1-9][0-9]*)"
                     r" image=stub uid=0 placement=direct gate=uncommitted", frame[0])
    if m is None or m[1] == m[2] or "1" in m.groups():
        raise ValueError("missing distinct exact pending identities")
    daemon, child = m.groups()
    expected = [
        f"controller_exit daemon={daemon} signal=SIGKILL",
        f"child_exit child={child} status=125 before_deadline=true release=absent exec=absent",
        "client_exit status=3 result=unknown fallback=absent",
        "cleanup groups=removed admission=absent tasks=reaped",
    ]
    if frame[1:] != [EVENT + line for line in expected]:
        raise ValueError("death, fail-closed exit, or independent cleanup evidence did not match")
    if any(line.startswith(EVENT) for line in lines[:start] + lines[end + 1:]):
        raise ValueError("additional death events outside frame")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} SERIAL_CAPTURE")
    try:
        validate(Path(sys.argv[1]).read_text(errors="replace"))
    except (OSError, ValueError) as err:
        sys.exit(f"v7 death evidence unverified: {err}")
    print("v7 pending-controller-death frame verified")
