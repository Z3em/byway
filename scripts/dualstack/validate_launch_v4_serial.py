#!/usr/bin/env python3
"""Verify the separate launch phase; never consume the historical suite frame."""
import re
import sys
from pathlib import Path


def validate(text):
    lines = text.splitlines()
    start = [i for i, line in enumerate(lines) if line == "BYWAY_LAUNCH_V4_BEGIN"]
    end = [i for i, line in enumerate(lines) if line.startswith("BYWAY_LAUNCH_V4_END")]
    if len(start) != 1 or len(end) != 1 or start[0] >= end[0] or lines[end[0]] != "BYWAY_LAUNCH_V4_END rc=0":
        raise ValueError("need exactly one complete successful launch frame")
    frame = lines[start[0]+1:end[0]]
    if any("FAIL" in line or "discard" in line for line in frame):
        raise ValueError("guest reported a failure or uncertain state")
    decision_rows = [(i, line.partition("V4 event=turn ")[2])
                     for i, line in enumerate(frame) if "V4 event=turn " in line]
    turns = [line for _, line in decision_rows]
    expected = [
        "status direct4=true direct6=false reason=ipv6-unready",
        "refused=ipv6-unready", "refused=unknown-target", "refused=account",
        "status direct4=true direct6=true reason=ready",
        "refused=malformed", "refused=malformed", "refused=malformed",
        "refused=request-timeout", "refused=deadline",
        "refused=placement-mismatch", "refused=late-permit-expired",
        "refused=disconnected-or-extra-frame", "refused=peer-exit",
        ("released=direct-probe policy=direct match=config-account placement=verified "
         r"auth_ns=\d+ readiness_ns=\d+ placement_ns=\d+ release_check_ns=\d+"),
        "released=host-probe policy=host match=config-account placement=verified",
        "released=host-probe policy=host match=config-account placement=verified",
    ]
    if len(turns) != len(expected)+1 or turns[-1] != "id=1 refused=admission-closed" or any(
        re.fullmatch(f"id={i} {pattern}", line) is None
        for i, (pattern, line) in enumerate(zip(expected, turns), 1)
    ):
        raise ValueError("missing, reordered, or unexpected admission decision")
    event_cursor = -1
    events = {}
    for event in (
        "late_permit native_exit=124 groups=empty",
        "ordinary_done",
        "held policy=direct pidfd=clone credentials=verified",
        "held policy=host pidfd=clone credentials=verified",
        "drained lost_reply=unknown committed_workloads=exited_zero",
        "independent_orderly workload_groups=empty policy=absent foreign=unchanged",
        "independent_peer stage=orderly foreign=unchanged",
        "daemon_death_pending gate=closed host=empty",
        "independent_stimulus pending=true source=wrapper",
        "runtime_fault source=kernel flags=MSG_TRUNC observer=classified",
        "runtime_latched source=observer admission=closed",
        "fault_admission closed_client_exit=3",
        "independent_fault groups=empty policy=absent foreign=unchanged",
        "independent_peer stage=fault foreign=unchanged",
        "pass", "peer_done count=36",
    ):
        ix = [i for i,line in enumerate(frame) if line.endswith(f"V4 event={event}")]
        if len(ix) != 1 or ix[0] <= event_cursor:
            raise ValueError(f"missing or duplicate {event}")
        event_cursor = ix[0]
        events[event.split()[0]] = ix[0]
    unknown = [i for i,line in enumerate(frame) if line.startswith("launch outcome unknown:")]
    nested, lost_reply, fault = (i for i,_ in decision_rows[-3:])
    if not (len(unknown) == 1 and nested < lost_reply < unknown[0] < events["drained"]):
        raise ValueError("missing or incoherent indeterminate client outcome")
    if not events["runtime_fault"] < events["runtime_latched"] < fault < events["fault_admission"] < events["independent_fault"]:
        raise ValueError("fault refusal and readback out of order")
    ingress = {}
    for line in frame:
        if "V4 event=ingress " not in line:
            continue
        match = re.fullmatch(r"V4 event=ingress port=(\d+) sample=([12]) device=(\w+) source=([0-9a-f:.]+)", line)
        if not match:
            raise ValueError("invalid ingress record")
        port, sample, dev, src = match.groups()
        key = (int(port),int(sample))
        if key in ingress:
            raise ValueError(f"duplicate ingress port {port}")
        ingress[key] = (dev, src)
    want = {}
    for i in range(30):
        direct = i // 6 in (1, 2, 4)
        src = ("2001:db8:20::2", "2001:db8:10::2") if i % 3 == 2 else ("198.51.100.2", "203.0.113.2")
        want[39600+i,1] = (("hostpolp", "directp")[direct], src[direct])
        if 18 <= i <= 23:
            want[39600+i,2] = want[39600+i,1]
    if ingress != want:
        raise ValueError("ingress matrix does not match all 30 fresh TCP/UDP paths")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: validate_launch_v4_serial.py SERIAL_CAPTURE")
    try:
        validate(Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
    print("Validated separate guest launch phase (36 first TCP/UDP paths)")
