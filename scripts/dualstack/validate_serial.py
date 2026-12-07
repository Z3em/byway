#!/usr/bin/env python3
"""Validate one fixed Byway `all` suite in a serial capture (or stdin)."""
import argparse
import re
import sys


ALL_BEGIN = "BYWAY_DUALSTACK_ALL_BEGIN"
ALL_END = "BYWAY_DUALSTACK_ALL_END rc=0"
BEGIN = "BYWAY_DUALSTACK_BEGIN"
END = "BYWAY_DUALSTACK_END rc=0"
ASSERTIONS = "DUALSTACK assertions passed"
UDP = r"DUALSTACK peer complete: 108 unique UDP datagrams"
TCP = r"DUALSTACK TCP peer complete: 72 accepted; [0-9]+ duplicate SYNs"
PID = r"[1-9][0-9]*"
SOURCE = r"(?:[a-zA-Z0-9_]+\.go:[0-9]+: )?"
LOSS = {
    "before": rf"controller=({PID}) observer=({PID}) child=({PID}) holder=({PID}) "
    r"nft=byway_m1_v1_[a-f0-9]{32} routes_rules=both effective_hook=1",
    "reaped": rf"pid=({PID}) status=143",
    "latched": rf"pid=({PID}) source=observer_pidfd revents=0x(?:1|11)",
    "gate_refused": r"callbacks=0",
    "after": rf"controller=({PID}) nft=absent routes_rules=absent effective_hook=0 "
    r"direct_empty=true topology_unchanged=true",
    "pass": "",
}
STOP = {
    "before": LOSS["before"] + r" observer_pidfd=live",
    "requested": rf"controller=({PID})",
    "latched": rf"controller=({PID}) observer=({PID}) source=wrapper_request observer_pidfd=live",
    "gate_refused": LOSS["gate_refused"],
    "after": LOSS["after"] + rf" observer=({PID}) observer_pidfd=live",
    "verdict": rf"controller=({PID}) observer=({PID})",
    "reaped": rf"pid=({PID}) status=0",
    "pass": "",
    # Observer stdout is buffered in the wrapper's peer log until cleanup.
    "peer_done": rf"pid=({PID})",
}


def check_frame(phase, lines):
    assertions = [i for i, line in enumerate(lines) if line == ASSERTIONS]
    if len(assertions) != 1:
        raise ValueError(f"{phase}: expected exactly one assertions result")
    peers = [line for line in lines if line.startswith(
        ("DUALSTACK peer complete:", "DUALSTACK TCP peer complete:"))]
    events = [(i, line) for i, line in enumerate(lines)
              if re.match(SOURCE + r"DUALSTACK event=(observer_loss|orderly_stop)_", line)]
    if phase in ("udp", "tcp"):
        if events or len(peers) != 1 or not re.fullmatch(UDP if phase == "udp" else TCP, peers[0]):
            raise ValueError(f"{phase}: wrong peer result or wrong phase")
        return
    spec = LOSS if phase == "observer-loss" else STOP
    prefix = phase.replace("-", "_")
    if peers or len(events) != len(spec):
        raise ValueError(f"{phase}: missing or extra observer evidence")
    found = {}
    for i, line in events:
        for event, body in spec.items():
            match = re.fullmatch(SOURCE + f"DUALSTACK event={prefix}_{event}" +
                                 (" " + body if body else ""), line)
            if match:
                if event in found:
                    raise ValueError(f"{phase}: duplicate {event}")
                found[event] = i, match.groups()
                break
        else:
            raise ValueError(f"{phase}: invalid evidence at frame line {i + 1}")
    pos = {event: i for event, (i, _) in found.items()}
    controller, observer, child, holder = found["before"][1]
    if (len({controller, observer, child, holder}) != 4
            or any(int(pid) <= 1 for pid in (controller, observer, child, holder))
            or found["reaped"][1] != (observer,)):
        raise ValueError(f"{phase}: process identities do not match")
    if phase == "observer-loss":
        if not (pos["before"] < pos["reaped"] < pos["after"] < pos["pass"] < assertions[0]
                and pos["before"] < pos["latched"] < pos["gate_refused"] < pos["after"]):
            raise ValueError("observer-loss: evidence out of causal order")
        if found["latched"][1] != (observer,) or found["after"][1] != (controller,):
            raise ValueError("observer-loss: process identities do not match")
    else:
        if not (pos["before"] < pos["requested"] < pos["latched"] < pos["gate_refused"]
                < pos["after"] < pos["verdict"] < pos["reaped"] < pos["pass"]
                < assertions[0] < pos["peer_done"]):
            raise ValueError("orderly-stop: evidence out of causal order")
        if (found["requested"][1] != (controller,)
                or any(found[event][1] != (controller, observer)
                       for event in ("latched", "after", "verdict"))
                or found["peer_done"][1] != (observer,)):
            raise ValueError("orderly-stop: process identities do not match")


def validate(serial):
    phases = ("udp", "tcp", "observer-loss", "orderly-stop")
    index = 0
    suite = "waiting"
    frame = None
    previous_end = False
    for raw in serial:
        line = raw.strip()
        if previous_end and line == END:
            # On ttyS0 the unchanged terminal report echoes the serial
            # trailer once, immediately after the framed copy.
            previous_end = False
            continue
        previous_end = False
        if not line.startswith("BYWAY_DUALSTACK_"):
            if frame is not None:
                frame.append(line)
            continue
        if not raw.endswith(("\n", "\r")):
            raise ValueError(f"truncated serial marker: {line!r}")
        if line == ALL_BEGIN and suite == "waiting" and frame is None:
            suite = "running"
        elif line == BEGIN and frame is None and (
                suite == "waiting" or (suite == "running" and index < len(phases))):
            frame = []
        elif line == END and frame is not None:
            # A complete successful standalone invocation can precede `all`
            # in the same capture. It contributes no evidence to the suite.
            if suite == "running":
                check_frame(phases[index], frame)
                index += 1
            frame = None
            previous_end = True
        elif line == ALL_END and suite == "running" and frame is None and index == len(phases):
            suite = "complete"
        else:
            raise ValueError(f"unexpected, failed or out-of-order serial marker: {line!r}")
    if suite != "complete":
        raise ValueError("missing complete successful Byway suite")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", nargs="?", type=argparse.FileType("r", encoding="utf-8", errors="replace"),
                        default=sys.stdin, help="serial capture (default: stdin)")
    args = parser.parse_args()
    try:
        validate(args.capture)
    except (OSError, ValueError) as err:
        print(f"Byway serial validation failed: {err}", file=sys.stderr)
        return 1
    print("Byway suite PASS: UDP 108, TCP 72, observer-loss contained, orderly-stop contained")
    return 0


if __name__ == "__main__":
    sys.exit(main())
