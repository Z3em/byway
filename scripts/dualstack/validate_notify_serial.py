#!/usr/bin/env python3
"""Validate the five-phase Byway suite; the legacy four-phase check is unchanged."""
import argparse
import re
import sys

import validate_serial as legacy


BEGIN = "BYWAY_IPV6_NOTIFY_BEGIN"
END = "BYWAY_IPV6_NOTIFY_END rc=0"
SUITE_END = "BYWAY_IPV6_NOTIFY_SUITE_END rc=0"
EVENT = "DUALSTACK event=ipv6_notify_"
PID = legacy.PID


def check_notify(lines):
    events = [re.sub("^" + legacy.SOURCE + EVENT, "", line) for line in lines
              if re.match("^" + legacy.SOURCE + EVENT, line)]
    assertions = [i for i, line in enumerate(lines) if line == legacy.ASSERTIONS]
    if len(assertions) != 1 or len(events) != 24:
        raise ValueError("ipv6-notify: missing or extra evidence")
    armed = re.fullmatch(r"armed group=RTNLGRP_IPV6_IFADDR ifindex=([1-9][0-9]*) source=2001:db8:10::2", events[0])
    before = re.fullmatch(rf"before controller=({PID}) observer=({PID}) child=({PID}) holder=({PID}) "
                          r"nft=byway_m1_v1_[a-f0-9]{32} routes_rules=both effective_hook=1 observer_pidfd=live", events[2])
    if not armed or not before:
        raise ValueError("ipv6-notify: invalid arm or initial witness")
    idx = armed[1]
    controller, observer, child, holder = before.groups()
    if len({controller, observer, child, holder}) != 4 or any(int(p) <= 1 for p in before.groups()):
        raise ValueError("ipv6-notify: invalid process identities")

    def wake(stage, preferred):
        return (f"wake stage={stage} type=RTM_NEWADDR ifindex={idx} source=2001:db8:10::2 "
                f"preferred={preferred} evidence=fresh_dump")

    def probe(stage, direct):
        return f"probe stage={stage} child={child} m1=unchanged ipv6_direct={direct}"

    expected = [
        "publication_no_wake", events[2], probe("initial", "true"),
        "edit preferred_lft=0", wake("deprecated", "false"), probe("deprecated", "false"),
        "edit preferred_lft=forever", wake("restored", "true"), probe("restored", "true"),
        "edit preferred_lft=forever refresh=true",
        "latched cause=induced_receive_truncation flags=MSG_TRUNC",
        f"after controller={controller} nft=absent routes_rules=absent effective_hook=0 direct_empty=true "
        f"topology_unchanged=true observer={observer} observer_pidfd=live foreign_unchanged=true",
        f"verdict controller={controller} observer={observer}",
        "gate_refused callbacks=0 rearm=false topology=preferred",
        f"reaped pid={observer} status=0", "pass",
    ]
    if events[1:17] != expected:
        raise ValueError("ipv6-notify: invalid transition chronology, identity or readback")
    for i, (stage, dev, src) in enumerate((
            ("initial", "directp", "2001:db8:10::2"),
            ("deprecated", "hostpolp", "2001:db8:20::2"),
            ("restored", "directp", "2001:db8:10::2"))):
        if set(events[17 + 2*i:19 + 2*i]) != {
                f"peer stage={stage} family=4 dev=directp source=203.0.113.2",
                f"peer stage={stage} family=6 dev={dev} source={src}"}:
            raise ValueError(f"ipv6-notify: wrong peer egress at {stage}")
    peer_lines = [i for i, line in enumerate(lines) if line.startswith(EVENT + "peer ")]
    passes = [i for i, line in enumerate(lines) if line == EVENT + "pass"]
    if (events[-1] != f"peer_done pid={observer}" or len(passes) != 1 or len(peer_lines) != 6
            or not passes[0] < assertions[0] < peer_lines[0]):
        raise ValueError("ipv6-notify: missing graceful observer completion or assertions")


def validate(serial):
    previous, frame = [], []
    state = "legacy"
    for raw in serial:
        line = raw.strip()
        if line.startswith("BYWAY_IPV6_NOTIFY_") and not raw.endswith(("\n", "\r")):
            raise ValueError("truncated notification serial marker")
        if state == "legacy":
            if line == BEGIN:
                legacy.validate(previous)
                state = "frame"
            elif line.startswith("BYWAY_IPV6_NOTIFY_"):
                raise ValueError("notification marker before successful four-phase block")
            else:
                previous.append(raw)
        elif line.startswith("BYWAY_DUALSTACK_"):
            raise ValueError("legacy frame appeared after notification began")
        elif state == "frame" and line == END:
            check_notify(frame)
            state = "trailer"
        elif state == "trailer" and line == END:
            state = "awaiting"  # optional one immediate terminal echo
        elif state in ("trailer", "awaiting") and line == SUITE_END:
            state = "done"
        elif line.startswith("BYWAY_IPV6_NOTIFY_"):
            raise ValueError("unexpected, failed or out-of-order notification marker")
        elif state == "frame":
            frame.append(line)
        elif state == "trailer":
            state = "awaiting"
    if state != "done":
        raise ValueError("missing complete successful five-phase suite")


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
    print("Byway five-phase suite PASS: four legacy phases plus IPv6 notification and gap containment")
    return 0


if __name__ == "__main__":
    sys.exit(main())
