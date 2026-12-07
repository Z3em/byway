#!/usr/bin/env python3
"""Verify fixed Byway runtime accounting after a complete five-phase block."""
import argparse
import re
import sys

import validate_notify_serial as notify
import validate_serial as legacy


BEGIN = "BYWAY_RUNTIME_BEGIN"
END = "BYWAY_RUNTIME_END rc=0"
SUITE_END = "BYWAY_RUNTIME_SUITE_END rc=0"
EVENT = "DUALSTACK event=runtime_"
NUM = r"[1-9][0-9]*"
STAGES = ("initial", "deprecated", "restored")
STABLE = rf"stable stage=(\w+) time=({NUM}) controller=({NUM}) observer=({NUM}) child=({NUM}) m1=(byway_m1_v1_[a-f0-9]{{32}}) ipv6_direct=(true|false)"
EDIT = rf"edit stage=(deprecated|restored) time=({NUM})"
PERMIT = rf"permit id=({NUM}) child=({NUM}) family=(4|6) start=({NUM}) ipv6_direct=(true|false)"
RESULT = rf"result id=({NUM}) status=(complete|timeout) end=({NUM})"
SYN = rf"syn id=({NUM}) family=(4|6) dev=(directp|hostpolp) source=([0-9a-f:.]+) time=({NUM})"
STOPS = ("latched source=wrapper_stop permits=closed",
         "drained_withdrawn ipv4=absent ipv6=absent")


def check_runtime(lines):
    events = [(idx, re.sub("^" + legacy.SOURCE + EVENT, "", line)) for idx, line in enumerate(lines)
              if re.match("^" + legacy.SOURCE + EVENT, line)]
    pending = None
    attempts, syns, complete = {}, {}, {}
    peer_positions = []
    witness, edits, reconciled, terminal = {}, {}, [], []
    identities = None
    armed = None
    stop = None
    last_end = 0
    for pos, event in events:
        if m := re.fullmatch(rf"armed group=RTNLGRP_IPV6_IFADDR ifindex=({NUM}) address=2001:db8:10::2", event):
            if armed is not None or pos != events[0][0]:
                raise ValueError("runtime address subscription was not armed before evidence")
            armed = m[1]
        elif m := re.fullmatch(STABLE, event):
            stage, stamp, controller, peer, child, m1, v6 = m.groups()
            if len(witness) >= len(STAGES) or stage != STAGES[len(witness)]:
                raise ValueError("unexpected runtime stable witness")
            current = (controller, peer, child, m1)
            if (identities is not None and current != identities) or v6 != str(stage != "deprecated").lower():
                raise ValueError("wrong runtime stable policy or identity")
            identities = current
            witness[stage] = (pos, int(stamp))
        elif m := re.fullmatch(EDIT, event):
            stage, stamp = m.groups()
            if stage in edits:
                raise ValueError("duplicate runtime edit")
            edits[stage] = (pos, int(stamp))
        elif m := re.fullmatch(rf"reconciled stage=(deprecated|restored) child=({NUM}) source=RTM_NEWADDR "
                               rf"ifindex=({NUM}) address=2001:db8:10::2", event):
            reconciled.append((pos, *m.groups()))
        elif m := re.fullmatch(PERMIT, event):
            key, child, family, stamp, v6 = m.groups()
            key, stamp = int(key), int(stamp)
            if terminal or pending or key != len(attempts) + 1 or key > 30 or stamp <= last_end or int(family) != 4 + 2*((key-1) % 2):
                raise ValueError("overlapping, out-of-order or post-latch runtime permit")
            pending = (key, child, family, stamp, v6)
        elif m := re.fullmatch(RESULT, event):
            key, status, end = m.groups()
            if terminal or not pending or pending[0] != int(key) or int(end) <= pending[3]:
                raise ValueError("invalid runtime attempt result")
            last_end = int(end)
            attempts[int(key)] = (*pending[1:], status, last_end)
            pending = None
        elif m := re.fullmatch(SYN, event):
            key, family, dev, source, stamp = m.groups()
            key = int(key)
            if key in syns:
                raise ValueError("duplicate runtime SYN identity")
            syns[key] = (family, dev, source, int(stamp))
            peer_positions.append(pos)
        elif m := re.fullmatch(rf"peer_complete id=({NUM})", event):
            key = int(m[1])
            if key in complete or key not in syns:
                raise ValueError("runtime peer completion without unique SYN")
            complete[key] = pos
            peer_positions.append(pos)
        elif m := re.fullmatch(rf"stop_requested time=({NUM}) controller=({NUM})", event):
            if stop is not None:
                raise ValueError("duplicate runtime stop request")
            stop = (pos, int(m[1]), m[2])
        elif event.startswith(("latched ", "drained_withdrawn ", "after ", "verdict ", "gate_refused ",
                               "reaped ", "peer_done ")) or event == "pass":
            terminal.append((pos, event))
        else:
            raise ValueError(f"unrecognised runtime evidence: {event}")
    if (pending or not attempts or tuple(witness) != STAGES or tuple(edits) != STAGES[1:]
            or len(reconciled) != 2 or stop is None or identities is None or armed is None):
        raise ValueError("incomplete runtime causal evidence")
    controller, peer, child, _ = identities
    if len({controller, peer, child}) != 3 or any(int(p) <= 1 for p in (controller, peer, child)):
        raise ValueError("runtime process identities are not distinct")
    expected = (*STOPS,
                f"after controller={controller} nft=absent routes_rules=absent effective_hook=0 direct_empty=true "
                f"topology_unchanged=true observer={peer} observer_pidfd=live foreign_unchanged=true",
                f"verdict controller={controller} observer={peer}",
                "gate_refused callbacks=0 rearm=false", f"reaped pid={peer} status=0", "pass", f"peer_done pid={peer}")
    assertions = [idx for idx, line in enumerate(lines) if line == legacy.ASSERTIONS]
    if (tuple(event for _, event in terminal) != expected or stop[2] != controller or stop[0] >= terminal[0][0]
            or len(assertions) != 1 or not terminal[-2][0] < assertions[0] < terminal[-1][0]
            or not all(assertions[0] < pos < terminal[-1][0] for pos in peer_positions)):
        raise ValueError("runtime terminal containment/verdict chronology failed")
    for stage, rec in zip(STAGES[1:], reconciled):
        if rec[1:] != (stage, child, armed) or not edits[stage][0] < rec[0] < witness[stage][0]:
            raise ValueError("runtime transition was not reconciled after its external edit")
    windows = [(witness[stage], edits[STAGES[i+1]] if i < 2 else stop[:2]) for i, stage in enumerate(STAGES)]
    sequence = [num for window in windows for num in window]
    if any(p0 >= p1 or t0 >= t1 for (p0, t0), (p1, t1) in zip(sequence, sequence[1:])):
        raise ValueError("runtime observation windows overlap or reorder")
    if not syns.keys() <= attempts.keys():
        raise ValueError("runtime observed a SYN without an issued permit")
    stable = {stage: set() for stage in STAGES}
    transition = 0
    for key, (owner, family, start, v6, result, end) in attempts.items():
        if owner != child or (result == "complete" and key not in complete):
            raise ValueError("runtime result missing matching child or peer completion")
        syn = syns.get(key)
        if syn and (syn[0] != family or syn[3] < start or (result == "complete" and syn[3] > end)):
            raise ValueError("runtime SYN outside its attempt")
        if syn:
            sources = {"4": {"directp": "203.0.113.2", "hostpolp": "198.51.100.2"},
                       "6": {"directp": "2001:db8:10::2", "hostpolp": "2001:db8:20::2"}}
            if syn[2] != sources[family][syn[1]]:
                raise ValueError("runtime SYN outside the two fixture paths")
        window = next((stage for stage, ((_, lo), (_, hi)) in zip(STAGES, windows)
                       if lo < start <= end < hi and syn and syn[3] < hi), None)
        if window:
            direct = family == "4" or window != "deprecated"
            dev = "directp" if direct else "hostpolp"
            src = "203.0.113.2" if family == "4" else ("2001:db8:10::2" if direct else "2001:db8:20::2")
            if syn[1:3] != (dev, src) or (v6 == "true") != (window != "deprecated"):
                raise ValueError(f"wrong stable runtime egress attempt={key} stage={window}")
        if window and result == "complete":
            stable[window].add(family)
        else:
            transition += 1  # includes untimed/unproved/no-SYN attempts
    if any(families != {"4", "6"} for families in stable.values()):
        raise ValueError("missing completed stable runtime attempts for one or both families")
    return len(attempts) - transition, transition


def validate(serial):
    previous, frame = [], []
    state = "previous"
    result = None
    for raw in serial:
        line = raw.strip()
        if line.startswith("BYWAY_RUNTIME_") and not raw.endswith(("\n", "\r")):
            raise ValueError("truncated runtime frame marker")
        if state == "previous" and line == BEGIN:
            notify.validate(previous)
            state = "frame"
        elif state == "frame" and line == END:
            result = check_runtime(frame)
            state = "trailer"
        elif state == "trailer" and line == END:
            state = "awaiting"
        elif state in ("trailer", "awaiting") and line == SUITE_END:
            state = "done"
        elif line.startswith("BYWAY_RUNTIME_"):
            raise ValueError("unexpected, failed or out-of-order runtime marker")
        elif state == "previous":
            previous.append(raw)
        elif line.startswith(("BYWAY_DUALSTACK_", "BYWAY_IPV6_NOTIFY_")):
            raise ValueError("previous-suite marker after runtime began")
        elif state == "frame":
            frame.append(line)
        elif state == "trailer":
            state = "awaiting"
    if state != "done":
        raise ValueError("missing successful runtime suite terminal marker")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", nargs="?", type=argparse.FileType("r", encoding="utf-8", errors="replace"),
                        default=sys.stdin)
    args = parser.parse_args()
    try:
        stable, transition = validate(args.capture)
    except (OSError, ValueError) as err:
        print(f"Byway runtime validation failed: {err}", file=sys.stderr)
        return 1
    print(f"Byway suite PASS: five prior phases plus runtime; stable={stable} transition_or_unproved={transition}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
