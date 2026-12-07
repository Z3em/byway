import unittest

import validate_notify_serial as notify
import validate_notify_serial_test as nt
import validate_runtime_serial as runtime
import validate_serial as legacy
import validate_serial_test as lt


TABLE = "byway_m1_v1_" + "b" * 32


def frame(transition=True):
    rows, peer = ["armed group=RTNLGRP_IPV6_IFADDR ifindex=2 address=2001:db8:10::2"], []
    next_id = 0

    def attempt(family, start, end, direct, outcome="complete"):
        nonlocal next_id
        next_id += 1
        rows.extend([f"permit id={next_id} child=12 family={family} start={start} ipv6_direct={str(direct).lower()}",
                     f"result id={next_id} status={outcome} end={end}"])
        if outcome == "complete":
            dev = "directp" if family == 4 or direct else "hostpolp"
            src = "203.0.113.2" if family == 4 else ("2001:db8:10::2" if direct else "2001:db8:20::2")
            peer.extend([f"syn id={next_id} family={family} dev={dev} source={src} time={start + 1}",
                         f"peer_complete id={next_id}"])

    for i, stage in enumerate(runtime.STAGES):
        base = 100 + 100*i
        if i:
            rows.extend([f"edit stage={stage} time={base - 10}",
                         f"reconciled stage={stage} child=12 source=RTM_NEWADDR ifindex=2 address=2001:db8:10::2"])
        direct = i != 1
        rows.append(f"stable stage={stage} time={base} controller=10 observer=11 child=12 "
                    f"m1={TABLE} ipv6_direct={str(direct).lower()}")
        attempt(4, base+10, base+15, direct)
        attempt(6, base+20, base+25, direct)
    if transition:
        rows.append("stop_requested time=350 controller=10")
        attempt(4, 351, 355, True, "timeout")  # already in flight before latch; no SYN
    else:
        rows.append("stop_requested time=350 controller=10")
    rows.extend([
        *runtime.STOPS,
        "after controller=10 nft=absent routes_rules=absent effective_hook=0 direct_empty=true topology_unchanged=true "
        "observer=11 observer_pidfd=live foreign_unchanged=true",
        "verdict controller=10 observer=11",
        "gate_refused callbacks=0 rearm=false", "reaped pid=11 status=0", "pass",
    ])
    return [runtime.BEGIN, *(runtime.EVENT + line for line in rows), legacy.ASSERTIONS,
            *(runtime.EVENT + line for line in peer), runtime.EVENT + "peer_done pid=11", runtime.END]


def five():
    return lt.suite() + nt.block() + [notify.SUITE_END]


class RuntimeSerialTest(unittest.TestCase):
    def test_stable_and_transition_accounting(self):
        complete = five() + frame() + [runtime.END, runtime.SUITE_END]
        self.assertEqual(runtime.validate(nt.lines(complete)), (6, 1))
        self.assertEqual(runtime.validate(nt.lines(five() + frame(False) + [runtime.SUITE_END])), (6, 0))
        notify.validate(nt.lines(complete))
        legacy.validate(nt.lines(complete))

    def test_fail_incomplete_suite_or_attempt(self):
        for bad in (five() + frame(), frame() + five() + [runtime.SUITE_END],
                    five()[:-1] + frame() + [runtime.SUITE_END],
                    five() + frame()[:-1] + ["BYWAY_RUNTIME_END rc=1", runtime.SUITE_END],
                    five() + [line for line in frame() if "result id=7 " not in line] + [runtime.SUITE_END]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                runtime.validate(nt.lines(bad))

    def test_wrong_path_overlap_or_latch_never_pass(self):
        for old, new in (("dev=hostpolp source=2001:db8:20::2", "dev=directp source=2001:db8:10::2"),
                         ("child=12 family=6", "child=13 family=6"),
                         ("start=120", "start=114"), ("callbacks=0", "callbacks=1"),
                         ("m1=" + TABLE, "m1=" + TABLE[:-1] + "c")):
            bad = frame()
            i = next(i for i, line in enumerate(bad) if old in line)
            bad[i] = bad[i].replace(old, new)
            with self.subTest(old=old), self.assertRaises(ValueError):
                runtime.validate(nt.lines(five() + bad + [runtime.SUITE_END]))
        bad = frame()
        i = next(i for i, line in enumerate(bad) if "drained_withdrawn" in line)
        bad.insert(i, runtime.EVENT + "permit id=8 child=12 family=6 start=360 ipv6_direct=true")
        with self.assertRaises(ValueError):
            runtime.validate(nt.lines(five() + bad + [runtime.SUITE_END]))
