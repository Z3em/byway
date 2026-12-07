#!/usr/bin/env python3
import unittest

import validate_serial as v


BEFORE = ("DUALSTACK event=observer_loss_before controller=10 observer=11 child=12 holder=13 "
          "nft=byway_m1_v1_" + "a" * 32 + " routes_rules=both effective_hook=1")
REAP = "DUALSTACK event=observer_loss_reaped pid=11 status=143"
LATCH = ("dualstack_roaming_fixture_test.go:577: DUALSTACK event=observer_loss_latched "
         "pid=11 source=observer_pidfd revents=0x11")
GATE = "dualstack_roaming_fixture_test.go:584: DUALSTACK event=observer_loss_gate_refused callbacks=0"
AFTER = ("DUALSTACK event=observer_loss_after controller=10 nft=absent routes_rules=absent "
         "effective_hook=0 direct_empty=true topology_unchanged=true")
PASS = "DUALSTACK event=observer_loss_pass"
UDP = "DUALSTACK peer complete: 108 unique UDP datagrams"
TCP = "DUALSTACK TCP peer complete: 72 accepted; 3 duplicate SYNs"
STOP = [
    BEFORE.replace("observer_loss", "orderly_stop") + " observer_pidfd=live",
    "DUALSTACK event=orderly_stop_requested controller=10",
    "dualstack_roaming_fixture_test.go:584: DUALSTACK event=orderly_stop_latched "
    "controller=10 observer=11 source=wrapper_request observer_pidfd=live",
    GATE.replace("observer_loss", "orderly_stop"),
    AFTER.replace("observer_loss", "orderly_stop") + " observer=11 observer_pidfd=live",
    "DUALSTACK event=orderly_stop_verdict controller=10 observer=11",
    "DUALSTACK event=orderly_stop_reaped pid=11 status=0",
    "DUALSTACK event=orderly_stop_pass",
    v.ASSERTIONS,
    "DUALSTACK event=orderly_stop_peer_done pid=11",
]


def frame(*lines):
    return [v.BEGIN, *lines, v.ASSERTIONS, v.END]


def suite(first_observer_events=(REAP, LATCH, GATE)):
    return [v.ALL_BEGIN, *frame(UDP), *frame(TCP),
            *frame(BEFORE, *first_observer_events, AFTER, PASS), v.BEGIN, *STOP, v.END, v.ALL_END]


def run(lines):
    v.validate(line + "\r\n" for line in lines)


class SerialTest(unittest.TestCase):
    def test_orders_and_terminal_echo(self):
        run(suite())
        run(suite((LATCH, REAP, GATE)))
        run(suite((LATCH, GATE, REAP)))
        serial = ["boot noise", "login:"]
        for line in suite():
            serial.append(line)
            if line == v.END:
                serial.extend([line, "more terminal output"])
        run(serial)

    def test_frame_failures(self):
        valid = suite()
        for lines in (valid[:-1], valid[1:], valid[:-3],
                      [v.ALL_BEGIN, *frame(TCP), *frame(UDP), *valid[9:]],
                      valid[:5] + valid[9:], valid + frame(UDP),
                      valid + [v.ALL_BEGIN], [*valid[:-1], v.ALL_END.replace("0", "1")]):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                run(lines)
        with self.assertRaises(ValueError):
            v.validate([*(line + "\n" for line in valid[:-1]), v.ALL_END])

    def test_standalone_prelude_is_not_suite_evidence(self):
        standalone = frame(UDP)
        run(standalone + suite())
        for prefix, rest in ((standalone[:-1], suite()),
                             (standalone[:-1] + ["BYWAY_DUALSTACK_END rc=1"], suite()),
                             (standalone, [v.ALL_BEGIN, *suite()[5:]])):
            with self.subTest(prefix=prefix, rest=rest), self.assertRaises(ValueError):
                run(prefix + rest)

    def test_reject_bad_evidence(self):
        for old, new in ((UDP, UDP.replace("108", "107")), (TCP, TCP.replace("72", "73")),
                         (v.END, "BYWAY_DUALSTACK_END rc=124"),
                         (REAP, REAP.replace("143", "137")), (REAP, REAP.replace("pid=11", "pid=21")),
                         (LATCH, LATCH.replace("observer_pidfd", "generic_error")),
                         (GATE, GATE.replace("callbacks=0", "callbacks=1")),
                         (AFTER, AFTER.replace("controller=10", "controller=11")),
                         (AFTER, AFTER.replace("nft=absent", "nft=present")),
                         (BEFORE, BEFORE.replace("effective_hook=1", "effective_hook=0"))):
            with self.subTest(old=old), self.assertRaises(ValueError):
                run([new if line == old else line for line in suite()])
        for events in ((GATE, REAP, LATCH), (REAP, LATCH, LATCH, GATE), (REAP, LATCH)):
            with self.subTest(events=events), self.assertRaises(ValueError):
                run(suite(events))

    def test_require_exact_orderly_stop_evidence(self):
        prefix = suite()[:-len(STOP) - 3]
        for altered in (
                None, STOP[:-1], STOP + [STOP[0]],
                [STOP[0], STOP[2], STOP[1], *STOP[3:]],
                [*STOP[:5], STOP[6], STOP[5], *STOP[7:]],
                [*STOP[:4], STOP[4].replace("observer_pidfd=live", "observer_pidfd=dead"), *STOP[5:]],
                [*STOP[:2], STOP[2].replace("wrapper_request", "observer_pidfd"), *STOP[3:]],
                [*STOP[:3], STOP[3].replace("callbacks=0", "callbacks=1"), *STOP[4:]],
                [*STOP[:4], STOP[4].replace("controller=10", "controller=19"), *STOP[5:]],
                [*STOP[:6], STOP[6].replace("status=0", "status=143"), *STOP[7:]],
                [*STOP[:-1], STOP[-1].replace("pid=11", "pid=21")],
        ):
            tail = [v.BEGIN, *altered, v.END] if altered is not None else []
            with self.subTest(altered=altered), self.assertRaises(ValueError):
                run([*prefix, *tail, v.ALL_END])


if __name__ == "__main__":
    unittest.main()
