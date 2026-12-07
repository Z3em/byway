import unittest

import validate_notify_serial as n
import validate_serial as legacy
import validate_serial_test as old


FRAME = [
    "armed group=RTNLGRP_IPV6_IFADDR ifindex=2 source=2001:db8:10::2",
    "publication_no_wake",
    "before controller=10 observer=11 child=12 holder=13 nft=byway_m1_v1_" + "a" * 32 +
    " routes_rules=both effective_hook=1 observer_pidfd=live",
    "probe stage=initial child=12 m1=unchanged ipv6_direct=true",
    "edit preferred_lft=0",
    "wake stage=deprecated type=RTM_NEWADDR ifindex=2 source=2001:db8:10::2 preferred=false evidence=fresh_dump",
    "probe stage=deprecated child=12 m1=unchanged ipv6_direct=false",
    "edit preferred_lft=forever",
    "wake stage=restored type=RTM_NEWADDR ifindex=2 source=2001:db8:10::2 preferred=true evidence=fresh_dump",
    "probe stage=restored child=12 m1=unchanged ipv6_direct=true",
    "edit preferred_lft=forever refresh=true",
    "latched cause=induced_receive_truncation flags=MSG_TRUNC",
    "after controller=10 nft=absent routes_rules=absent effective_hook=0 direct_empty=true topology_unchanged=true "
    "observer=11 observer_pidfd=live foreign_unchanged=true",
    "verdict controller=10 observer=11",
    "gate_refused callbacks=0 rearm=false topology=preferred",
    "reaped pid=11 status=0", "pass", legacy.ASSERTIONS,
    "peer stage=initial family=4 dev=directp source=203.0.113.2",
    "peer stage=initial family=6 dev=directp source=2001:db8:10::2",
    "peer stage=deprecated family=4 dev=directp source=203.0.113.2",
    "peer stage=deprecated family=6 dev=hostpolp source=2001:db8:20::2",
    "peer stage=restored family=4 dev=directp source=203.0.113.2",
    "peer stage=restored family=6 dev=directp source=2001:db8:10::2",
    "peer_done pid=11",
]


def block(lines=FRAME):
    return [n.BEGIN, *(n.EVENT + line if line != legacy.ASSERTIONS else line for line in lines), n.END]


def lines(raw):
    return (line + "\r\n" for line in raw)


class NotifySerialTest(unittest.TestCase):
    def test_complete_and_legacy_compatibility(self):
        complete = old.suite() + block() + [n.END, n.SUITE_END]
        n.validate(lines(complete))
        legacy.validate(lines(complete))
        n.validate(lines(old.frame(old.UDP) + complete))

    def test_require_complete_ordered_blocks(self):
        for bad in (old.suite(), old.suite() + block(), block() + old.suite() + [n.SUITE_END],
                    old.suite() + block()[:-1] + [n.SUITE_END],
                    old.suite() + block()[:-1] + ["BYWAY_IPV6_NOTIFY_END rc=1", n.SUITE_END],
                    old.suite() + block() + [n.SUITE_END, n.BEGIN]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                n.validate(lines(bad))

    def test_reject_substituted_evidence(self):
        for i, old_text, new_text in (
                (5, "RTM_NEWADDR", "RTM_NEWROUTE"), (5, "ifindex=2", "ifindex=3"),
                (8, "fresh_dump", "event_payload"), (9, "child=12", "child=19"),
                (11, "MSG_TRUNC", "ENOBUFS"), (12, "foreign_unchanged=true", "foreign_unchanged=false"),
                (14, "callbacks=0", "callbacks=1"), (21, "hostpolp", "directp")):
            bad = FRAME.copy()
            bad[i] = bad[i].replace(old_text, new_text)
            self.assertNotEqual(bad, FRAME)
            with self.subTest(i=i), self.assertRaises(ValueError):
                n.validate(lines(old.suite() + block(bad) + [n.SUITE_END]))
