import unittest

from validate_launch_v4_serial import validate


def fixture():
    decisions = [
        "status direct4=true direct6=false reason=ipv6-unready",
        "refused=ipv6-unready", "refused=unknown-target", "refused=account",
        "status direct4=true direct6=true reason=ready",
        "refused=malformed", "refused=malformed", "refused=malformed",
        "refused=request-timeout", "refused=deadline",
        "refused=placement-mismatch", "refused=late-permit-expired",
        "refused=disconnected-or-extra-frame", "refused=peer-exit",
        ("released=direct-probe policy=direct match=config-account placement=verified "
         "auth_ns=1 readiness_ns=2 placement_ns=3 release_check_ns=4"),
        "released=host-probe policy=host match=config-account placement=verified",
        "released=host-probe policy=host match=config-account placement=verified",
    ]
    report = ["BYWAY_LAUNCH_V4_BEGIN"]
    for i, outcome in enumerate(decisions, 1):
        if outcome.startswith("refused=disconnected"):
            report.append("V4 event=late_permit native_exit=124 groups=empty")
        if outcome.startswith("released=direct"):
            report += ["V4 event=ordinary_done", "V4 event=held policy=direct pidfd=clone credentials=verified"]
        if outcome.startswith("released=host") and i != len(decisions):
            report += ["V4 event=held policy=host pidfd=clone credentials=verified"]
        report.append(f"    launcher_test.go:101: V4 event=turn id={i} {outcome}")
    report += [
        "launch outcome unknown: no complete launch response",
        "V4 event=drained lost_reply=unknown committed_workloads=exited_zero",
        "V4 event=independent_orderly workload_groups=empty policy=absent foreign=unchanged",
        "V4 event=independent_peer stage=orderly foreign=unchanged",
        "V4 event=daemon_death_pending gate=closed host=empty",
        "V4 event=independent_stimulus pending=true source=wrapper",
        "V4 event=runtime_fault source=kernel flags=MSG_TRUNC observer=classified",
        "V4 event=runtime_latched source=observer admission=closed",
        "V4 event=turn id=1 refused=admission-closed",
        "V4 event=fault_admission closed_client_exit=3",
        "V4 event=independent_fault groups=empty policy=absent foreign=unchanged",
        "V4 event=independent_peer stage=fault foreign=unchanged",
        "V4 event=pass",
    ]
    for epoch, device in enumerate(("hostpolp", "directp", "directp", "hostpolp", "directp")):
        sources = ("203.0.113.2", "2001:db8:10::2") if device == "directp" else (
            "198.51.100.2", "2001:db8:20::2")
        for offset, family in enumerate((0, 0, 1, 0, 0, 1)):
            for sample in ((1,2) if epoch == 3 else (1,)):
                report.append(f"V4 event=ingress port={39600+epoch*6+offset} sample={sample} device={device} source={sources[family]}")
    report += ["V4 event=peer_done count=36", "BYWAY_LAUNCH_V4_END rc=0"]
    return "\r\n".join(report)


class ValidateLaunch(unittest.TestCase):
    def test_complete_frame(self):
        validate("BYWAY_RUNTIME_SUITE_END rc=0\n"+fixture())

    def test_bad_frame(self):
        for old, new in (("rc=0", "rc=1"), ("refused=deadline", "released=direct-probe"),
                         ("native_exit=124", "native_exit=123"), ("flags=MSG_TRUNC", "flags=none"),
                         ("refused=admission-closed", "refused=request-timeout"),
                         ("launch outcome unknown:", "launch refused:"),
                         ("port=39600", "port=39601"), ("foreign=unchanged", "foreign=unknown"),
                         ("39602 sample=1 device=hostpolp", "39602 sample=1 device=directp")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                validate(fixture().replace(old, new))

    def test_trailer_alone(self):
        with self.assertRaises(ValueError):
            validate("BYWAY_LAUNCH_V4_BEGIN\nV4 event=pass\nBYWAY_LAUNCH_V4_END rc=0\n")

    def test_refusal_preceding_observer_latch(self):
        latch = "V4 event=runtime_latched source=observer admission=closed"
        refusal = "V4 event=turn id=1 refused=admission-closed"
        report = fixture().replace(latch+"\r\n"+refusal,refusal+"\r\n"+latch)
        with self.assertRaises(ValueError):
            validate(report)


if __name__ == "__main__":
    unittest.main()
