import unittest

from validate_launch_v7_death_serial import validate

PASS = """BYWAY_LAUNCH_V7_DEATH_BEGIN
V7_DEATH event=pending daemon=286 child=303 image=stub uid=0 placement=direct gate=uncommitted
V7_DEATH event=controller_exit daemon=286 signal=SIGKILL
V7_DEATH event=child_exit child=303 status=125 before_deadline=true release=absent exec=absent
V7_DEATH event=client_exit status=3 result=unknown fallback=absent
V7_DEATH event=cleanup groups=removed admission=absent tasks=reaped
BYWAY_LAUNCH_V7_DEATH_END rc=0
"""


class DeathSerialTest(unittest.TestCase):
    def test_pass_with_other_console_text(self):
        validate("guest prompt\r\n" + PASS.replace("\n", "\r\n") + "guest prompt\r\n")

    def test_reject_wrong_or_incomplete_evidence(self):
        for data in (
            PASS + PASS,
            PASS + "V7_DEATH event=unexpected\n",
            PASS.replace("DEATH_END rc=0", "DEATH_END rc=1"),
            PASS.replace("daemon=286", "daemon=303"),
            PASS.replace("daemon=286", "daemon=1"),
            PASS.replace("daemon=286 signal", "daemon=287 signal"),
            PASS.replace("child=303 status", "child=304 status"),
            PASS.replace("SIGKILL", "SIGTERM"),
            PASS.replace("status=125", "status=124"),
            PASS.replace("before_deadline=true", "before_deadline=false"),
            PASS.replace("exec=absent", "exec=unknown"),
            PASS.replace("fallback=absent", "fallback=unknown"),
            PASS.replace("groups=removed", "groups=uncertain"),
            PASS.replace("tasks=reaped\n", ""),
            PASS.replace("DEATH_BEGIN\n", "DEATH_BEGIN\nunexpected\n"),
            "\n".join(PASS.splitlines()[:-1]),
        ):
            with self.subTest(data=data), self.assertRaises(ValueError):
                validate(data)
