import struct
import unittest

import v11_evidence as e
from validate_launch_v11_serial import verify


class Evidence(unittest.TestCase):
    def test_exact_ct_reply(self):
        original = (("198.51.100.2", 1234), e.ENDPOINT)
        wire = (("203.0.113.2", 1234), e.ENDPOINT)
        a = b"\x02\0\0\0" + e.attribute(1, e.tuple_wire(original)) + e.attribute(2, e.tuple_wire(wire[::-1]))

        def pkt(data, flags=2):
            return struct.pack("=IHHII", 16 + len(data), 0x100, flags, 1, 123) + data

        e.ct_verify(pkt(a), 0, (0, 0), 1, 123, original, wire)
        for raw, flags, sender in [(pkt(a), 0, (1, 0)), (pkt(a), 32, (0, 0)), (pkt(a, 0), 0, (0, 0)),
                                   (pkt(a + e.attribute(18, b"\0\x01")), 0, (0, 0)),
                                   (pkt(a + e.attribute(1, e.tuple_wire(original))), 0, (0, 0))]:
            with self.assertRaises(RuntimeError):
                e.ct_verify(raw, flags, sender, 1, 123, original, wire)
        with self.assertRaises(RuntimeError):
            e.ct_verify(pkt(a), 0, (0, 0), 1, 123, original, original)

    def test_serial_correlates_independent_evidence(self):
        rows = [
            "BYWAY_LAUNCH_V11_BEGIN",
            "V11 event=before admission=absent",
            "V11 event=ordinary_ready capture=ordinary",
            "V11 event=curl case=ordinary parent=10 pid=11 original=198.51.100.2:40000->192.0.2.99:39666 "
            "wire=198.51.100.2:40000->192.0.2.99:39666 correlation=equality pinned=true dropped=true",
            "V11 event=shortcut_ready capture=direct launch=gio",
            "V11 event=curl case=shortcut parent=20 pid=21 original=198.51.100.2:40001->192.0.2.99:39666 "
            "wire=203.0.113.2:40002->192.0.2.99:39666 correlation=conntrack-zone0 pinned=true dropped=true",
            "V11 event=closed_clean admission=absent foreign=unchanged",
            "V8 event=http case=ordinary device=hostpolp source=198.51.100.2 sport=40000 destination=192.0.2.99:39666 request=exact",
            "V8 event=response case=ordinary status=200",
            "V8 event=http case=shortcut device=directp source=203.0.113.2 sport=40002 destination=192.0.2.99:39666 request=exact",
            "V8 event=response case=shortcut status=200",
            "V8 event=peer_done count=2",
            'time=x msg="offline launch" state=before',
            'time=x msg="offline launch" state=listening group=/sys/fs/cgroup/byway-v9.nonce/direct',
            'time=x msg="offline launch" state=released pid=20',
            'time=x msg="offline launch" state=drained',
            'time=x msg="offline launch" state=cleanup verified=true',
            "BYWAY_LAUNCH_V11_END rc=0",
        ]
        good = "\n".join(rows)
        verify(good)
        for old, new in (("sport=40002", "sport=40003"), ("pid=20", "pid=200"),
                         ("verified=true", "verified=false"), ("rc=0", "rc=1")):
            with self.assertRaises(ValueError):
                verify(good.replace(old, new))


if __name__ == "__main__":
    unittest.main()
