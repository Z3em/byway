"""Unprivileged TCP-fixture checks; no sockets or namespaces are created."""
import contextlib
import io
from pathlib import Path
import runpy
import socket
import struct
import unittest
from unittest.mock import patch

import tcp


class FixtureTest(unittest.TestCase):
    def test_udp_matrix_remains_independent(self):
        source = Path(tcp.__file__).with_name("probe.py")
        # probe.py would import the ISO identity module; matrix generation
        # itself does not use it.
        with patch.object(tcp.runpy, "run_path", return_value={}):
            scope = {"__name__": "udp_matrix_check", "runpy": runpy}
            exec(compile(source.read_text(), str(source), "exec"), scope)
        tokens = [row[0] for epoch, stages in scope["EPOCHS"].items()
                  for stage in stages for row in scope["cases"](epoch, stage)]
        self.assertEqual(len(tokens), 108)
        self.assertEqual(len(set(tokens)), 108)

    def test_matrix(self):
        rows = list(tcp.matrix())
        self.assertEqual(len(rows), 72)
        self.assertEqual(len({r[2] for r in rows}), 72)
        self.assertEqual(len({r[6] for r in rows}), 72)
        expected = {
            ("tcp4", "partial"): (True, False),
            ("tcp6", "partial"): (False, True),
            ("tcp0", "neither"): (False, False),
            ("tcp0", "restore6"): (False, True),
            ("tcp0", "restore4"): (True, True),
            ("tcp0", "withdraw6"): (True, False),
            ("tcp-host", "control"): (False, False),
            ("tcp-unmanaged", "control"): (False, False),
        }
        for epoch, stage, _, family, mark, addr, token, wire, dev, src, dst in rows:
            v4, v6 = expected[epoch, stage]
            direct = token.endswith(b":hit") and (v6 if wire == tcp.V6 else v4)
            self.assertEqual(mark, tcp.B if v6 and family == tcp.V6 else 0)
            self.assertEqual(dev, "directp" if direct else "hostpolp")
            self.assertEqual(src, tcp.SOURCE[wire][direct])
            self.assertEqual(addr, "::ffff:" + dst if b":mapped:" in token else dst)
        # Contract with dsTCPIPv4Hits (phases where the M1 witness exists).
        self.assertEqual(
            [r[2] for r in rows if r[7] == tcp.V4 and r[6].endswith(b":hit")
             and r[0] != "tcp6" and r[1] not in ("neither", "restore6")],
            [39200, 39203, 39236, 39239, 39245, 39248, 39254, 39257, 39263, 39266],
        )

    def test_initial_syn(self):
        header = bytearray(20)
        struct.pack_into("!HHI", header, 0, 50000, 39200, 123)
        header[13] = 2
        ip4 = bytes([0x45]) + bytes(8) + bytes([6]) + bytes(2)
        ip4 += socket.inet_pton(tcp.V4, "203.0.113.2") + socket.inet_pton(tcp.V4, "192.0.2.99")
        ip6 = bytes([0x60]) + bytes(5) + bytes([6, 64])
        ip6 += socket.inet_pton(tcp.V6, "2001:db8:10::2") + socket.inet_pton(tcp.V6, "2001:db8:99::1")
        self.assertEqual(tcp.initial_syn(ip4 + header),
                         (tcp.V4, "203.0.113.2", "192.0.2.99", 50000, 39200, 123))
        self.assertEqual(tcp.initial_syn(ip6 + header),
                         (tcp.V6, "2001:db8:10::2", "2001:db8:99::1", 50000, 39200, 123))
        self.assertIsNone(tcp.initial_syn(ip4 + header[:15]))
        for flags in (0x10, 0x12, 0x03, 0x06):
            header[13] = flags
            self.assertIsNone(tcp.initial_syn(ip4 + header))
        header[13] = 0xc2  # ECN is not an ACK
        self.assertIsNotNone(tcp.initial_syn(ip6 + header))

    def test_wrong_placement_never_opens_socket(self):
        group = "/byway-dualstack.abcd1234/control"

        def verify(_profile, _uid, _gid, _pid, expected):
            self.assertEqual(expected, "/byway-dualstack.abcd1234/direct")
            raise SystemExit("reason=pre_socket_checks")

        with patch.object(tcp.runpy, "run_path", return_value={"verify_identity": verify}), \
                patch.object(tcp.socket, "socket") as create, contextlib.redirect_stdout(io.StringIO()) as out:
            with self.assertRaisesRegex(SystemExit, "pre_socket_checks"):
                tcp.sender("tcp-wrong", "1", "1", "123", group)
            create.assert_not_called()
            self.assertEqual(out.getvalue(), "")

    def test_stream_framing(self):
        class Reader:
            def __init__(self, chunks):
                self.chunks = iter(chunks)

            def recv(self, _n):
                return next(self.chunks)

        tcp.read_message(Reader([b"to", b"ken", b""]), b"token")
        for chunks in ([b"to", b""], [b"token", b"!"]):
            with self.assertRaisesRegex(SystemExit, "message mismatch"):
                tcp.read_message(Reader(chunks), b"token")


if __name__ == "__main__":
    unittest.main()
