import runpy
import socket
import unittest
from pathlib import Path

from validate_launch_v8_serial import validate

GOOD = """BYWAY_LAUNCH_V8_BEGIN
    sample.go:100: V8 event=turn refused=account
V8 event=turn refused=record
V8 event=turn refused=record
V8 event=turn refused=record
V8 event=turn refused=families-unready
V8 event=ordinary_begin session=gnome-wayland
V8 event=curl case=ordinary parent=110 pid=111 original=198.51.100.2:39999->192.0.2.99:39666 wire=198.51.100.2:39999->192.0.2.99:39666 correlation=equality placement=control dropped=true
V8 event=ordinary_exit status=0 admission=absent
V8 event=turn permit pid=120 placement=direct precommit_uid=0
V8 event=postcommit_stop native_exit=126 lost_reply=unknown direct_empty=true
V8 event=shortcut_ready: as ordinary guest account run gio launch /mnt/byway-v8.desktop once
V8 event=turn permit pid=130 placement=direct precommit_uid=0
V8 event=exec pid=130 image=pinned uid=1000 gid=1000 groups=empty caps=zero nnp=1 placement=direct
V8 event=curl case=shortcut parent=130 pid=131 original=198.51.100.2:40123->192.0.2.99:39666 wire=203.0.113.2:40000->192.0.2.99:39666 correlation=conntrack-zone0 placement=direct dropped=true
V8 event=direct_exit status=0 admission=closed
V8 event=independent_cleanup groups=empty policy=absent admission=absent foreign=unchanged
V8 event=mechanical_pass visual_readback=external
V8 event=http case=ordinary device=hostpolp source=198.51.100.2 sport=39999 destination=192.0.2.99:39666 request=exact
V8 event=response case=ordinary status=200
V8 event=http case=shortcut device=directp source=203.0.113.2 sport=40000 destination=192.0.2.99:39666 request=exact
V8 event=response case=shortcut status=200
V8 event=peer_done count=2
BYWAY_LAUNCH_V8_END rc=0
"""


class EvidenceTest(unittest.TestCase):
    def test_good(self):
        validate(GOOD.replace("\n", "\r\n"))

    def test_reject(self):
        for bad in (
            GOOD.replace(" rc=0", " rc=1"), GOOD * 2, GOOD + "BYWAY_LAUNCH_V8_BEGIN\n",
            GOOD.replace("pid=130 image", "pid=132 image"),
            GOOD.replace("parent=130", "parent=120"),
            GOOD.replace(" pid=131 ", " pid=111 "),
            GOOD.replace("sport=39999", "sport=39998"),
            GOOD.replace("sport=40000", "sport=40001"),
            GOOD.replace("198.51.100.2:40123", "198.51.100.2:70000"),
            GOOD.replace("original=198.51.100.2:39999", "original=203.0.113.2:39999"),
            GOOD.replace("original=198.51.100.2:39999", "original=198.51.100.2:39998"),
            GOOD.replace("original=198.51.100.2:40123", "original=127.0.0.1:40123"),
            GOOD.replace(":40123->192.0.2.99:39666", ":40123->192.0.2.99:39667"),
            GOOD.replace("wire=203.0.113.2:40000->192.0.2.99:39666", "wire=203.0.113.2:40000->192.0.2.99:39667"),
            GOOD.replace("correlation=conntrack-zone0", "correlation=equality"),
            GOOD.replace("device=directp", "device=hostpolp"),
            GOOD.replace("request=exact", "request=other"),
            GOOD.replace("status=200", "status=302"),
            GOOD.replace("foreign=unchanged", "foreign=unknown"),
            GOOD.replace("V8 event=peer_done count=2\n", ""),
            GOOD.replace("V8 event=mechanical_pass", "V7 event=mechanical_pass"),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate(bad)

    def test_exact_peer_request(self):
        peer = runpy.run_path(str(Path(__file__).with_name("launch-v8-peer.py")))
        request = peer["REQUEST"]
        for payload in (request, request.replace(b"GET ", b"PUT "), request + b"x", request[:-1]):
            sender, receiver = socket.socketpair()
            with sender, receiver:
                sender.sendall(payload)
                if payload == request:
                    # Curl waits for the response without half-closing.
                    peer["read_request"](receiver)
                else:
                    sender.shutdown(socket.SHUT_WR)
                    with self.assertRaises(ValueError):
                        peer["read_request"](receiver)
