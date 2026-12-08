import unittest

from validate_launch_v7_serial import validate


def sample():
    rows = [
        "BYWAY_LAUNCH_V7_BEGIN",
        "test.go:71: V7 event=turn refused=account",
        *(["test.go:71: V7 event=turn refused=record"] * 3),
        "test.go:71: V7 event=turn refused=families-unready",
        "V7 event=ordinary_begin session=gnome-wayland",
        "V7 event=ordinary_exit status=0 admission=absent",
        "V7 event=turn permit pid=77 placement=direct precommit_uid=0",
        "V7 event=postcommit_stop native_exit=126 lost_reply=unknown direct_empty=true",
        "V7 event=shortcut_ready: as ordinary guest account run gio launch /mnt/byway-v7.desktop once",
        "V7 event=turn permit pid=78 placement=direct precommit_uid=0",
        "V7 event=exec pid=78 image=pinned uid=1000 gid=1000 groups=empty caps=zero nnp=1 placement=direct",
        "V7 event=direct_exit status=0 admission=closed",
        "V7 event=independent_cleanup groups=empty policy=absent admission=absent foreign=unchanged",
        "V7 event=mechanical_pass visual_readback=external",
    ]
    for case, dev, v4, v6 in (("ordinary", "hostpolp", "198.51.100.2", "2001:db8:20::2"),
                               ("shortcut", "directp", "203.0.113.2", "2001:db8:10::2")):
        for i, kind in enumerate(("native-v4", "mapped-v4", "native-v6") * 2):
            proto = "tcp" if i > 2 else "udp"
            src = v6 if i % 3 == 2 else v4
            rows.append(f"V7 event=ingress case={case} transport={proto} socket={kind} port={39660+i} "
                        f"device={dev} source={src}")
    return "\n".join(rows + ["V7 event=peer_done count=12", "BYWAY_LAUNCH_V7_END rc=0", ""])


class V7Serial(unittest.TestCase):
    def test_good(self):
        validate(sample())
        validate(sample().replace("\n", "\r\n"))

    def test_mutations(self):
        for old, new in (("exec pid=78", "exec pid=79"), ("count=12", "count=11"),
                         ("port=39661", "port=39660"), ("device=directp", "device=hostpolp"),
                         ("caps=zero", "caps=set"), ("rc=0", "rc=1")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                validate(sample().replace(old, new, 1))
