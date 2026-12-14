"""Desktop-profile controls in the isolated guest; no external resolver."""

import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
from contextlib import ExitStack, contextmanager

sys.path.insert(0, str(Path(__file__).resolve().parent))
import direct
import inventory
import live
import switch
import wire

USER = dict(user=1234, group=1234, extra_groups=[1234, 64321, 65534])
SESSION = dict(HOME="/home/fixture", USER="fixture", LOGNAME="fixture",
               DISPLAY=":0", XAUTHORITY="/home/fixture/.Xauthority",
               WAYLAND_DISPLAY="wayland-0", XDG_RUNTIME_DIR="/run/user/1234",
               DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/1234/bus", LANG="C.UTF-8")
ENV = dict(SESSION, PATH="/not/a/search/path", BYWAY_UNRELATED="not-for-target",
           PYTHONPATH="/not/a/module/path", GOMAXPROCS="2")


def quick_rules():
    # Synthetic wg-quick/awg-quick full-tunnel hooks. Interface and table
    # names do not prove compatibility; all existing rules must survive.
    for family, address in (("ip", "10.77.0.2"), ("ip6", "fd77::2")):
        wire.cmd("nft", "-f", "-", data=f"""table {family} wg-quick-wg0 {{
 chain preraw {{
  type filter hook prerouting priority -300; policy accept;
  iifname != "wg0" {family} daddr {address} fib saddr type != local drop
 }}
 chain premangle {{
  type filter hook prerouting priority -150; policy accept;
  meta l4proto udp meta mark set ct mark
 }}
 chain postmangle {{
  type filter hook postrouting priority -150; policy accept;
  meta l4proto udp meta mark 51820 ct mark set meta mark
 }}
}}
""")


def responder():
    assert __debug__ and os.stat("/proc/self/ns/net") != os.stat("/proc/1/ns/net")
    assert subprocess.call(["systemd-detect-virt", "--vm", "--quiet"]) == 0
    # Answer only our fixed TXT question with the peer-observed source.
    question = b"\x06egress\x04test\x00\x00\x10\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((wire.PUBLIC[0], 53))
        print("ready", flush=True)
        while True:
            data, peer = s.recvfrom(1024)
            if data[12:12 + len(question)].lower() != question:
                continue
            txt = peer[0].encode("ascii")
            answer = struct.pack("!HHHIHB", 0xc00c, 16, 1, 0, len(txt) + 1, len(txt)) + txt
            header = data[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
            s.sendto(header + data[12:12 + len(question)] + answer, peer)


@contextmanager
def dns_peer(peer):
    with subprocess.Popen([*peer, sys.executable, "-IBu", __file__, "answer"],
                          stdout=subprocess.PIPE, text=True) as proc:
        try:
            assert proc.stdout.readline().strip() == "ready"
            yield
        finally:
            proc.terminate()
            proc.wait(timeout=3)


def lookup(expected, *, managed=True):
    with tempfile.TemporaryFile() as status:
        fd = status.fileno()
        command = [wire.BINARY, "--status-fd", str(fd), "lookup"] if managed else ["/usr/bin/nslookup"]
        p = subprocess.run([*command, "-q=txt", "egress.test.", wire.PUBLIC[0]], **USER,
                           capture_output=True, timeout=6, text=True, env=ENV, pass_fds=(fd,))
        if managed:
            assert b"policy direct" in os.pread(fd, 8192, 0), p
    assert p.returncode == 0 and f'"{expected}"' in p.stdout, p


def configure(base, desktop):
    options = 'supplementary_groups = "preserve"\nenvironment = "desktop"' if desktop else ""
    marks = switch.configure(base, False, version=3, uid=USER["user"], options=options)
    with wire.CONFIG.open("a") as f:
        f.write(f"""
[apps.lookup]
path = "/usr/bin/nslookup"
policy = "direct"
profile = "guest"
uids = [{USER["user"]}]
""")
    for path in (inventory.CONFIG, wire.CONFIG.with_name("guest.toml")):
        path.chmod(0o600)
    return marks


def verify_session(detach, groups):
    code = """
import json, os, sys
assert os.getresuid() == os.getresgid() == (1234,)*3
assert os.getcwd() == "/"
assert not any(int(n) > 2 and os.path.exists("/proc/self/fd/"+n)
               for n in os.listdir("/proc/self/fd"))
data = json.dumps([os.getgroups(), dict(os.environ)])
if sys.argv[1]:
    with open(sys.argv[1], "x") as f:
        f.write(data)
else:
    print(data)
"""
    with tempfile.TemporaryDirectory(dir="/run") as tmp:
        os.chown(tmp, USER["user"], USER["group"])
        marker = Path(tmp) / "observed"
        result, status = direct.request(code, str(marker) if detach else "",
                                        user=dict(USER, extra_groups=groups), env=ENV, detach=detach)
        assert result.returncode == 0 and b"policy direct" in status, result
        if detach:
            live.wait_for("session readback", lambda: marker.exists() and marker.stat().st_size)
        observed, env = json.loads(marker.read_text() if detach else result.stdout)
        assert observed == sorted(groups), observed
        assert env == dict(SESSION, PATH="/usr/bin:/bin"), env


@contextmanager
def services(desktop):
    profile = wire.CONFIG.with_name("guest.toml")
    with ExitStack() as stack:
        if desktop:
            # A stale broker must not launch even if the caller would qualify
            # for both profiles. Restore the authorized file before owner start.
            original = profile.read_text()
            profile.write_text(original.replace('environment = "desktop"', ""))
            with direct.service("--broker"):
                profile.write_text(original)
                owner = stack.enter_context(direct.service("--owner", "guest"))
                result, status = direct.request("print('unexpected')", user=USER, env=ENV)
                assert result.returncode == 125 and not result.stdout and not status, result
                assert b"profiles differ" in result.stderr, result
                print("PASS stale broker session profile refuses before release")
        else:
            owner = stack.enter_context(direct.service("--owner", "guest"))
        stack.enter_context(direct.service("--broker"))
        yield owner


def exercise(peer):
    quick_rules()
    before = inventory.snapshot()
    with dns_peer(peer):
        lookup("10.77.0.2", managed=False)
        for desktop in (False, True):
            marks = configure(0xb7a0 if desktop else 0xb790, desktop)
            if desktop:
                # Empty today is not proof of harmless future lookups.
                rule = ("pref", "30000", "table", "5555")
                wire.ip("-4", "rule", "add", *rule)
                try:
                    refusal = direct.refused_service("--owner", "guest")
                    assert b"unsupported foreign" in refusal, refusal
                finally:
                    wire.ip("-4", "rule", "del", *rule)
                print("PASS quick-style hooks do not exempt an additional empty-table lookup")
            with services(desktop) as owner:
                if not desktop:
                    direct.refused(user=USER)
                    result, _ = direct.request("import os; print(os.environ.get('DISPLAY', 'absent'))",
                                               user=dict(USER, extra_groups=[]), env=ENV)
                    assert result.returncode == 0 and result.stdout == b"absent\n", result
                    print("PASS version 3 defaults require empty groups and retain minimal environment")
                else:
                    for groups in ([0], list(range(1, 258))):
                        direct.refused(user=dict(USER, extra_groups=groups), env=ENV)
                    for bad in (dict(DISPLAY="remote:0"), dict(HOME="x"*4097)):
                        direct.refused(user=USER, env=dict(ENV, **bad))
                    print("PASS refuses group zero, oversized groups and unsupported session values")
                    verify_session(False, USER["extra_groups"])
                    verify_session(True, [64321, 1234, 64321])
                    verify_session(False, [])
                    print("PASS real session groups, filtered environment and descriptor closure across exec and detach")
                    for name, address in (("a1", wire.CLIENT_A[0]), ("b1", wire.CLIENT_B[0]), ("a2", wire.CLIENT_A[0])):
                        status = switch.admin("--status", "guest") if name == "a1" else switch.admin("--switch", "guest", name)
                        switch.verified(status, name, marks, switch.B if name == "b1" else switch.A)
                        lookup(address)
                        lookup("10.77.0.2", managed=False)
                        if name == "b1":
                            child = live.worker(owner)
                            assert child
                            os.kill(child, signal.SIGKILL)
                            live.wait_for("session owner replacement", lambda: live.worker(owner) not in (child, None))
                            live.wait_for("session owner readmission", lambda: subprocess.run(
                                [wire.BINARY, "--status", "guest"], capture_output=True, timeout=5).returncode == 0)
                            verify_session(False, USER["extra_groups"])
                            lookup(address)
                            print("PASS supervised recovery preserves session authority and switched uplink")
                    print("PASS isolated TXT source checks A/B/A vs ordinary WireGuard under quick-style nftables")
            assert inventory.snapshot() == before
            for name in ("config.toml", "policies.toml", "guest.toml"):
                wire.CONFIG.with_name(name).unlink()
            wire.CONFIG.parent.rmdir()


if __name__ == "__main__":
    if sys.argv[1:] == ["answer"]:
        responder()
    else:
        assert len(sys.argv) == 1
        with wire.network() as peer:
            exercise(peer)
