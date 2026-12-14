"""M3 normal-binary tests. Import only the read-only guest fixtures."""

import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inventory
import wire


USER = dict(user=65534, group=65534, extra_groups=[])


def plan(index, missing):
    if missing:
        wire.ip(missing, "route", "del", "default", "dev", "a")
    # Each trial has a distinct mark, even after verified cleanup.
    policy = inventory.BASE.replace("0xb701", hex(0xb701 + index))
    if index == 5:
        policy = policy.replace("overrides = []", "overrides = []\naccept_scope = 2")
    report = inventory.accept_unknowns(policy)
    assert report["resources"]["mark"] == 0xb701 + index
    expected = ["ambient" if flag == missing else "direct" for flag in ("-4", "-6")]
    assert [f["effective"] for f in report["families"]] == expected, report
    return expected


def request(code, *args, user=USER, broken_status=False, detach=False, env=None):
    with tempfile.TemporaryFile() as output:
        fd = os.open("/dev/full", os.O_WRONLY) if broken_status else output.fileno()
        try:
            argv = [wire.BINARY, "--status-fd", str(fd)]
            if detach:
                argv.append("--detach")
            result = subprocess.run([*argv, "direct", "-IB", "-c", code, *args],
                                    input=b"foreground input", capture_output=True,
                                    pass_fds=(fd,), timeout=10, env=env, **user)
            return result, os.pread(output.fileno(), 8192, 0)
        finally:
            if broken_status:
                os.close(fd)


def refused(**kwargs):
    result, report = request("print('unexpected execution')", **kwargs)
    assert result.returncode == 125 and not result.stdout and not report, result


def foreground():
    args = ["", "two words", "$HOME", "--detach", "a\nb"]
    result, report = request("""
import json, sys
assert sys.stdin.buffer.read() == b'foreground input'
print(json.dumps(sys.argv[1:]))
print('foreground error stream', file=sys.stderr)
sys.exit(37)
""", *args)
    assert result.returncode == 37 and b"direct" in report, (result, report)
    assert json.loads(result.stdout) == args and result.stderr == b"foreground error stream\n"
    print("PASS direct literal arguments, streams and foreground exit status")


def restart(peer, broker, start_broker):
    with wire.application("direct", lose_broker=True) as (app, _):
        wire.check(peer, app, "v4", "first", wire.PUBLIC, "pa")
        broker.kill()
        broker.wait(timeout=3)
        refused()
        for family in wire.FAMILIES:
            wire.check(peer, app, family, "first", wire.PUBLIC, "pa")
        start_broker()
        for family in wire.FAMILIES:
            wire.check(peer, app, family, "tcp", wire.PUBLIC, "pa")
    print("PASS surviving app creates fresh direct sockets during and after broker loss")


def detached():
    with tempfile.TemporaryDirectory(dir="/run") as directory:
        os.chown(directory, USER["user"], USER["group"])
        marker = Path(directory) / "success"
        result, report = request("""
import os, sys
assert os.getsid(0) == os.getpid()
assert all(os.readlink(f'/proc/self/fd/{fd}') == '/dev/null' for fd in range(3))
open(sys.argv[1], 'x').close()
""", str(marker), detach=True)
        assert result.returncode == 0 and b"direct" in report, (result, report)
        deadline = time.monotonic() + 3
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert marker.exists()
    print("PASS explicit direct detach, new session and null streams")


def admissions():
    refused(user=dict(user=65533, group=65533, extra_groups=[]))
    refused(user=dict(USER, extra_groups=[65533]))
    refused(broken_status=True)
    # M4 follows an unambiguous change, but must not guess between equal gateways.
    wire.ip("route", "append", "default", "via", "192.0.2.3", "dev", "a", "metric", "100")
    try:
        refused()
    finally:
        wire.ip("route", "del", "default", "via", "192.0.2.3", "dev", "a", "metric", "100")
    print("PASS unauthorized user, failed reporting and ambiguous gateways refuse without fallback")
    foreground()
    detached()
    revoke_pending()
    failed_exec()


def revoke_pending():
    original = wire.CONFIG.read_text()
    reader, writer = os.pipe()
    try:
        size = fcntl.fcntl(writer, fcntl.F_GETPIPE_SZ)
        assert os.write(writer, bytes(size)) == size
        argv = [wire.BINARY, "--status-fd", str(writer), "direct", "-c", "print('unexpected')"]
        with subprocess.Popen(argv, pass_fds=(writer,), stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, **USER) as cli:
            try:
                procs = Path("/sys/fs/cgroup/byway-guest/cgroup.procs")
                deadline = time.monotonic() + 5
                while not procs.read_text().strip() and time.monotonic() < deadline:
                    time.sleep(0.01)
                assert procs.read_text().strip() and cli.poll() is None
                wire.CONFIG.write_text(original.replace("[apps.direct]", "[apps.revoked]"))
                assert os.read(reader, size) == bytes(size)
                stdout, stderr = cli.communicate(timeout=8)
                assert cli.returncode == 125 and not stdout and b"authorization changed" in stderr, stderr
            finally:
                if cli.poll() is None:
                    cli.kill()
                wire.CONFIG.write_text(original)
    finally:
        os.close(reader)
        os.close(writer)
    print("PASS app authorization revoked while gated, no target execution")


def failed_exec():
    original = wire.CONFIG.read_text()
    broken = wire.CONFIG.with_name("broken")
    try:
        image = Path("/usr/bin/true").read_bytes()
        assert b"/lib" in image
        broken.write_bytes(image.replace(b"/lib", b"/zzz", 1))
        broken.chmod(0o755)
        wire.CONFIG.write_text(original.replace(str(wire.PYTHON), str(broken)))
        for detach in (True, False):
            result, report = request("", detach=detach)
            assert result.returncode == 125 and b"app exec" in result.stderr and b"direct" in report, result
    finally:
        wire.CONFIG.write_text(original)
        broken.unlink(missing_ok=True)
    print("PASS foreground and detached direct exec errors")


@contextmanager
def service(*args):
    with subprocess.Popen([wire.BINARY, *args], stdin=subprocess.DEVNULL,
                          stderr=subprocess.PIPE, text=True) as proc:
        try:
            line = proc.stderr.readline().strip()
            assert line == "byway: " + " ".join(args)[2:] + " ready", line
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
            log = proc.communicate(timeout=10)[1]
            if log:
                print(log.strip())
        if args[0] == "--owner":
            assert proc.returncode == 0 and "retired (issuance retained)" in log


def configure(index, missing):
    expected = plan(index, missing)
    return expected, write_profile()


def write_profile():
    config = inventory.CONFIG.read_text().split("[policies.guest]\n", 1)[1]
    profile = wire.CONFIG.with_name("guest.toml")
    profile.write_text("version = 1\nreserved = true\nuid = 65534\ngid = 65534\n"
                       + config.replace("overrides = []", "").replace("[policies.guest.accept]", "[accept]"))
    configure_apps()
    return profile


def configure_apps(uid=65534):
    wire.CONFIG.write_text(f"""version = 1
[apps.direct]
path = "{wire.PYTHON}"
policy = "direct"
profile = "guest"
uids = [{uid}]
[apps.host]
path = "{wire.PYTHON}"
policy = "host"
uids = [{uid}]
""")


def trial(peer, index, missing):
    expected, profile = configure(index, missing)
    before = inventory.snapshot()
    if index == 4:
        # A private read-only mount prevents pin-directory creation after
        # issuance and cgroup creation. It disappears with this namespace.
        assert os.stat("/proc/self/ns/mnt") != os.stat("/proc/1/ns/mnt")
        subprocess.run(["mount", "--bind", "/sys/fs/bpf", "/sys/fs/bpf"], check=True)
        subprocess.run(["mount", "-o", "remount,bind,ro", "/sys/fs/bpf"], check=True)
        result = subprocess.run([wire.BINARY, "--owner", "guest"], capture_output=True, timeout=10)
        assert result.returncode == 125 and b"verified owned staging removed" in result.stderr, result
        assert b"read-only file system" in result.stderr, result
        print("PASS read-only pin filesystem forces early staging rollback")
    elif index == 3:
        # Fail after classifier publication, before the owner can listen.
        sentinel = Path("/run/byway/owner.sock")
        with sentinel.open("x") as f:
            f.write("fixture")
        result = subprocess.run([wire.BINARY, "--owner", "guest"], capture_output=True, timeout=10)
        assert result.returncode == 125 and b"unexpected socket path object" in result.stderr, result
        assert sentinel.read_text() == "fixture"
        sentinel.unlink()
        print("PASS forced owner listener failure preserves foreign object")
    else:
        exercise(peer, missing, expected)
    assert inventory.snapshot() == before
    ledger, = Path("/run/byway").glob(f"issued-*-{0xb701 + index:08x}.json")
    record = json.loads(ledger.read_text())
    assert ledger.stat().st_uid == 0 and ledger.stat().st_mode & 0o777 == 0o600
    assert record["Phase"] == "retired" and not record["Installed"]
    assert record["Policy"]["Mark"] == 0xb701 + index
    for root in ("/sys/fs/bpf", "/sys/fs/cgroup"):
        assert not os.path.lexists(Path(root) / "byway-guest")
    result = subprocess.run([wire.BINARY, "--owner", "guest"], capture_output=True, timeout=8)
    assert result.returncode == 125 and b"already issued" in result.stderr, result
    assert inventory.snapshot() == before
    print("PASS verified retirement, unchanged inventory and issued mark reuse refusal")
    for path in (wire.CONFIG, inventory.CONFIG, profile):
        path.unlink()
    wire.CONFIG.parent.rmdir()


def exercise(peer, missing, expected):
    with service("--owner", "guest"), ExitStack() as stack:
        def start_broker():
            return stack.enter_context(service("--broker"))
        broker = start_broker()
        with wire.application("direct") as (app, status):
            report = json.loads(status[status.index(b"{"):])
            assert report["ownership"] == "verified" and report["compatibility"] == "assumed"
            assert [f["effective"] for f in report["families"]] == expected
            wire.matrix(peer, app, *["pa" if x == "direct" else "wg0" for x in expected])
        if not missing:
            for name in (None, "host"):
                with wire.application(name) as (app, _):
                    wire.matrix(peer, app, "wg0", "wg0")
            admissions()
            restart(peer, broker, start_broker)
            foreground()


def refused_service(*args):
    before = inventory.snapshot()
    result = subprocess.run([wire.BINARY, *args], capture_output=True, timeout=5)
    assert result.returncode == 125 and not result.stdout, result
    assert before == inventory.snapshot(), result
    return result.stderr


def coexist(peer):
    # These are disposable guest policies, not modifications to a real VPN.
    policy = inventory.BASE.replace("0xb701", "0xb781")

    def reject(issue=None):
        report = inventory.accept_unknowns(policy, refused=issue is not None)
        if issue:
            assert inventory.issues(report)[issue]["kind"] == "conflict", report
        write_profile()
        refused_service("--owner", "guest")
        for root in ("/sys/fs/cgroup", "/sys/fs/bpf"):
            assert not (Path(root) / "byway-guest").exists()
        assert not list(Path("/run/byway").glob("issued-*-0000b781.json"))

    for flag, family, public in zip(("-4", "-6"), ("ipv4", "ipv6"), wire.PUBLIC):
        for priority in ("10000", "30000"):
            args = ("pref", priority, "to", public, "table", "51820")
            wire.ip(flag, "rule", "add", *args)
            reject()
            wire.ip(flag, "rule", "del", *args)
        args = ("pref", "30000", "fwmark", "0xb700/0xff00", "table", "main")
        wire.ip(flag, "rule", "add", *args)
        reject(family + ".mark-reader")
        wire.ip(flag, "rule", "del", *args)
    print("PASS owner refuses early/late destination rules and masked readers in both families")

    def output(rule):
        wire.cmd("nft", "-f", "-", data=f"""table inet fixture {{
 chain out {{
  type filter hook output priority 0; policy accept;
  {rule}
 }}
}}
""")

    for rule, issue in (("meta mark set 99", "packet-writer-overlap"),
                        ("meta mark set 0xb781", "packet-writer-claims-mark"),
                        ("meta mark & 0xff00 == 0xb700 drop", "packet-mark-denial"),
                        ("meta mark 0 drop", "packet-mark-denial")):
        output(rule)
        reject(issue)
        wire.cmd("nft", "delete", "table", "inet", "fixture")
    print("PASS packet writers and mark-dependent verdicts block startup despite opt-in")

    for flag, public in zip(("-4", "-6"), wire.PUBLIC):
        wire.ip(flag, "route", "add", public, "dev", "wg0")
    output(f"udp dport {wire.DENIED} counter drop\n  tcp dport {wire.DENIED} counter drop")
    def drops():
        rows = json.loads(wire.cmd("nft", "-j", "list", "chain", "inet", "fixture", "out"))["nftables"]
        return sum(expr["counter"]["packets"] for row in rows
                   for expr in row.get("rule", {}).get("expr", []) if "counter" in expr)

    baseline = inventory.snapshot()
    for index in (128, 129):
        configure(index, "")
        with service("--owner", "guest"), service("--broker"):
            refused_service("--owner", "guest")
            refused_service("--broker")
            for name in (None, "direct"):
                with wire.application(name) as (app, _):
                    for family in wire.FAMILIES:
                        for mode in ("first", "tcp"):
                            wire.check(peer, app, family, mode, wire.PUBLIC, "wg0")
                            before = wire.counters(peer)
                            denied = drops()
                            result = wire.request(app, family, mode,
                                                  wire.endpoint(wire.PUBLIC, family, wire.DENIED))
                            assert result in ("EPERM", "timeout") and wire.counters(peer) == before, result
                            assert drops() > denied
        assert inventory.snapshot() == baseline
        assert b"already issued" in refused_service("--owner", "guest")
    print("PASS specific VPN routes and guest output drops survive duplicate starts and two clean lifecycles")
    for path in (wire.CONFIG, inventory.CONFIG, wire.CONFIG.with_name("guest.toml")):
        path.unlink()
    wire.CONFIG.parent.rmdir()


if __name__ == "__main__":
    with wire.network() as peer:
        wire.CONFIG.parent.mkdir()
        if sys.argv[1] == "coexist":
            coexist(peer)
        else:
            index = int(sys.argv[1])
            trial(peer, index, ("", "-4", "-6", "", "")[index])
