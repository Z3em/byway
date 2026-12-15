"""M5: live policy publication in the normal binary's isolated guest fixture."""

import ctypes
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager

sys.path.insert(0, str(Path(__file__).resolve().parent))
import direct
import inventory
import live
import wire

PINS = Path("/sys/fs/bpf/byway-guest")
A = ("pa", "pa")
B = ("pb", "pb")


def configure(base, single, *, version=2, uid=65534, options="", priority=17070, policy_version=1):
    if single:
        wire.ip("-6", "route", "del", "default", "dev", "b")
    wire.CONFIG.parent.mkdir()
    direct.configure_apps(uid)
    marks = {"a1": base, "b1": base + 1, "a2": base + 2}
    text = f"version = {policy_version}\n"
    for name, mark in marks.items():
        slot = int(name.startswith("b"))
        text += f"""
[policies.{name}]
interface = "{name[0]}"
mark = {mark}
table = {707 + slot}
priorities = {[priority + 10 * slot + i for i in range(3)]}
accept_scope = 2
"""
        inventory.accept_unknowns(text, policy=name)
        text = inventory.CONFIG.read_text()
    wire.CONFIG.with_name("guest.toml").write_text(f"""version = {version}
reserved = true
uid = {uid}
gid = {uid}
initial = "a1"
selections = {json.dumps(list(marks))}
{options}
""")
    return marks


def admin(*args, success=True):
    result = subprocess.run([wire.BINARY, *args], capture_output=True, timeout=15)
    assert (result.returncode == 0) == success and result.stdout, result
    return json.loads(result.stdout)


def verified(status, name, marks, paths, cleanup="complete"):
    assert status["verified"] and status["selection"] == name, status
    assert status["cleanup"] == cleanup, status
    report = status["report"]
    assert report["ownership"] == "verified" and report["compatibility"] == "assumed", report
    assert report["interface"] == name[0] and report["resources"]["mark"] == marks[name], report
    assert report["resources"]["table"] == (708 if name[0] == "b" else 707), report
    assert [f["effective"] for f in report["families"]] == [
        "ambient" if path == "wg0" else "direct" for path in paths], report


def sample(app, family):
    dst = wire.endpoint(wire.PUBLIC, family, wire.OPEN)
    return json.loads(wire.request(app, family, "sample", dst))


def hold(peer, app, mark, paths):
    for family in wire.FAMILIES:
        wire.check(peer, app, family, "hold", wire.PUBLIC, paths[int(family == "v6")])
        assert json.loads(wire.request(app, family, "held-marks", None)) == [mark, mark]


def retired(peer, app, mark):
    # A cached socket may fail or use ambient routing. Neither old nor new
    # direct ingress is acceptable after verified retirement in this fixture.
    for family in wire.FAMILIES:
        assert json.loads(wire.request(app, family, "held-marks", None)) == [mark, mark]
        dst = wire.endpoint(wire.PUBLIC, family, wire.OPEN)
        for mode in ("retain", "delayed"):
            before = wire.counters(peer)
            result = wire.request(app, family, mode, dst)
            after = wire.counters(peer)
            assert result and all(before[p] == after[p] for p in ("pa", "pb")), (
                family, mode, mark, result, before, after)
            if result.startswith("ok "):
                assert after["wg0"] > before["wg0"], result


def routes(mark, paths, old_marks):
    for flag, dst, path in zip(("-4", "-6"), wire.PUBLIC, paths):
        rules = json.loads(wire.ip(flag, "-j", "rule"))
        for value in (mark, *old_marks):
            route, = json.loads(wire.ip(flag, "-j", "route", "get", dst, "mark", hex(value)))
            expected = path if value == mark else "wg0"
            assert route["dev"] == {"pa": "a", "pb": "b", "wg0": "wg0"}[expected], route
            matches = [r for r in rules if int(r.get("fwmark", "0"), 0) == value]
            if expected == "wg0":
                assert not matches and "encap" not in route, (route, matches)
            else:
                assert route["encap"]["encap_type"] == "bpf"
                assert len(matches) == 2 and matches[0]["table"] == "main", matches
                assert matches[1]["table"] == route["table"], matches


def concurrent(app, process, old, new, target):
    count = 0
    published = False
    previous_old = None
    next_source, old_source = (wire.CLIENT_B, wire.CLIENT_A) if target == "b" else (wire.CLIENT_A, wire.CLIENT_B)
    end = time.monotonic() + 15
    while process.poll() is None:
        assert time.monotonic() < end, "switch did not finish"
        mark, result = sample(app, "v4")
        # A socket created before publication may send after retirement.
        # Its traffic in that case is not evidence of failed publication.
        assert mark in (old, new), (mark, result)
        if mark == new:
            published = True
            assert result.startswith(f"ok peer-saw=[{next_source[0]}]:"), result
        else:
            assert not published, "mark reverted after publication"
            if previous_old is not None:
                # Another old-mark creation proves the preceding request
                # finished before publication, not during retirement.
                assert previous_old.startswith(f"ok peer-saw=[{old_source[0]}]:"), previous_old
            previous_old = result
        count += 1
    assert previous_old is not None and published, "did not sample both generations"
    return count


def launch_during_switch(old, new):
    result, status = direct.request("import socket; print(socket.socket().getsockopt(socket.SOL_SOCKET, socket.SO_MARK))")
    if result.returncode == 125:
        assert not result.stdout, result
        return "refused"
    assert result.returncode == 0, result
    reported = json.loads(status[status.index(b"{"):])["resources"]["mark"]
    actual = int(result.stdout)
    # Publication may occur between gate release and the target's socket().
    assert (reported, actual) in ((old, old), (old, new), (new, new)), (reported, actual)
    return f"{reported:#x}/{actual:#x}"


@contextmanager
def mounted(path, readonly=False):
    assert os.stat("/proc/self/ns/mnt") != os.stat("/proc/1/ns/mnt")
    subprocess.run(["mount", "--bind", path, path], check=True)
    try:
        if readonly:
            subprocess.run(["mount", "-o", "remount,bind,ro", path], check=True)
        yield
    finally:
        subprocess.run(["umount", path], check=True)


def check_active(peer, app, name, marks, paths, old_marks):
    with live.pinned_entry("mark", ctypes.c_uint32()) as read:
        assert read() == marks[name]
    verified(admin("--status", "guest"), name, marks, paths)
    routes(marks[name], paths, old_marks)
    for family in wire.FAMILIES:
        mark, result = sample(app, family)
        assert mark == marks[name] and result.startswith("ok "), (family, mark, result)
    wire.matrix(peer, app, *paths)
    with wire.application("direct") as (fresh, status):
        report = json.loads(status[status.index(b"{"):])
        assert report["resources"]["mark"] == marks[name], report
        wire.check(peer, fresh, "v4", "first", wire.PUBLIC, paths[0])
    for policy in (None, "host"):
        with wire.application(policy) as (ordinary, _):
            for family in wire.FAMILIES:
                wire.check(peer, ordinary, family, "first", wire.PUBLIC, "wg0")


def exercise(peer, marks, single):
    a = A
    b = ("pb", "wg0") if single else B
    with direct.service("--owner", "guest") as supervisor, direct.service("--broker") as broker:
        child = live.worker(supervisor)
        assert child
        with wire.application("direct") as (app, _):
            check_active(peer, app, "a1", marks, a, [])
            for args in (("--switch", "guest", "b1"), ("--status", "guest")):
                result = subprocess.run([wire.BINARY, *args], capture_output=True,
                                        timeout=5, **direct.USER)
                assert result.returncode == 125 and not result.stdout, result
            assert sample(app, "v4")[0] == marks["a1"]
            print("PASS ordinary launch authority cannot change policy or read administrative status")
            used = []
            for old, old_paths, new, paths in (("a1", a, "b1", b), ("b1", b, "a2", a)):
                hold(peer, app, marks[old], old_paths)
                with ThreadPoolExecutor(1) as pool, subprocess.Popen(
                        [wire.BINARY, "--switch", "guest", new],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                    launch = pool.submit(launch_during_switch, marks[old], marks[new])
                    samples = concurrent(app, proc, marks[old], marks[new], new[0])
                    output, err = proc.communicate(timeout=5)
                    assert proc.returncode == 0, (output, err)
                    verified(json.loads(output), new, marks, paths)
                    print("concurrent admission:", launch.result(timeout=12))
                used.append(marks[old])
                assert broker.poll() is None and live.worker(supervisor) == child
                retired(peer, app, marks[old])
                check_active(peer, app, new, marks, paths, used)
                assert wire.request(app, "v4", "swap-held", None) == "swapped"
                print(f"PASS {old} -> {new} {paths}, {samples} concurrent sockets, retained marks retired")
            # The first A descriptors are still alive when the A slot is reused.
            retired(peer, app, marks["a1"])
            for name in ("b1", "a1"):
                verified(admin("--switch", "guest", name, success=False), "a2", marks, a)
            routes(marks["a2"], a, used)
            wire.check(peer, app, "mapped", "first", wire.PUBLIC, "pa")
            print("PASS exhausted selections cannot reuse issued marks; verified active policy survives")


def faults(peer, marks):
    reviewed = inventory.CONFIG.read_text()
    try:
        # A nonempty review with one missing assumption is valid syntax,
        # but insufficient authority to start the named policy.
        lines = reviewed.splitlines(keepends=True)
        lines.pop(next(i for i, line in enumerate(lines) if line.startswith('"socket-writers"')))
        inventory.CONFIG.write_text("".join(lines))
        refusal = direct.refused_service("--owner", "guest")
        assert b"byway --plan a1" in refusal, refusal
    finally:
        inventory.CONFIG.write_text(reviewed)
    print("PASS unreviewed selection refuses before issuance and identifies the named plan")
    with direct.service("--owner", "guest"), direct.service("--broker"), \
            wire.application("direct") as (app, _):
        baseline = inventory.snapshot()
        with mounted(PINS, readonly=True):
            failed = admin("--switch", "guest", "b1", success=False)
            verified(failed, "a1", marks, A)
            assert inventory.snapshot() == baseline
            wire.check(peer, app, "v6", "first", wire.PUBLIC, "pa")
        verified(admin("--switch", "guest", "b1", success=False), "a1", marks, A)
        check_active(peer, app, "a1", marks, A, [marks["b1"]])
        print("PASS failed staging preserves old policy and consumes the failed mark")


def incomplete(peer, marks):
    with direct.service("--owner", "guest"), direct.service("--broker"), \
            wire.application("direct") as (app, _):
        old = list(PINS.glob("bw*_prog"))
        assert len(old) == 2
        with ExitStack() as stack:
            # A self-bind keeps the verified pin identity but unlink gets
            # EBUSY, a definite no-effect failure after routing retirement.
            for path in old:
                stack.enter_context(mounted(path))
            result = subprocess.run([wire.BINARY, "--switch", "guest", "b1"],
                                    capture_output=True, timeout=15)
            assert result.stdout, result
            verified(json.loads(result.stdout), "b1", marks, B, "incomplete")
            time.sleep(1.2)
            verified(admin("--status", "guest"), "b1", marks, B, "incomplete")
            assert all(p.exists() for p in old)
            routes(marks["b1"], B, [marks["a1"]])
            wire.check(peer, app, "v4", "first", wire.PUBLIC, "pb")
            verified(admin("--switch", "guest", "a2", success=False), "b1", marks, B, "incomplete")
        live.wait_for("verified cleanup retry", lambda: not any(p.exists() for p in old))
        check_active(peer, app, "b1", marks, B, [marks["a1"]])
        verified(admin("--switch", "guest", "a2"), "a2", marks, A)
        print("PASS verified new path survives busy retirement pins; cleanup precedes slot reuse")


def interrupted(peer, marks, published):
    with direct.service("--owner", "guest") as supervisor, direct.service("--broker"), \
            wire.application("direct") as (app, _), live.pinned_entry("mark", ctypes.c_uint32()) as read:
        child = live.worker(supervisor)
        assert child and read() == marks["a1"]
        record, = Path("/run/byway").glob(f"issued-*-{marks['a1']:08x}.json")
        hold(peer, app, marks["a1"], A)
        with subprocess.Popen([wire.BINARY, "--switch", "guest", "b1"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            end = time.monotonic() + 8
            if published:
                while read() == marks["a1"]:
                    assert time.monotonic() < end and proc.poll() is None, "publication not observed"
            else:
                while json.loads(record.read_text())["Phase"] != "switch-prepared":
                    assert time.monotonic() < end and proc.poll() is None, "preparation not observed"
                # The worker must have passed checkpoint acknowledgement
                # and entered its post-checkpoint inventory scan.
                while not any(p.read_text().strip() for p in Path(f"/proc/{child}/task").glob("*/children")):
                    assert time.monotonic() < end and read() == marks["a1"], "missed final validation"
            os.kill(child, signal.SIGSTOP)
            with live.stopped(supervisor.pid):
                os.kill(child, signal.SIGKILL)
                name, paths, other = ("b1", B, "a1") if published else ("a1", A, "b1")
                assert read() == marks[name]
                state = json.loads(record.read_text())
                assert state["Phase"] == "switch-prepared", state["Phase"]
                print("interrupted checkpoint:", state["Phase"], name)
                time.sleep(1.1)
                live.lease_expired(peer, app)
            proc.communicate(timeout=10)
            assert proc.returncode != 0
        live.wait_for("replacement owner", lambda: live.worker(supervisor) not in (child, None))
        live.wait_for("verified replacement listener", lambda: subprocess.run(
            [wire.BINARY, "--status", "guest"], capture_output=True, timeout=5).returncode == 0)
        check_active(peer, app, name, marks, paths, [marks[other]])
        if published:
            retired(peer, app, marks["a1"])
        else:
            verified(admin("--switch", "guest", "b1", success=False), "a1", marks, A)
        print(f"PASS expired prepared checkpoint recovers {name} based on actual publication")


def uncertain(peer, marks):
    # Destructive: never repair lost ownership from the fixture's copy.
    with subprocess.Popen([wire.BINARY, "--owner", "guest"], stderr=subprocess.PIPE,
                          text=True) as supervisor, direct.service("--broker"):
        try:
            line = supervisor.stderr.readline().strip()
            assert line == "byway: owner guest ready", line
            with wire.application("direct") as (app, _):
                verified(admin("--switch", "guest", "b1"), "b1", marks, B)
                hold(peer, app, marks["b1"], B)
                record, = Path("/run/byway").glob(f"issued-*-{marks['a1']:08x}.json")
                with live.stopped(supervisor.pid):
                    child = live.worker(supervisor)
                    assert child
                    os.kill(child, signal.SIGKILL)
                    live.wait_for("dead worker", lambda: Path(f"/proc/{child}/stat").read_text().split()[2] == "Z")
                    # Preserve identical bytes but replace the witnessed file.
                    original = record.read_bytes()
                    temp = record.with_suffix(".replacement")
                    temp.write_bytes(original)
                    temp.chmod(0o600)
                    temp.replace(record)
                assert supervisor.wait(timeout=8) != 0
                time.sleep(1.1)
                live.lease_expired(peer, app)
                direct.refused()
                for args in (("--status", "guest"), ("--switch", "guest", "a2")):
                    result = subprocess.run([wire.BINARY, *args], capture_output=True, timeout=5)
                    assert result.returncode != 0 and not (
                        result.stdout and json.loads(result.stdout).get("verified")), result
                assert record.read_bytes() == original
                with live.pinned_entry("mark", ctypes.c_uint32()) as read:
                    assert read() == marks["b1"]
                print("PASS replacement of witnessed record refuses recovery, switching and admission")
        finally:
            if supervisor.poll() is None:
                supervisor.terminate()
            print(supervisor.communicate(timeout=10)[1].strip()[-500:])


TRIALS = {"dual": 0xb710, "single": 0xb720, "faults": 0xb730,
          "incomplete": 0xb740, "interrupted": 0xb750, "uncertain": 0xb760, "before": 0xb770,
          "guard-before": 0xb7e0, "guard-interrupted": 0xb7f0}


def run(peer, trial):
    guarded = trial.startswith("guard-")
    marks = configure(TRIALS[trial], trial == "single", policy_version=2 if guarded else 1)
    trial = trial.removeprefix("guard-")
    if trial == "uncertain":
        return uncertain(peer, marks)
    before = inventory.snapshot()
    if trial in ("dual", "single"):
        exercise(peer, marks, trial == "single")
    elif trial in ("interrupted", "before"):
        interrupted(peer, marks, trial == "interrupted")
    else:
        {"faults": faults, "incomplete": incomplete}[trial](peer, marks)
    assert inventory.snapshot() == before
    for name in ("config.toml", "policies.toml", "guest.toml"):
        wire.CONFIG.with_name(name).unlink()
    wire.CONFIG.parent.rmdir()
    print("PASS verified switch teardown restores network inventory")


if __name__ == "__main__":
    with wire.network() as peer:
        run(peer, sys.argv[1] if len(sys.argv) > 1 else "dual")
