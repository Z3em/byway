"""M1 black-box guest checks. Only invoke via run.sh on a disposable image."""

import errno
import json
import os
from pathlib import Path
import pty
import signal
import subprocess
import sys
import tempfile
import time


BIN = str(Path(sys.argv[1]).resolve())
CONFIG = Path("/etc/byway/config.toml")
USER = dict(user=65534, group=65534, extra_groups=[65533])
PYTHON = Path(sys.executable).resolve()
PROBE = """
import json, os, sys
from pathlib import Path
assert 'host' in Path('decision').read_text()
assert not any(int(n)>2 and os.path.exists('/proc/self/fd/'+n)
               for n in os.listdir('/proc/self/fd'))
status = dict(s.split(':', 1) for s in Path('/proc/self/status').read_text().splitlines())
assert status['NoNewPrivs'].strip() == '1'
assert all(int(status[k],16)==0 for k in ('CapPrm','CapEff','CapAmb'))
assert os.getresuid() == os.getresgid() == (65534,)*3
assert os.getgroups() == [65533]
assert os.environ['BYWAY_TEST'] == 'passed'
if sys.argv[1] == 'detach':
    assert os.getsid(0) == os.getpid()
    assert all(os.readlink('/proc/self/fd/'+str(i)) == '/dev/null' for i in range(3))
    Path('detached').touch()
else:
    print(json.dumps([sys.argv[1:], sys.stdin.read()]))
    print('app stderr', file=sys.stderr)
    sys.exit(37)
"""


def config(path=PYTHON, policy="host"):
    return f'version = 1\n[apps.probe]\npath = "{path}"\npolicy = "{policy}"\nuids = [65534]\n'


def run(*args, creds=USER, status=True, **kwargs):
    with open("decision", "wb") as out, open("/dev/null") as unrelated:
        fd = out.fileno()
        options = ["--status-fd", str(fd)] if status else []
        result = subprocess.run([BIN, *options, *args], input=b"stdin bytes\n",
                                capture_output=True, timeout=5, start_new_session=True,
                                pass_fds=(unrelated.fileno(), fd) if status else (),
                                **creds, **kwargs)
    return result, Path("decision").read_bytes()


def refuse(label, *args, **kwargs):
    result, report = run(*args, "-I", "-S", "-c", "open('unexpected','w').close()", **kwargs)
    assert result.returncode == 125 and not result.stdout and result.stderr, (label, result)
    assert not report and not Path("unexpected").exists(), label
    print("PASS refused", label)


def check():
    CONFIG.write_bytes(Path(__file__).with_name("example.toml").read_bytes())
    result, report = run("grep", "bytes", creds=dict(user=1000, group=1000, extra_groups=[]))
    assert result.returncode == 0 and result.stdout == b"stdin bytes\n" and b"host" in report
    print("PASS shipped example")
    os.environ.update(BYWAY_TEST="passed", USER="root", SUDO_UID="0")
    CONFIG.write_text(config())
    argv = ["", "--detach", "--status-fd", "-x", "two words", "$HOME", ";touch unexpected", "*", "雪"]
    result, report = run("probe", "-I", "-S", "-c", PROBE, *argv)
    assert result.returncode == 37 and result.stderr == b"app stderr\n", result
    assert json.loads(result.stdout) == [argv, "stdin bytes\n"]
    assert b"host" in report and not Path("unexpected").exists()
    print("PASS caller credentials, descriptors, literal argv, environment, cwd, status, streams and exit")
    result, _ = run("probe", "-I", "-S", "-c", "import os; os.kill(os.getpid(), 15)")
    assert result.returncode == -signal.SIGTERM
    print("PASS foreground signal termination")

    result, report = run("--detach", "probe", "-I", "-S", "-c", PROBE, "detach")
    assert result.returncode == 0 and not result.stdout and not result.stderr and b"host" in report
    deadline = time.monotonic() + 3
    while not Path("detached").exists():
        assert time.monotonic() < deadline, "detached app failed its checks"
        time.sleep(0.02)
    print("PASS detached session, null streams and credentials")

    refuse("root", "probe", creds={})
    refuse("unlisted UID", "probe", creds={**USER, "user": 65532})
    refuse("unknown app", "missing")
    refuse("missing headless status", "probe", status=False)
    refuse("closed status", "--status-fd", "99", "probe", status=False)
    with open("/dev/null", "rb") as readonly:
        result = subprocess.run([BIN, "--status-fd", str(readonly.fileno()), "probe",
                                 "-I", "-S", "-c", "open('unexpected','w').close()"],
                                pass_fds=(readonly.fileno(),), capture_output=True,
                                start_new_session=True, timeout=5, **USER)
        assert result.returncode == 125 and not Path("unexpected").exists()
    print("PASS failed status write prevents release")
    CONFIG.chmod(0o666)
    refuse("writable config", "probe")
    CONFIG.chmod(0o644)
    for name, text in [
        ("legacy", 'interface = "a"\napps = ["/usr/bin/echo"]'),
        ("direct", config(policy="direct")),
        ("unknown field", config() + "extra = true\n"),
        ("duplicate", config() + "policy = 'host'\n"),
        ("relative path", config("probe")),
        ("untrusted parent", config(Path.cwd() / "tool")),
    ]:
        CONFIG.write_text(text)
        refuse(name, "probe")

    # Validate file properties in a trusted directory before testing exec errors.
    broken = CONFIG.parent / "broken"
    CONFIG.write_text(config(broken))
    broken.symlink_to(PYTHON)
    refuse("symlink executable", "probe")
    broken.unlink()
    image = Path("/usr/bin/true").read_bytes()
    broken.write_bytes(image)
    broken.chmod(0o4755)
    refuse("setuid executable", "probe")
    broken.chmod(0o777)
    refuse("writable executable", "probe")
    broken.chmod(0o644)
    refuse("non-executable file", "probe")
    # A real ELF with an unavailable interpreter tests exec errors, not parsing.
    assert b"/lib" in image
    broken.write_bytes(image.replace(b"/lib", b"/zzz", 1))
    broken.chmod(0o755)
    for opts in ([], ["--detach"]):
        result, report = run(*opts, "probe")
        assert result.returncode == 125 and result.stderr and b"host" in report, result
    print("PASS foreground and detached exec failures")
    broken.unlink()

    CONFIG.write_text(config())
    pid, tty = pty.fork()
    if not pid:
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)
        os.execv(BIN, [BIN, "probe", "-I", "-S", "-c", "print('terminal-output')"])
    data = b""
    while b"terminal-output" not in data:
        try:
            part = os.read(tty, 1024)
        except OSError as exc:
            if exc.errno != errno.EIO:  # Linux returns EIO after the slave closes.
                raise
            break
        if not part:
            break
        data += part
    status = os.waitpid(pid, 0)[1]
    assert status == 0 and b"terminal-output" in data and b"host" in data.split(b"terminal-output")[0], (status, data)
    os.close(tty)
    print("PASS controlling terminal status before app output")


if __name__ == "__main__":
    if not __debug__ or os.getuid() or subprocess.call(["systemd-detect-virt", "--vm", "--quiet"]):
        sys.exit("Requires root in a disposable VM and assertions enabled")
    os.umask(0o022)
    CONFIG.parent.mkdir()
    try:
        with tempfile.TemporaryDirectory(dir="/run") as tmp:
            os.chdir(tmp)
            os.chown(tmp, 65534, 65534)
            Path("tool").write_bytes(Path("/usr/bin/true").read_bytes())
            Path("tool").chmod(0o755)
            check()
    finally:
        CONFIG.unlink(missing_ok=True)
        (CONFIG.parent / "broken").unlink(missing_ok=True)
        CONFIG.parent.rmdir()
