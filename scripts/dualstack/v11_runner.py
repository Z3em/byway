"""Root witness for the two fixed offline desktop downloads."""
import contextlib
import ctypes
import os
from pathlib import Path
import re
import runpy
import select
import signal
import subprocess
import tempfile
import time


ev = runpy.run_path("/mnt/v11_evidence.py")
check = ev["check"]
IP, NFT = "/usr/sbin/ip", "/usr/sbin/nft"
SOCKET = Path("/run/byway-v11/launch")
CROOT = Path("/sys/fs/cgroup")


def command(*args, fds=()):
    return subprocess.check_output(args, timeout=1, pass_fds=fds)


def baseline():
    return (command(IP, "-j", "-4", "route", "show", "table", "all"),
            command(IP, "-j", "-6", "route", "show", "table", "all"),
            command(IP, "-j", "-4", "rule", "show"),
            command(IP, "-j", "-6", "rule", "show"), command(NFT, "-j", "list", "ruleset"),
            command("/usr/bin/nsenter", "--net=/proc/self/fd/4", "--", IP, "-j", "addr", "show", fds=(4,)))


def expired(fd, ms=0):
    p = select.poll()
    p.register(fd, select.POLLIN)
    flags = p.poll(ms)
    if not flags:
        return False
    check(flags[0][1] & select.POLLIN, "unexpected pidfd events")
    return True


class Child:
    def __init__(self, argv, *, log=None, fds=()):
        parent = os.getpid()
        libc = ctypes.CDLL(None)

        def parent_death():
            if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != parent:
                os._exit(125)

        self.proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                     stdout=log if log is not None else subprocess.DEVNULL,
                                     stderr=log if log is not None else subprocess.DEVNULL,
                                     pass_fds=fds, preexec_fn=parent_death)
        self.pid = self.proc.pid
        self.pfd = os.pidfd_open(self.pid)

    def live(self):
        return not expired(self.pfd)

    def finish(self, timeout=1000):
        check(expired(self.pfd, timeout), "exact child did not exit in time")
        return self.proc.wait(timeout=1)

    def close(self):
        try:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                if expired(self.pfd):
                    break
                try:
                    signal.pidfd_send_signal(self.pfd, sig)
                except ProcessLookupError:
                    pass
                if expired(self.pfd, 1000):
                    break
            self.finish()
        finally:
            os.close(self.pfd)


def logtext(log):
    data = os.pread(log.fileno(), 65537, 0)
    check(len(data) <= 65536, "fixture log exceeded bound")
    return data.decode("utf-8", "strict")


def await_value(get, alive, seconds, label):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = get()
        if value is not None:
            return value
        check(alive(), f"exact process exited while waiting for {label}")
        time.sleep(.01)
    raise RuntimeError(f"timeout waiting for {label}")


def exact_daemon(c):
    check(c.live(), "daemon not live")
    proc = Path("/proc") / str(c.pid)
    status = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    check(int(status[1]) == os.getpid() and os.path.samefile(proc / "exe", "/mnt/byway") and
          os.path.samefile(proc / "ns/net", "/proc/self/ns/net") and c.live(),
          "not the witness's exact daemon in the fixed namespace")
    return proc


def http_record(log, case):
    device, src = ("hostpolp", "198.51.100.2") if case == "ordinary" else ("directp", "203.0.113.2")
    rows = re.findall(rf"(?m)^V8 event=http case={case} device={device} source={re.escape(src)} "
                      rf"sport=([1-9][0-9]{{0,4}}) destination=192\.0\.2\.99:39666 request=exact$", logtext(log))
    check(len(rows) <= 1, "duplicate peer HTTP evidence")
    if rows:
        port = int(rows[0])
        check(port <= 65535, "invalid peer port")
        return (src, port), ev["ENDPOINT"]
    return None


def observe(case, peer_log, peer, root, supervisor, member, work):
    wire = await_value(lambda: http_record(peer_log, case),
                       lambda: peer.live() and supervisor.live(), 33 if case == "shortcut" else 7, case + " HTTP")
    if case == "shortcut":
        proc = exact_daemon(supervisor)
        pids = ev["children"](proc)
        check(len(pids) == 1, "expected exactly one daemon-owned workflow")
        parent, direct = pids[0], True
    else:
        parent, direct = root, False
    pid, original = ev["audit"](parent, supervisor.pid if direct else os.getpid(), member, wire, direct,
                                lambda fd: not expired(fd))
    method = "conntrack-zone0" if direct else "equality"
    print(f"V11 event=curl case={case} parent={parent} pid={pid} original={original[0][0]}:{original[0][1]}->192.0.2.99:39666 "
          f"wire={wire[0][0]}:{wire[0][1]}->192.0.2.99:39666 correlation={method} pinned=true dropped=true",
          flush=True)
    # The peer, not the daemon, waits for independent socket-path evidence.
    with (work / ("curl-" + case)).open("x") as ack:
        ack.write("audited\n")


def main():
    check(not os.path.lexists(SOCKET.parent) and not list(CROOT.glob("byway-v9.*")), "stale admission or group")
    ambient = Path("/proc/self/cgroup").read_text()
    before = baseline()
    print("V11 event=before admission=absent", flush=True)
    with contextlib.ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="byway-v11-")))
        peer_log = stack.enter_context(tempfile.TemporaryFile())
        daemon_log = stack.enter_context(tempfile.TemporaryFile())
        stack.callback(lambda: print(logtext(daemon_log), end="", flush=True))
        stack.callback(lambda: print(logtext(peer_log), end="", flush=True))
        peer = Child(("/usr/bin/nsenter", "--net=/proc/self/fd/4", "--", "/usr/bin/python3", "-I", "-S",
                      "/mnt/launch-v8-peer.py", "launch-v8-peer", str(work / "done")), log=peer_log, fds=(4,))
        stack.callback(peer.close)
        await_value(lambda: True if "DUALSTACK event=peer_ready\n" in logtext(peer_log) else None,
                    peer.live, 3, "peer startup")
        daemon = Child(("/mnt/byway", "-config", "/mnt/launch-offline.toml"), log=daemon_log, fds=(3,))
        stack.callback(daemon.close)

        def ready():
            m = re.search(r"(?m)\bstate=listening group=(/sys/fs/cgroup/byway-v9\.[0-9a-f]{32}/direct)$",
                          logtext(daemon_log))
            if m and SOCKET.is_socket():
                exact_daemon(daemon)
                path = Path(m[1])
                check(list(CROOT.glob("byway-v9.*")) == [path.parent] and
                      (path / "cgroup.procs").read_text() == "", "unexpected initial direct group")
                return path
            return None

        group = await_value(ready, daemon.live, 5, "listener")
        print("V11 event=ordinary_ready capture=ordinary", flush=True)
        ordinary = Child(("/usr/bin/setpriv", "--reuid=1000", "--regid=1000", "--clear-groups",
                          "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all", "--no-new-privs",
                          "/usr/bin/env", "-i", "XDG_RUNTIME_DIR=/run/user/1000", "WAYLAND_DISPLAY=wayland-0",
                          "/mnt/v11-workflow"))
        stack.callback(ordinary.close)
        observe("ordinary", peer_log, peer, ordinary.pid, ordinary, ambient, work)
        check(ordinary.finish(12500) == 0, "ordinary workflow did not complete")
        check(daemon.live() and SOCKET.is_socket() and (group / "cgroup.procs").read_text() == "",
              "ordinary workflow touched protected admission or placement")
        print("V11 event=shortcut_ready capture=direct launch=gio", flush=True)
        observe("shortcut", peer_log, peer, None, daemon, f"0::/{group.relative_to(CROOT).as_posix()}\n", work)
        check(daemon.finish(18500) == 0, "protected workflow did not complete and drain")
        text = logtext(daemon_log)
        states = re.findall(r'(?m)\bmsg="offline launch" state=([a-z]+)', text)
        check(states == ["before", "listening", "released", "drained", "cleanup"] and
              "state=cleanup verified=true" in text, "unexpected lifecycle or cleanup")
        (work / "done").touch(exist_ok=False)
        check(peer.finish(2000) == 0 and logtext(peer_log).count("V8 event=peer_done count=2") == 1,
              "peer did not complete the exact two-case matrix")
        check(not os.path.lexists(SOCKET.parent) and not os.path.lexists("/run/byway-v7") and
              not list(CROOT.glob("byway-v9.*")) and not group.parent.exists() and baseline() == before,
              "independent owned-only cleanup failed or foreign state changed")
        print("V11 event=closed_clean admission=absent foreign=unchanged", flush=True)


if __name__ == "__main__":
    main()
