"""Root fixture supervisor; private records are not an admission protocol."""
import array
import contextlib
import ctypes
import json
import os
import pathlib
import re
import select
import signal
import socket
import subprocess
import tempfile
import time


IP = "/usr/sbin/ip"
NFT = "/usr/sbin/nft"


def check(ok, why):
    if not ok:
        raise RuntimeError(why)


def command(*args):
    return subprocess.check_output(args, timeout=1, text=True)


def snapshot():
    return tuple(command(IP, "-j", family, what, "show", *tail)
                 for family in ("-4", "-6") for what, tail in (("rule", ()), ("route", ("table", "all")))) + (
                     command(NFT, "-j", "list", "ruleset"),)


def pair():
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    a.settimeout(2)
    b.settimeout(2)
    return a, b


def readable(fd, timeout=0):
    p = select.poll()
    p.register(fd, select.POLLIN)
    events = p.poll(timeout)
    return bool(events and events[0][1] & select.POLLIN)


def exact_exit(fd, timeout=1500):
    check(readable(fd, timeout), "exact child did not exit")


def cleanup_child(pid, fd):
    try:
        if not readable(fd):
            send_signal(fd, signal.SIGKILL)
        exact_exit(fd)
        return os.waitpid(pid, 0)[1]
    finally:
        os.close(fd)


def send_signal(fd, sig):
    try:
        signal.pidfd_send_signal(fd, sig)
    except ProcessLookupError:
        pass  # The exact pidfd must still become readable before wait.


def fork_dropped(fn, *links):
    pid = os.fork()
    if pid != 0:
        return pid, os.pidfd_open(pid)  # unreaped direct child, cannot be reused
    try:
        keep = {s.fileno() for s in links}
        for raw in os.listdir("/proc/self/fd"):
            fd = int(raw)
            if fd > 2 and fd not in keep:
                try:
                    os.close(fd)
                except OSError:
                    pass
        os.setgroups([])
        os.setresgid(1000, 1000, 1000)
        os.setresuid(1000, 1000, 1000)
        fn(*links)
    except Exception as e:
        print(f"V10 witness dropped helper failed: {e}", flush=True)
        os._exit(1)
    os._exit(0)


def holder(ctrl, transfer):
    size = array.array("i").itemsize
    data, anc, flags, _ = transfer.recvmsg(1, socket.CMSG_SPACE(size), socket.MSG_CMSG_CLOEXEC)
    check(data == b"H" and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) and
          len(anc) == 1 and anc[0][:2] == (socket.SOL_SOCKET, socket.SCM_RIGHTS) and
          len(anc[0][2]) == size, "bad private handoff")
    fds = array.array("i")
    fds.frombytes(anc[0][2])
    with socket.socket(fileno=fds[0]) as conn:
        conn.settimeout(1.5)
        ctrl.sendall(b"received")
        check(ctrl.recv(16) == b"send", "missing holder direction")
        conn.sendall(b"holder-only")
        check(conn.recv(32) == b"opener-dead", "transport unusable after opener exit")
        ctrl.sendall(b"usable")
        check(ctrl.recv(16) == b"exit", "holder exited early")


def opener(endpoint, ctrl, transfer):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(1.5)
        conn.connect(endpoint)
        check(transfer.sendmsg([b"H"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                        array.array("i", [conn.fileno()]))]) == 1, "handoff send")
        check(ctrl.recv(16) == b"exit", "opener exited early")
    # Original copy closed before process exit.


def record(ctl):
    text = ctl.recv(256)
    check(0 < len(text) < 256, "missing or overlong root witness record")
    return text.decode("ascii")


def peer(ctl):
    m = re.fullmatch(r"peer_ready (/run/byway-v10-witness\.[0-9]+/peer)", record(ctl))
    check(m is not None, "invalid witness endpoint")
    endpoint = m[1]
    with contextlib.ExitStack() as stack:
        a, b, h, hh, o, oo = [stack.enter_context(x) for x in (*pair(), *pair(), *pair())]
        hp, hf = fork_dropped(holder, hh, a)
        try:
            op, of = fork_dropped(lambda c, t: opener(endpoint, c, t), oo, b)
            try:
                for s in (a, b, hh, oo):
                    s.close()
                check(record(ctl) == f"peer_captured {op}", "wrong connect-time opener")
                check(h.recv(32) == b"received" and not readable(of) and not readable(hf), "handoff not synchronized")
                o.sendall(b"exit")
                exact_exit(of)
                h.sendall(b"send")
                check(h.recv(32) == b"usable" and not readable(hf), "exact holder not live at usable transport")
                check(record(ctl) == "peer_opener_dead_transport_usable", "retained opener not independently observed dead")
                h.sendall(b"exit")
                exact_exit(hf)
            finally:
                check(cleanup_child(op, of) == 0, "opener exit status")
        finally:
            check(cleanup_child(hp, hf) == 0, "holder exit status")
    print("V10 prerequisite: exact opener exited, exact holder live on usable transport", flush=True)
    return pathlib.Path(endpoint).parent


def exact_daemon(pid, pfd):
    # Popen's unreaped direct child cannot reuse this numeric PID. Bracket
    # the PPID and pinned image observation with its retained live pidfd.
    check(not readable(pfd), "daemon exited before identity observation")
    proc = pathlib.Path(f"/proc/{pid}")
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    check(int(fields[1]) == os.getpid() and os.path.samefile(proc / "exe", "/mnt/byway") and
          not readable(pfd), "not the witness supervisor's exact live pinned daemon")


def pending(ctl, daemon_pid, daemon_pfd):
    m = re.fullmatch(r"pending ([1-9][0-9]*) ([1-9][0-9]*) (/sys/fs/cgroup/byway-v9\.[0-9a-f]{32}/direct)", record(ctl))
    check(m is not None, "missing exact pending rendezvous")
    pid, deadline = int(m[1]), int(m[2])
    group = pathlib.Path(m[3])
    exact_daemon(daemon_pid, daemon_pfd)
    fd = os.pidfd_open(pid)
    try:
        proc = pathlib.Path(f"/proc/{pid}")
        fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        # This is stub -> daemon. exact_daemon separately proves daemon -> Python.
        check(int(fields[1]) == daemon_pid and not readable(fd), "not an exact live daemon child")
        check(os.path.samefile(proc / "exe", "/mnt/v10-stub") and
              (proc / "cgroup").read_text() == "0::" + str(group).removeprefix("/sys/fs/cgroup") + "\n" and
              (group / "cgroup.procs").read_text() == f"{pid}\n", "wrong pinned stub or exact placement")
        check(os.path.samefile("/proc/self/ns/net", f"/proc/{daemon_pid}/ns/net") and
              os.path.samefile("/proc/self/ns/net", proc / "ns/net"), "topology stimulus outside daemon namespace")
        before = time.monotonic_ns()
        check(before < deadline, "expired before topology stimulus")
        command(IP, "-6", "addr", "change", "2001:db8:10::2/64", "dev", "direct",
                "nodad", "valid_lft", "forever", "preferred_lft", "0")
        reply = re.fullmatch(r"watch_gate_closed_reaped ([1-9][0-9]*) ([1-9][0-9]*)", record(ctl))
        check(reply and before <= int(reply[1]) < deadline == int(reply[2]), "not a pre-expiry watch close")
        exact_exit(fd)
        changed = json.loads(command(IP, "-j", "-6", "addr", "show", "dev", "direct"))
        check(any(a.get("local") == "2001:db8:10::2" and a.get("preferred_life_time") == 0
                  for link in changed for a in link.get("addr_info", [])), "missing deliberate topology delta")
    finally:
        os.close(fd)
    print("V10 prerequisite: pinned pending child, watch close before release/expiry, exact reap", flush=True)
    return group


def main():
    before = snapshot()
    supervisor, child = pair()
    # fd 3 is the outer netns; install the private control socket at fd 4.
    ctl = supervisor.dup()
    ctl.settimeout(2)
    supervisor.close()
    os.dup2(child.fileno(), 4, inheritable=True)
    child.close()
    with ctl, tempfile.TemporaryFile() as log:
        parent = os.getpid()
        libc = ctypes.CDLL(None)

        def parent_death():
            if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != parent:
                os._exit(125)

        p = subprocess.Popen(("/mnt/byway", "-config", "/mnt/launch-preflight.toml"),
                             pass_fds=(3, 4), stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                             preexec_fn=parent_death)
        os.close(4)
        pfd = os.pidfd_open(p.pid)
        try:
            exact_daemon(p.pid, pfd)
            directory = peer(ctl)
            group = pending(ctl, p.pid, pfd)
            exact_exit(pfd)
            check(p.wait(timeout=1) == 1, "daemon must stop on topology fault")
            text = os.pread(log.fileno(), 65537, 0).decode()
            check("state=gate_closed admission=unwired" in text and "topology-change notification" in text and
                  "state=cleanup verified=true admission=unwired" in text and
                  "state=verification_pending" not in text and "state=verified_without_permit" not in text,
                  "verification started or incomplete daemon cleanup")
            check(not directory.exists() and not group.parent.exists() and
                  not list(pathlib.Path("/run").glob("byway-v10-witness.*")) and
                  not list(pathlib.Path("/sys/fs/cgroup").glob("byway-v9.*")) and snapshot() == before,
                  "endpoint/group residue or routing and foreign nft baseline changed")
            for name in ("/run/byway-v7", "/run/byway-v10"):
                check(not os.path.lexists(name), "real admission appeared")
            print("V10 prerequisite: independent cleanup and foreign baseline verified, admission unwired", flush=True)
        finally:
            if not readable(pfd):
                send_signal(pfd, signal.SIGTERM)
                if not readable(pfd, 1000):
                    send_signal(pfd, signal.SIGKILL)
            exact_exit(pfd)
            p.wait(timeout=1)
            os.close(pfd)
            print(os.pread(log.fileno(), 65537, 0).decode(errors="replace"), end="", flush=True)


if __name__ == "__main__":
    main()
