"""Independent kernel readback. Does not publish policy or place processes."""
import ctypes
import json
import os
import pathlib
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import time


ROOT = pathlib.Path("/sys/fs/cgroup")
PREFIX = "byway-v9."
NFT_PREFIX = "byway_m1_v1_"
ADMISSION = pathlib.Path("/run/byway-v7")
IP = "/usr/sbin/ip"
NFT = "/usr/sbin/nft"


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def cmd(*args):
    return subprocess.check_output(args, timeout=1, text=True)


def report(phase, event):
    require(not ADMISSION.exists() and not ADMISSION.is_symlink(), "admission appeared")
    print(f"V9 witness phase={phase} event={event} admission=absent", flush=True)


def routes(family):
    return json.loads(cmd(IP, "-j", family, "route", "show", "table", "all"))


def rules(family):
    return json.loads(cmd(IP, "-j", family, "rule", "show"))


def nft():
    return [row for row in json.loads(cmd(NFT, "-j", "list", "ruleset"))["nftables"]
            if "metainfo" not in row]


def snapshot():
    return routes("-4"), routes("-6"), rules("-4"), rules("-6"), nft()


def owned_routes(rows, table):
    return [r for r in rows if str(r.get("table")) == table]


def owned_rules(rows, table, priority):
    return [r for r in rows if str(r.get("table")) == table or r.get("priority") == priority]


def effective_hooks(path):
    # Linux amd64 bpf_attr BPF_PROG_QUERY; independent of daemon process FDs.
    ids = (ctypes.c_uint32 * 2)()
    attr = ctypes.create_string_buffer(152)
    with group_fd(path) as fd:
        struct.pack_into("<III", attr, 0, fd, 2, 1)
        struct.pack_into("<QI", attr, 16, ctypes.addressof(ids), len(ids))
        libc = ctypes.CDLL(None, use_errno=True)
        rc = libc.syscall(ctypes.c_long(321), ctypes.c_long(16), ctypes.byref(attr), ctypes.c_long(len(attr)))
        if rc != 0:
            raise OSError(ctypes.get_errno(), "effective hook query")
    count = struct.unpack_from("<I", attr, 24)[0]
    require(count <= 2, "excess effective hooks")
    return list(ids)[:count]


class group_fd:
    def __init__(self, path):
        self.path = path

    def __enter__(self):
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        return self.fd

    def __exit__(self, *_):
        os.close(self.fd)


def groups():
    return [p for p in ROOT.iterdir() if p.name.startswith(PREFIX)]


def path(family, dest, mark=None):
    args = () if mark is None else ("mark", mark)
    rows = json.loads(cmd(IP, "-j", family, "route", "get", dest, *args))
    require(len(rows) == 1, "ambiguous lookup")
    return rows[0]


def check_path(family, dest, mark, dev, source, gateway):
    r = path(family, dest, mark)
    require((r.get("dev"), r.get("prefsrc"), r.get("gateway")) == (dev, source, gateway),
            f"unexpected kernel lookup family={family} mark={mark}")


def ready(line, pid, before):
    m = re.search(r"\bgroup=(/sys/fs/cgroup/byway-v9\.([0-9a-f]{32})/direct) "
                  r"nft_table=(byway_m1_v1_\2) program_id=([1-9][0-9]*)$", line)
    require(m is not None, "malformed daemon ready event")
    group, table, program = pathlib.Path(m[1]), m[3], int(m[4])
    require(groups() == [group.parent] and list(group.parent.iterdir()).count(group) == 1,
            "unexpected group reservation")
    for path in (group.parent, group):
        st = path.lstat()
        require(st.st_uid == st.st_gid == 0 and not st.st_mode & 0o022 and
                not (path / "cgroup.procs").read_text(), "unprotected or populated cgroup")
    require(effective_hooks(group) == [program], "effective hook ID disagrees")
    infos = []
    for p in pathlib.Path(f"/proc/{pid}/fdinfo").iterdir():
        try:
            infos.append(p.read_text())
        except FileNotFoundError:
            pass
    require(sum(bool(re.search(rf"(?m)^prog_id:\s*{program}$", v) and
                     re.search(r"(?m)^link_type:\s*cgroup$", v)) for v in infos) == 1,
            "no exact daemon-owned cgroup link FD")
    r4, r6, q4, q6, n = snapshot()
    for rows, tableid, device, gw, src in (
            (r4, "1717", "direct", "203.0.113.1", "203.0.113.2"),
            (r6, "1718", "direct", "2001:db8:10::1", "2001:db8:10::2")):
        own = owned_routes(rows, tableid)
        dest = "default" if tableid == "1717" else "2001:db8:99::1"
        require(len(own) == 1 and (own[0].get("dst", "").removesuffix("/128"), own[0].get("dev"), own[0].get("gateway"),
                                  own[0].get("prefsrc")) == (dest, device, gw, src), "wrong owned route")
    for rows, tableid, prio, mark, mask in (
            (q4, "1717", 217, "0x100", "0x300"), (q6, "1718", 218, "0x10000", "0xffffffff")):
        own = owned_rules(rows, tableid, prio)
        require(len(own) == 1 and own[0].get("iif") == "lo" and own[0].get("fwmark") == mark and
                own[0].get("fwmask", "0xffffffff") == mask and own[0].get("priority") == prio and
                str(own[0].get("table")) == tableid, "wrong owned rule")
    own = [entry for entry in n if any(v.get("table", v.get("name")) == table for v in entry.values())]
    chains = {e["chain"]["name"]: e["chain"] for e in own if "chain" in e}
    require(set(chains) == {"output", "postrouting"} and
            (chains["output"].get("type"), chains["output"].get("hook"), chains["output"].get("prio")) ==
            ("route", "output", -90) and
            (chains["postrouting"].get("type"), chains["postrouting"].get("hook"), chains["postrouting"].get("prio")) ==
            ("nat", "postrouting", 90), "wrong IPv4 hooks")
    exprs = {c: json.dumps([e["rule"]["expr"] for e in own if "rule" in e and e["rule"]["chain"] == c])
             for c in chains}
    require('"socket"' in exprs["output"] and '"cgroupv2"' in exprs["output"] and
            '"snat"' in exprs["postrouting"] and '"203.0.113.2"' in exprs["postrouting"],
            "missing socket-cgroup or SNAT policy")
    require([e for e in n if e not in own] == before[4], "foreign nft changed while active")
    check_path("-4", "192.0.2.99", None, "hostpol", "198.51.100.2", "198.51.100.1")
    check_path("-4", "192.0.2.99", "0x100", "direct", "203.0.113.2", "203.0.113.1")
    check_path("-6", "2001:db8:99::1", None, "hostpol", "2001:db8:20::2", "2001:db8:20::1")
    check_path("-6", "2001:db8:99::1", "0x10000", "direct", "2001:db8:10::2", "2001:db8:10::1")
    return group


def run(phase):
    before = snapshot()
    require(not groups() and not owned_routes(before[0], "1717") and not owned_routes(before[1], "1718")
            and not owned_rules(before[2], "1717", 217) and not owned_rules(before[3], "1718", 218),
            "dirty backend witness baseline")
    report(phase, "before")
    with tempfile.TemporaryFile() as log:
        parent = os.getpid()
        libc = ctypes.CDLL(None, use_errno=True)

        def parent_death():
            # This witness is single-threaded. If exact pidfd acquisition
            # fails or the witness dies, do not leave a daemon running.
            if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != parent:
                os._exit(125)

        child = subprocess.Popen(("/mnt/byway", "-config", "/mnt/protected.toml"),
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                 pass_fds=(3,), preexec_fn=parent_death)
        try:
            fd = os.pidfd_open(child.pid)
        except OSError:
            print(os.pread(log.fileno(), 65537, 0).decode("utf-8", "replace"), end="", flush=True)
            raise
        try:
            poll = select.poll()
            poll.register(fd, select.POLLIN)

            def read_log():
                return os.pread(log.fileno(), 65537, 0).decode("utf-8", "strict")

            start = time.monotonic()
            event = None
            while time.monotonic() - start < 4:
                lines = [line for line in read_log().splitlines() if "state=ready admission=unwired" in line]
                if len(lines) == 1:
                    event = lines[0]
                    break
                if poll.poll(20):
                    break
            require(event is not None and not poll.poll(0), "daemon did not remain ready")
            group = ready(event, child.pid, before)
            report(phase, "ready")
            require(not poll.poll(0) and "state=closed" not in read_log(), "daemon closed before witness stimulus")
            if phase == "fault":
                # Topology-only stimulus. It does not edit either reserved
                # policy table and is never an input granting readiness.
                cmd(IP, "-6", "addr", "change", "2001:db8:10::2/64", "dev", "direct",
                    "nodad", "valid_lft", "forever", "preferred_lft", "0")
                changed = json.loads(cmd(IP, "-j", "-6", "addr", "show", "dev", "direct"))
                require(any(a.get("local") == "2001:db8:10::2" and a.get("preferred_life_time") == 0
                            for link in changed for a in link.get("addr_info", [])), "fault was not observed")
            else:
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            require(bool(poll.poll(4000)), "daemon did not stop after requested transition")
            rc = child.wait(timeout=1)
            text = read_log()
            want_rc = 1 if phase == "fault" else 0
            states = [re.search(r"\bstate=([a-z]+)", line)[1] for line in text.splitlines()
                      if 'msg="protected backend"' in line and "state=" in line]
            require(rc == want_rc and states == ["before", "ready", "closed", "cleanup"] and
                    "state=closed admission=unwired" in text and "state=cleanup verified=true" in text,
                    "unexpected closure/cleanup record")
            if phase == "fault":
                require("protected policy invalidated" in text and
                        ("topology-change notification" in text or "not permanently preferred" in text),
                        "missing topology-fault invalidation")
            require(not group.parent.exists() and not groups(), "owned cgroup left behind")
            require(snapshot() == before, "owned policy remains or foreign state changed")
            report(phase, "closed_clean")
        finally:
            try:
                if child.poll() is None:
                    signal.pidfd_send_signal(fd, signal.SIGTERM)
                    try:
                        child.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                        child.wait(timeout=1)
            finally:
                os.close(fd)
                print(os.pread(log.fileno(), 65537, 0).decode("utf-8", "replace"), end="", flush=True)


if __name__ == "__main__":
    require(sys.argv[0] == "/mnt/witness.py" and len(sys.argv) == 4 and
            sys.argv[1] in ("orderly", "fault") and os.geteuid() == 0, "fixed guest invocation only")
    peer, start = map(int, sys.argv[2:])
    peerfd = os.pidfd_open(peer)
    try:
        fields = pathlib.Path(f"/proc/{peer}/stat").read_text().rsplit(")", 1)[1].split()
        require((int(fields[1]), int(fields[19])) == (os.getppid(), start),
                "peer is not the wrapper's original topology child")
        try:
            run(sys.argv[1])
        finally:
            try:
                signal.pidfd_send_signal(peerfd, signal.SIGTERM)
            except ProcessLookupError:
                pass
    finally:
        os.close(peerfd)
