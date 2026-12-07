"""Fixed single-process stimulus and peer assertions for the offline CD."""
import os
import runpy
import selectors
import socket
import sys
import time

base = runpy.run_path("/mnt/identity.py")
V4, V6 = socket.AF_INET, socket.AF_INET6
B = 0x10000
PORT = 39173
TARGET = {V4: "192.0.2.99", V6: "2001:db8:99::1"}
MISS = {V4: "192.0.2.100", V6: "2001:db8:99::2"}
LINK = {V4: "198.51.100.1", V6: "2001:db8:20::1"}
SOURCES = {V4: ("198.51.100.2", "203.0.113.2"),
           V6: ("2001:db8:20::2", "2001:db8:10::2")}
EPOCHS = {
    "v4first": {"start": (True, True), "child": (True, True),
                "middle": (False, True), "end": (False, False)},
    "v6first": {"start": (True, True), "child": (True, True),
                "middle": (True, False), "end": (False, False)},
    "host": {"control": (False, False)},
    "unmanaged": {"control": (False, False)},
    "roam4": {"partial": (True, False)},
    "roam6": {"partial": (False, True)},
    "roam0": {"neither": (False, False), "restore6": (False, True),
              "restore4": (True, True), "withdraw6": (True, False)},
}
NOTIFY = {"initial": True, "deprecated": False, "restored": True}


def notify_packet(stage, family):
    return f"byway-ipv6-notify:{stage}:{4 if family == V4 else 6}".encode()


def notify_sender():
    for ordinal, (stage, preferred) in enumerate(NOTIFY.items()):
        if sys.stdin.readline() != stage + "\n":
            sys.exit("invalid notification probe stage")
        for i, family in enumerate((V4, V6)):
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(1)
                if sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) != (B if family == V6 and preferred else 0):
                    sys.exit("unexpected notification probe socket mark")
                sock.bind(("0.0.0.0" if family == V4 else "::", 46000 + 2 * ordinal + i))
                token = notify_packet(stage, family)
                if sock.sendto(token, (TARGET[family], PORT)) != len(token):
                    sys.exit("short notification probe send")
        print(stage, flush=True)
    if sys.stdin.read(1):
        sys.exit("unexpected stimulus after notification recovery")


def cases(epoch, stage):
    v4, v6 = EPOCHS[epoch][stage]
    for kind in ("native4", "mapped", "native6"):
        family = V6 if kind == "native6" else V4
        sock_family = V4 if kind == "native4" else V6
        mark = B if sock_family == V6 and v6 else 0
        for scope, dsts in (("hit", TARGET), ("miss", MISS), ("connected", LINK)):
            if scope != "hit" and stage != "start":
                continue
            dst = dsts[family]
            direct = scope == "hit" and (v4 if family == V4 else v6)
            for mode in ("sendto", "connect") if scope == "hit" else ("sendto",):
                token = f"byway-dual-v1:{epoch}:{stage}:{kind}:{scope}:{mode}".encode()
                address = "::ffff:" + dst if kind == "mapped" else dst
                yield token, family, sock_family, mark, dst, address, direct, mode


def send_cases(epoch, stage):
    offset = 40000 + 100 * tuple(EPOCHS).index(epoch) + 16 * tuple(EPOCHS[epoch]).index(stage)
    for ordinal, (token, _, family, mark, _, address, _, mode) in enumerate(cases(epoch, stage)):
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1)
            actual = sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)
            if actual != mark:
                sys.exit(f"socket mark {token!r}: actual={actual:#x} expected={mark:#x}")
            # Distinct tuples keep first-packet SNAT counters deterministic
            # without selecting a source address or a device.
            sock.bind(("0.0.0.0" if family == V4 else "::", offset + ordinal))
            if mode == "connect":
                sock.connect((address, PORT))
                sent = sock.send(token)
            else:
                sent = sock.sendto(token, (address, PORT))
            if sent != len(token):
                sys.exit("short send")


def sender(epoch, uid, gid, pid, group):
    if epoch not in EPOCHS and epoch not in ("observer-loss", "orderly-stop", "ipv6-notify"):
        sys.exit("invalid epoch")
    # Redirect the reused identity diagnostic away from the ACK protocol.
    from contextlib import redirect_stdout
    with redirect_stdout(sys.stderr):
        base["verify_identity"](epoch, int(uid), int(gid), int(pid), group)
    print("READY", flush=True)  # no sockets before the controller sends a stage
    if epoch == "ipv6-notify":
        notify_sender()
        return
    if epoch in ("observer-loss", "orderly-stop"):
        # This fixed launcher profile has no stage or network path at all.
        if sys.stdin.read(1):
            sys.exit("parked child received unexpected command")
        return
    retained = {}
    for stage in EPOCHS[epoch]:
        if sys.stdin.readline() != stage + "\n":
            sys.exit("invalid stage")
        if epoch == "roam0":
            with redirect_stdout(sys.stderr):
                base["verify_identity"](epoch, int(uid), int(gid), int(pid), group)
            if stage in ("neither", "restore6"):
                retained[stage] = socket.socket(V6, socket.SOCK_DGRAM)
            for created, sock in retained.items():
                want = 0 if created == "neither" else B
                if sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) != want:
                    sys.exit(f"retained {created} socket mark changed")
            print(f"DUALSTACK event=retained_marks stage={stage} "
                  f"marks={','.join('0' if k == 'neither' else 'B' for k in retained)}",
                  file=sys.stderr, flush=True)
        if stage == "child":
            child = os.fork()
            if child == 0:
                with redirect_stdout(sys.stderr):
                    base["verify_identity"]("descendant", int(uid), int(gid), os.getpid(), group)
                send_cases(epoch, stage)
                os._exit(0)
            if os.waitpid(child, 0) != (child, 0):
                sys.exit("descendant failure")
        else:
            send_cases(epoch, stage)
        print(stage, flush=True)
    for sock in retained.values():
        sock.close()


def peer(done, orderly=False, notify=False):
    pending = {}
    for epoch, stages in EPOCHS.items():
        for stage in stages:
            for token, family, _, _, dst, _, direct, _ in cases(epoch, stage):
                pending[token] = (family, "directp" if direct else "hostpolp",
                                  SOURCES[family][direct], dst)
    total = len(pending)
    if total != 108:
        sys.exit(f"DUALSTACK unexpected test matrix size: {total}")
    if orderly:
        # Same real listener and mismatch detection, but no traffic is
        # scheduled for the parked child. Only the wrapper's done releases it.
        pending.clear()
    tagged = {}
    if notify:
        pending.clear()
        for stage, preferred in NOTIFY.items():
            for family in (V4, V6):
                direct = family == V4 or preferred
                token = notify_packet(stage, family)
                tagged[token] = (stage, 4 if family == V4 else 6)
                pending[token] = (family, "directp" if direct else "hostpolp",
                                  SOURCES[family][direct], TARGET[family])
    deadline = time.monotonic() + 21
    quiet = None
    with selectors.DefaultSelector() as sel:
        for table in (TARGET, MISS, LINK):
            for family, dst in table.items():
                sock = socket.socket(family, socket.SOCK_DGRAM)
                if family == V6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
                else:
                    sock.setsockopt(socket.IPPROTO_IP, base["IP_PKTINFO"], 1)
                sock.bind((dst, PORT))
                sel.register(sock, selectors.EVENT_READ)
        print("DUALSTACK event=peer_ready", flush=True)
        while time.monotonic() < deadline:
            for key, _ in sel.select(0.05):
                sock = key.fileobj
                data, anc, flags, src = sock.recvmsg(256, socket.CMSG_SPACE(20))
                want = pending.pop(data, None)
                dev, dst = base["ingress"](sock.family, anc)
                got = (sock.family, dev, src[0], dst)
                if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or got != want:
                    sys.exit(f"DUALSTACK peer mismatch {data!r}: {got!r} != {want!r}")
                if notify:
                    stage, version = tagged[data]
                    print(f"DUALSTACK event=ipv6_notify_peer stage={stage} family={version} dev={dev} source={src[0]}",
                          flush=True)
            now = time.monotonic()
            if not pending and os.path.isfile(done):
                if quiet is None:
                    quiet = now + 0.5
                elif now >= quiet and not sel.select(0):
                    if notify:
                        print(f"DUALSTACK event=ipv6_notify_peer_done pid={os.getpid()}", flush=True)
                    elif orderly:
                        print(f"DUALSTACK event=orderly_stop_peer_done pid={os.getpid()}", flush=True)
                    else:
                        print(f"DUALSTACK peer complete: {total} unique UDP datagrams", flush=True)
                    return
    sys.exit(f"DUALSTACK peer timed out; missing {len(pending)} packets")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "peer":
        peer(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "orderly-peer":
        peer(sys.argv[2], orderly=True)
    elif len(sys.argv) == 3 and sys.argv[1] == "notify-peer":
        peer(sys.argv[2], notify=True)
    elif len(sys.argv) == 7 and sys.argv[1] == "send":
        sender(*sys.argv[2:])
    else:
        sys.exit("fixed probe arguments required")
