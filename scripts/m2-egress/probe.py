"""Fixed fixture traffic only. No listener or sender outside the lab topology."""
import os
import selectors
import socket
import struct
import sys
import time

MARK = 0x10000
PORT = 39172
V6, V4 = socket.AF_INET6, socket.AF_INET
DST = {V6: "2001:db8:99::1", V4: "192.0.2.99"}
IP_PKTINFO = 8  # Linux in_pktinfo, not exposed by all Python versions
EXPECT = {
    ("direct", V6): (MARK, "directp", "2001:db8:10::2"),
    ("direct", V4): (0, "hostpolp", "198.51.100.2"),
    ("host", V6): (0, "hostpolp", "2001:db8:20::2"),
    ("host", V4): (0, "hostpolp", "198.51.100.2"),
}
LABEL = {V6: "inet6", V4: "inet"}


def event(text):
    print("M2_EGRESS " + text, flush=True)


def verify_identity(profile, uid, gid, pid, group):
    with open("/proc/self/status", encoding="ascii") as f:
        status = dict(line.rstrip("\n").split(":", 1) for line in f)
    with open("/proc/self/cgroup", encoding="ascii") as f:
        membership = f.read().strip()
    if not (
        uid > 0 and gid > 0 and status["Uid"].split() == [str(uid)] * 4
        and status["Gid"].split() == [str(gid)] * 4 and not os.getgroups()
        and all(int(status[k], 16) == 0 for k in (
            "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"
        ))
        and status["NoNewPrivs"].strip() == "1"
        and os.getpid() == pid and membership == "0::" + group
    ):
        sys.exit("M2_EGRESS event=refused reason=pre_socket_checks")
    event(f"event=credentials profile={profile} pid={pid} uid={uid} gid={gid}"
          " groups=empty caps=empty no_new_privs=1")


def payload(profile, family):
    return f"byway-m2-egress-v1:{profile}:{LABEL[family]}".encode("ascii")


def send(profile):
    if profile not in ("direct", "host"):
        sys.exit("M2_EGRESS event=refused reason=profile")
    for ordinal, family in enumerate((V6, V4), 1):
        expected = EXPECT[profile, family][0]
        # The guest path performs no mark write, bind, connect, or IPv4
        # mapped send. Read the mark straight after socket creation.
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            mark = sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)
            if mark != expected:
                sys.exit(f"M2_EGRESS event=refused reason=socket_mark got={mark:#x}")
            event(f"event=socket_created profile={profile} pid={os.getpid()}"
                  f" ordinal={ordinal} family={LABEL[family]} mark={mark:#x}")
            data = payload(profile, family)
            if sock.sendto(data, (DST[family], PORT)) != len(data):
                sys.exit("M2_EGRESS event=refused reason=short_send")


def ingress(family, ancillary):
    for level, kind, value in ancillary:
        if family == V6 and (level, kind) == (socket.IPPROTO_IPV6, socket.IPV6_PKTINFO):
            addr, index = struct.unpack("=16sI", value)
        elif family == V4 and (level, kind) == (socket.IPPROTO_IP, IP_PKTINFO):
            index, _, addr = struct.unpack("=I4s4s", value)
        else:
            continue
        return socket.if_indextoname(index), socket.inet_ntop(family, addr)
    sys.exit("M2_EGRESS event=refused reason=missing_pktinfo")


def observe(done):
    expected = {payload(profile, family): (profile, family, dev, source)
                for (profile, family), (_, dev, source) in EXPECT.items()}
    absent = {payload("absent", family) for family in DST}
    deadline = time.monotonic() + 10
    silence_until = None
    with selectors.DefaultSelector() as sel, \
            socket.socket(V6, socket.SOCK_DGRAM) as v6, \
            socket.socket(V4, socket.SOCK_DGRAM) as v4:
        v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
        v4.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
        for sock in (v6, v4):
            sock.bind((DST[sock.family], PORT))
            sel.register(sock, selectors.EVENT_READ)
        event("event=peer_ready")
        while time.monotonic() < deadline:
            for key, _ in sel.select(0.05):
                sock = key.fileobj
                data, anc, flags, src = sock.recvmsg(256, socket.CMSG_SPACE(20))
                if data in absent:
                    sys.exit("M2_EGRESS event=refused reason=absent_packet")
                if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or data not in expected:
                    sys.exit("M2_EGRESS event=refused reason=unexpected_or_duplicate_packet")
                profile, family, dev, source = expected.pop(data)
                actual_dev, dst = ingress(sock.family, anc)
                if (sock.family, actual_dev, src[0], dst) != (family, dev, source, DST[family]):
                    sys.exit(f"M2_EGRESS event=refused reason=peer_mismatch profile={profile}"
                             f" ingress={actual_dev} source={src[0]} destination={dst}")
                event(f"event=peer_packet profile={profile} family={LABEL[family]}"
                      f" ingress={actual_dev} source={src[0]} destination={dst}")
            now = time.monotonic()
            if silence_until is None and not expected and os.path.isfile(done):
                silence_until = now + 0.5
            if silence_until is not None and now >= silence_until:
                # Ensure no queued datagram was skipped at the boundary.
                if sel.select(0):
                    continue
                event("event=peer_complete packets=4 absent_packets=0 extra_packets=0 silence_ms=500")
                return
    sys.exit("M2_EGRESS event=refused reason=peer_timeout")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "peer":
        observe(sys.argv[2])
    elif len(sys.argv) == 7 and sys.argv[1] == "send":
        profile, uid, gid, pid, group = sys.argv[2:]
        verify_identity(profile, int(uid), int(gid), int(pid), group)
        send(profile)
    else:
        sys.exit("M2_EGRESS event=refused reason=probe_arguments")
