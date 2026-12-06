#!/bin/bash
# Host mechanical smoke: no sudo, cgroup, BPF or real guest.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
cd -- "$(dirname -- "$0")"
if (($# == 0)); then
    [[ $EUID != 0 ]] || { echo 'Run as an ordinary account' >&2; exit 1; }
    exec 3</proc/self/ns/net 4</proc/self/ns/user
    exec timeout --kill-after=3s 30s unshare -Urn -- /bin/bash ./smoke.sh inner
fi
[[ $# == 1 && $1 == inner && $EUID == 0 &&
   $(readlink /proc/self/fd/4) == user:\[* &&
   $(readlink /proc/self/fd/4) != "$(readlink /proc/self/ns/user)" ]]
source ./net.sh
network_guard
observer= peer= peerfd=
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/byway-egress-smoke.XXXXXXXX")
trap 'stop_network; rm -f -- "$work/done" "$work/peer.log"; rmdir -- "$work"' EXIT
if try_self_move "$work/absent"; then
    echo 'Missing placement did not report a failed write' >&2
    exit 1
fi
setup_network

send_smoke() {
    /usr/bin/python3 -I -S - "$1" <<'PY'
import runpy
import sys
m = runpy.run_path("probe.py")
socket = m["socket"]
mode = sys.argv[1]
profiles = ("absent",) if mode == "absent" else ("direct", "host")
for profile in profiles:
    for family, dst in m["DST"].items():
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            if profile == "direct" and family == m["V6"]:
                mark = m["MARK"] | (0x20 if mode == "combined" else 0)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
            sock.sendto(m["payload"](profile, family), (dst, m["PORT"]))
PY
}

for mode in exact combined absent; do
    rm -f -- "$work/done"
    start_observer "$PWD/probe.py"
    send_smoke "$mode"
    : >"$work/done"
    rc=0
    wait "$observer" || rc=$?
    observer=
    cat -- "$work/peer.log"
    case "$mode" in
        exact)
            [[ $rc == 0 ]]
            grep -qx 'M2_EGRESS event=peer_complete packets=4 absent_packets=0 extra_packets=0 silence_ms=500' "$work/peer.log"
            ;;
        combined)
            [[ $rc == 1 ]]
            grep -q '^M2_EGRESS event=refused reason=peer_mismatch profile=direct ingress=hostpolp source=2001:db8:20::2 ' "$work/peer.log"
            ;;
        absent)
            [[ $rc == 1 ]]
            grep -qx 'M2_EGRESS event=refused reason=absent_packet' "$work/peer.log"
            ;;
    esac
done
echo 'BYWAY_M2_EGRESS_SMOKE PASS exact ingress and source, combined-mark miss, absent-token detection (no BPF)'
