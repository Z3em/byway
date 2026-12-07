#!/bin/bash
set -euo pipefail
umask 077
die() { echo "DUALSTACK refused: $*" >&2; exit 1; }
[[ $# == 0 && $EUID == 0 && ${BYWAY_IPV6_LAB:-} == disposable-qemu ]] || die guest
[[ ${SUDO_UID:-} =~ ^[1-9][0-9]{0,9}$ && ${SUDO_GID:-} =~ ^[1-9][0-9]{0,9}$ ]] || die identity
(( SUDO_UID < 4294967295 && SUDO_GID < 4294967295 )) || die identity
case $(systemd-detect-virt --vm) in qemu|kvm) ;; *) die VM ;; esac
[[ $(findmnt -rn -M /mnt -t iso9660 -o OPTIONS) =~ (^|,)ro(,|$) ]] || die ISO
for f in dual.test probe.py launch.sh identity.py net.sh topology.sh; do
    [[ $(findmnt -rn -T "/mnt/$f" -t iso9660 -o TARGET) == /mnt ]] || die file
done
source /mnt/net.sh
source /mnt/topology.sh
network_guard || die namespace
protected() { [[ $(stat -c '%u:%g:%a' -- "$1") == 0:0:[57][0145][0145] ]]; }
[[ $(findmnt -rn -M /sys/fs/cgroup -o FSTYPE) == cgroup2 ]] || die cgroup2
protected /sys/fs/cgroup || die cgroup_root
work= cg= observer= peer= peerfd=
cleanup() {
    local rc=$? child
    trap - EXIT
    trap '' HUP INT TERM
    stop_network
    if [[ -n $cg ]]; then
        for child in "$cg/direct" "$cg/host" "$cg/control" "$cg"; do
            if [[ -d $child ]]; then rmdir -- "$child" || rc=1; fi
        done
    fi
    if [[ -n $work ]]; then
        if [[ -f $work/peer.log ]]; then cat -- "$work/peer.log" || rc=1; fi
        rm -f -- "$work/peer.log" "$work/done" && rmdir -- "$work" || rc=1
    fi
    if (( rc != 0 )); then echo 'DUALSTACK failure: discard disposable overlay'; fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d /tmp/byway-dualstack-net.XXXXXXXX)
cg=$(mktemp -d /sys/fs/cgroup/byway-dualstack.XXXXXXXX)
mkdir -- "$cg/direct" "$cg/host" "$cg/control"
for group in "$cg" "$cg/direct" "$cg/host" "$cg/control"; do
    protected "$group" && [[ $(stat -c '%u:%g:%a' "$group/cgroup.procs") == 0:0:644 ]] || die group
done
setup_dualstack_network
# Exec so the pidfd held by the roaming controller refers to the observer,
# not to a shell waiting for it.
(
    exec /usr/bin/nsenter --net="/proc/self/fd/$peerfd" -- \
        /usr/bin/python3 -I -S /mnt/probe.py peer "$work/done"
) >"$work/peer.log" 2>&1 & observer=$!
for ((i=0;i<100;i++)); do
    grep -qx 'DUALSTACK event=peer_ready' "$work/peer.log" && break
    kill -0 "$observer" 2>/dev/null || die observer
    sleep .02
done
(( i < 100 )) || die observer_timeout
(
    exec {peerfd}<&-
    try_self_move "$cg/control" || die controller_placement
    export BYWAY_DUALSTACK_GROUP="$cg" BYWAY_DUALSTACK_OBSERVER="$observer"
    exec /mnt/dual.test -test.run '^TestDualStackGuest$' -test.v -test.timeout=19s
)
: >"$work/done"
wait "$observer"
observer=
echo 'DUALSTACK assertions passed'
