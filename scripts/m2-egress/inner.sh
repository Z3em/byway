#!/bin/bash
set -euo pipefail
umask 077
die() { printf 'M2_EGRESS event=refused reason=%s\n' "$1" >&2; exit 1; }
[[ $EUID == 0 && ${BYWAY_IPV6_LAB:-} == disposable-qemu ]] || die guest_guard
case $(systemd-detect-virt --vm) in qemu|kvm) ;; *) die qemu_required ;; esac
case ",$(findmnt -rn -M /mnt -t iso9660 -o OPTIONS)," in
    *,ro,*) ;; *) die readonly_iso_required ;;
esac
[[ ${SUDO_UID:-} =~ ^[1-9][0-9]{0,9}$ && ${SUDO_GID:-} =~ ^[1-9][0-9]{0,9}$ ]] ||
    die caller_identity
(( SUDO_UID < 4294967295 && SUDO_GID < 4294967295 )) || die caller_identity
[[ $(readlink /proc/self/fd/3) == net:\[* &&
   $(readlink /proc/self/fd/3) != "$(readlink /proc/self/ns/net)" ]] || die namespace_guard
source /mnt/net.sh

launch() (
    local profile=$1 group=$2 pid remainder membership
    if try_self_move "$group"; then
        :
    else
        printf 'M2_EGRESS event=placement_refused profile=%s reason=self_move\n' "$profile"
        exit 42
    fi
    # Bash disables errexit in the deliberate conditional invocation below.
    # Keep every check explicit before the same-PID exec.
    IFS= read -r membership </proc/self/cgroup || die membership_read
    [[ $membership == "0::${group#/sys/fs/cgroup}" ]] || die membership_mismatch
    read -r pid remainder </proc/self/stat || die pid_read
    printf 'M2_EGRESS event=placed profile=%s pid=%s group=%s\n' "$profile" "$pid" "${group#/sys/fs/cgroup}"
    exec 3<&-
    exec /usr/bin/env -i /usr/bin/setpriv \
        --reuid "$SUDO_UID" --regid "$SUDO_GID" --clear-groups \
        --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
        /usr/bin/python3 -I -S /mnt/probe.py send "$profile" "$SUDO_UID" "$SUDO_GID" \
        "$pid" "${group#/sys/fs/cgroup}"
)

if [[ $# == 3 && $1 == attached && $2 =~ ^/sys/fs/cgroup/byway-m2-egress\.[[:alnum:]]{8}/direct$ &&
      $3 == baseline ]]; then
    parent=${2%/*}
    if launch absent "$parent/absent"; then die absent_launched
    else [[ $? == 42 ]] || die absent_wrong_status; fi
    launch direct "$2"
    launch host "$parent/host"
    [[ -z $(cat "$2/cgroup.procs") && -z $(cat "$parent/host/cgroup.procs") ]] || die group_not_empty
    exit 0
fi
[[ $# == 0 ]] || die phase

network_guard || die nonfresh_namespace
protected() { [[ $(stat -c '%u:%g:%a' -- "$1") == 0:0:[57][0145][0145] ]]; }
[[ $(findmnt -rn -M /sys/fs/cgroup -o FSTYPE) == cgroup2 ]] || die cgroup_v2
protected /sys/fs/cgroup || die unprotected_cgroup_root
work= cg= observer= peer= peerfd=
cleanup() {
    local rc=$? child
    trap - EXIT
    trap '' HUP INT TERM
    stop_network
    if [[ -n $work ]]; then
        if [[ -f $work/peer.log ]]; then cat -- "$work/peer.log" || rc=1; fi
        rm -f -- "$work/peer.log" "$work/done" && rmdir -- "$work" || rc=1
    fi
    if [[ -n $cg ]]; then
        for child in "$cg/direct" "$cg/host" "$cg"; do
            if [[ -d $child ]]; then rmdir -- "$child" || rc=1; fi
        done
        if [[ ! -e $cg ]]; then
            printf 'M2_EGRESS event=cleanup result=removed group=%s\n' "$cg"
        else
            printf 'M2_EGRESS event=cleanup result=failed group=%s discard_overlay=1\n' "$cg"
            rc=1
        fi
    fi
    if (( rc == 0 )); then
        printf 'BYWAY_M2_EGRESS_ASSERTIONS placements=2 sockets=4 peer_packets=4 absent_packets=0\n'
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d /tmp/byway-m2-egress-net.XXXXXXXX)
cg=$(mktemp -d /sys/fs/cgroup/byway-m2-egress.XXXXXXXX)
printf 'M2_EGRESS event=owned group=%s\n' "$cg"
mkdir -- "$cg/direct" "$cg/host"
for group in "$cg" "$cg/direct" "$cg/host"; do
    protected "$group" && [[ $(stat -c '%u:%g:%a' "$group/cgroup.procs") == 0:0:644 ]] ||
        die unprotected_cgroup
done
setup_network
start_observer /mnt/probe.py
# Do not pass the peer namespace descriptor to the loader or sender.
( exec {peerfd}<&-; exec /mnt/loader "$cg/direct" )
: >"$work/done"
wait "$observer"
observer=
