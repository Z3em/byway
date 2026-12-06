#!/bin/sh
# Fixed, disposable QEMU guest proof; not an installed launcher.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

refuse() {
    printf 'M2_PROBE event=refused reason=%s\n' "$1" >&2
    exit 1
}

[ "$#" -eq 0 ] || refuse arguments
[ -t 0 ] && [ -t 1 ] || refuse terminal_required
[ "$(id -u)" = 0 ] || refuse sudo_required
valid_id() {
    case "$1" in
        ''|0*|*[!0-9]*) return 1 ;;
    esac
    # Linux reserves UINT32_MAX as a sentinel, not an account ID.
    [ "${#1}" -le 10 ] && [ "$1" -lt 4294967295 ]
}
valid_id "${SUDO_UID:-}" && valid_id "${SUDO_GID:-}" || refuse caller_identity
case "$(systemd-detect-virt --vm)" in
    qemu|kvm) ;;
    *) refuse disposable_qemu_guest_required ;;
esac
case ",$(findmnt -rn -T "$0" -t iso9660 -o OPTIONS)," in
    *,ro,*) ;;
    *) refuse readonly_iso_required ;;
esac
umask 077
work=$(mktemp -d /tmp/byway-m2-probe.XXXXXXXX) || refuse log_create
owned=
exec 4>&1 5>&2
exec >"$work/probe.log" 2>&1
cleanup() {
    status=$1
    trap - EXIT
    if [ -z "$owned" ]; then
        :
    elif rmdir -- "$owned"; then
        printf 'M2_PROBE event=cleanup result=removed group=%s\n' "$owned"
    else
        printf 'M2_PROBE event=cleanup result=failed group=%s\n' "$owned" >&2
        status=1
    fi
    report=$(cat -- "$work/probe.log") || status=1
    rm -f -- "$work/probe.log" && rmdir -- "$work" || status=1
    printf '%s\n' "$report" >&4 || status=1
    if [ -c /dev/ttyS0 ]; then
        printf 'BYWAY_M2_PROBE_BEGIN\n%s\nBYWAY_M2_PROBE_END rc=%s\n' \
            "$report" "$status" | timeout 5s sh -c 'cat >/dev/ttyS0' || :
    fi
    exit "$status"
}
trap 'cleanup "$?"' EXIT
trap 'exit 1' HUP INT TERM

protected_directory() {
    # The kernel can expose the cgroup root as 0555. Root ownership,
    # traversal, and lack of non-root write access matter, not owner write.
    case "$(stat -c '%u:%g:%a' -- "$1")" in
        0:0:[57][0145][0145]) return 0 ;;
        *) return 1 ;;
    esac
}
[ "$(findmnt -rn -M /sys/fs/cgroup -o FSTYPE)" = cgroup2 ] || refuse cgroup_v2_required
protected_directory /sys/fs/cgroup || refuse cgroup_root_not_protected
for tool in /usr/bin/setpriv /usr/bin/python3; do
    [ -x "$tool" ] || refuse missing_dependency
done
owned=$(mktemp -d /sys/fs/cgroup/byway-m2-probe.XXXXXXXX) || refuse cgroup_create

# These are fixture-owned paths only. No caller-supplied path, PID, profile or
# executable is consumed. The supervising shell never enters the cgroup.
[ "$(stat -c '%u:%g:%a' "$owned/cgroup.procs")" = 0:0:644 ] || refuse cgroup_not_protected
protected_directory "$owned" || refuse cgroup_not_protected
launch() (
    # Open in a grouped redirection, so only a failed open/write receives 42.
    if ! { printf '0\n'; } 2>/dev/null >"$1/cgroup.procs"; then
        printf 'M2_PROBE event=placement_refused reason=self_move\n'
        exit 42
    fi
    IFS= read -r membership </proc/self/cgroup || refuse membership_read
    [ "$membership" = "0::${1#/sys/fs/cgroup}" ] || refuse membership_mismatch
    read -r pid remainder </proc/self/stat || refuse pid_read
    printf 'M2_PROBE event=placed pid=%s group=%s\n' "$pid" "${1#/sys/fs/cgroup}"
    exec /usr/bin/env -i /usr/bin/setpriv \
        --reuid "$SUDO_UID" --regid "$SUDO_GID" --clear-groups \
        --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
        /usr/bin/python3 -I -S -c '
import os
import sys

uid, gid, pid = map(int, sys.argv[1:4])
group = sys.argv[4]
with open("/proc/self/status", encoding="ascii") as f:
    status = dict(line.rstrip("\n").split(":", 1) for line in f)
with open("/proc/self/cgroup", encoding="ascii") as f:
    membership = f.read().strip()
ids_ok = (
    status["Uid"].split() == [str(uid)] * 4
    and status["Gid"].split() == [str(gid)] * 4
    and uid > 0 and gid > 0 and not os.getgroups()
)
caps_ok = all(int(status[k], 16) == 0 for k in (
    "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"
))
if not (ids_ok and caps_ok and status["NoNewPrivs"].strip() == "1"
        and os.getpid() == pid and membership == "0::" + group):
    sys.exit("M2_PROBE event=refused reason=pre_socket_checks")
print(f"M2_PROBE event=credentials pid={pid} uid={uid} gid={gid}"
      " groups=empty caps=empty no_new_privs=1", flush=True)

import socket

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM):
    print(f"M2_PROBE event=socket_created pid={pid} family=inet type=dgram"
          " traffic=none", flush=True)
' "$SUDO_UID" "$SUDO_GID" "$pid" "${1#/sys/fs/cgroup}" 4>&- 5>&-
)

# Never create this child: it is the deterministic unavailable-target control.
if launch "$owned/absent"; then
    refuse control_launched
else
    [ "$?" -eq 42 ] || refuse control_unexpected_failure
fi
printf 'M2_PROBE event=control result=refused_before_probe\n'
launch "$owned" || refuse launch_failed
