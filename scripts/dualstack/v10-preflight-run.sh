#!/bin/bash
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
die() { echo "V10 preflight refused: $*" >&2; exit 1; }
[[ $# == 0 && $0 == /mnt/run.sh && $EUID == 0 && ${SUDO_UID:-}:${SUDO_GID:-} == 1000:1000 ]] || die fixed_guest_entry
case $(systemd-detect-virt --vm) in qemu|kvm) ;; *) die VM ;; esac
[[ $(findmnt -rn -M /mnt -t iso9660 -o OPTIONS) =~ (^|,)ro(,|$) ]] || die readonly_medium
[[ $(ip -o link show | wc -l) == 1 && $(ip -o link show dev lo) == "1: lo:"* ]] || die external_network_present
[[ $(findmnt -rn -M /sys/fs/cgroup -o FSTYPE) == cgroup2 ]] || die cgroup2
command -v pgrep >/dev/null || die pgrep_required
if pgrep -x byway >/dev/null; then die active_old_daemon; fi
[[ $(systemctl show -p LoadState --value byway.service) == not-found ]] || die old_daemon_unit_present
for p in /mnt /mnt/{run.sh,inner.sh,byway,launch-preflight.toml,v10-stub,v10-workflow,net.sh,topology.sh}; do
    [[ $(findmnt -rn -T "$p" -t iso9660 -o TARGET) == /mnt &&
       $(stat -c '%u:%g:%a' -- "$p") =~ ^0:0:(444|555)$ ]] || die root_owned_medium
done
umask 077
cd /
log=$(mktemp /tmp/byway-v10-preflight.XXXXXXXX)
report() {
    local rc=$?
    trap - EXIT
    if [[ -c /dev/ttyS0 ]]; then
        { echo BYWAY_PREFLIGHT_V10_BEGIN; cat -- "$log"; echo "BYWAY_PREFLIGHT_V10_END rc=$rc"; } |
            timeout --kill-after=1s 5s sh -c 'cat >/dev/ttyS0' || :
    fi
    rm -f -- "$log"
    echo "BYWAY_PREFLIGHT_V10_END rc=$rc"
    if (( rc != 0 )); then echo 'V10 preflight failed: discard the disposable overlay without retry'; fi
    exit "$rc"
}
trap report EXIT
trap 'exit 1' HUP INT TERM
exec 3</proc/self/ns/net
/usr/bin/env -i PATH="$PATH" timeout --kill-after=3s 20s unshare --net -- \
    /bin/bash /mnt/inner.sh </dev/null 2>&1 | tee "$log"
for state in before socketpair_pidfd backend_ready verification_pending verified_without_permit gate_closed; do
    [[ $(grep -c "state=$state admission=unwired" "$log") == 1 ]] || die "missing/duplicate $state"
done
[[ $(grep -c 'state=cleanup verified=true admission=unwired' "$log") == 1 ]] || die cleanup
