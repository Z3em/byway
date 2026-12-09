#!/bin/bash
# Read-only offline backend witness. No admission client or fixture controller.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
die() { echo "V9 witness refused: $*" >&2; exit 1; }
[[ $# == 0 && $0 == /mnt/run.sh && $EUID == 0 ]] || die fixed_guest_entry
[[ ${SUDO_UID:-}:${SUDO_GID:-} == 1000:1000 ]] || die fixed_account
case $(systemd-detect-virt --vm) in qemu|kvm) ;; *) die VM ;; esac
[[ $(findmnt -rn -M /mnt -t iso9660 -o OPTIONS) =~ (^|,)ro(,|$) &&
   $(blkid -s LABEL -o value "$(findmnt -rn -M /mnt -o SOURCE)") == BYWAY_BACKEND_V9 ]] || die readonly_medium
for f in /mnt /mnt/{run.sh,inner.sh,byway,protected.toml,witness.py,net.sh,topology.sh}; do
    [[ $(findmnt -rn -T "$f" -t iso9660 -o TARGET) == /mnt &&
       $(stat -c '%u:%g:%a' -- "$f") =~ ^0:0:(444|555)$ ]] || die root_owned_medium
done
[[ $(ip -o link show | wc -l) == 1 && $(ip -o link show dev lo) == "1: lo:"* ]] || die external_network_present
[[ $(findmnt -rn -M /sys/fs/cgroup -o FSTYPE) == cgroup2 ]] || die cgroup2
[[ -x /usr/sbin/ip && -x /usr/sbin/nft && -x /usr/bin/python3 ]] || die preinstalled_guest_tools
command -v pgrep >/dev/null || die pgrep_required
if pgrep -x byway >/dev/null; then die active_old_daemon; fi
[[ $(systemctl show -p LoadState --value byway.service) == not-found ]] || die old_daemon_unit_present
[[ ! -e /run/byway-v7 && ! -L /run/byway-v7 ]] || die existing_admission
umask 077
cd /
log=$(mktemp /tmp/byway-v9-log.XXXXXXXX)
report() {
    local rc=$?
    trap - EXIT
    if [[ -c /dev/ttyS0 ]]; then
        { echo BYWAY_BACKEND_V9_BEGIN; cat -- "$log"; echo "BYWAY_BACKEND_V9_END rc=$rc"; } |
            timeout --kill-after=1s 5s sh -c 'cat >/dev/ttyS0' || :
    fi
    rm -f -- "$log"
    echo "BYWAY_BACKEND_V9_END rc=$rc"
    if (( rc != 0 )); then echo 'V9 failed: discard the disposable overlay without retry'; fi
    exit "$rc"
}
trap report EXIT
trap 'exit 1' HUP INT TERM
exec 3</proc/self/ns/net
for phase in orderly fault; do
    /usr/bin/env -i PATH="$PATH" timeout --kill-after=5s 22s unshare --net -- \
        /bin/bash /mnt/inner.sh "$phase" </dev/null 2>&1 | tee -a "$log"
done
