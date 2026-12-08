#!/bin/bash
# Standalone offline guest evidence; never enters the normal v7 selector.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
refuse() { echo "V7 death refused: $1; discard overlay" >&2; exit 1; }
[[ $# == 0 && $0 == /mnt/run-death.sh && $EUID == 0 && -t 0 && -t 1 ]] || refuse fixed_guest_tty
[[ ${SUDO_UID:-}:${SUDO_GID:-} == 1000:1000 ]] || refuse fixed_account
case $(systemd-detect-virt --vm) in qemu|kvm) ;; *) refuse offline_guest_required ;; esac
[[ $(findmnt -rn -M /mnt -t iso9660 -o OPTIONS) =~ (^|,)ro(,|$) ]] || refuse readonly_iso
for f in /mnt /mnt/{run-death.sh,v7-launch,v7-stub,v7-probe,v7-death}; do
    [[ $(findmnt -rn -T "$f" -t iso9660 -o TARGET) == /mnt &&
       $(stat -c '%u:%g:%a' -- "$f") =~ ^0:0:[45][45][45]$ ]] || refuse root_owned_iso
done
[[ -c /dev/ttyS0 ]] || refuse serial_required
umask 077
cd /
log=$(mktemp /tmp/byway-v7-death.XXXXXXXX)
report() {
    local rc=$?
    trap - EXIT
    if ! { echo BYWAY_LAUNCH_V7_DEATH_BEGIN; cat -- "$log"; echo "BYWAY_LAUNCH_V7_DEATH_END rc=$rc"; } |
        timeout --kill-after=1s 5s sh -c 'cat >/dev/ttyS0'; then
        rc=1
    fi
    rm -f -- "$log"
    echo "BYWAY_LAUNCH_V7_DEATH_END rc=$rc"
    if (( rc != 0 )); then echo 'V7 death failed: discard the disposable overlay without retry'; fi
    exit "$rc"
}
trap report EXIT
trap 'exit 1' HUP INT TERM
/usr/bin/env -i PATH="$PATH" BYWAY_V7_DEATH=offline-qemu \
    timeout --kill-after=2s 16s /mnt/v7-death </dev/null 2>&1 | tee "$log"
