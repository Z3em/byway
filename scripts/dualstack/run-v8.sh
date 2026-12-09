#!/bin/bash
# Separate offline guest-only entry point.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
refuse() { echo "V8 event=refused reason=$1" >&2; exit 1; }
[[ $# == 0 && $0 == /mnt/run.sh && $EUID == 0 && -t 0 && -t 1 ]] || refuse fixed_guest_tty
[[ ${SUDO_UID:-}:${SUDO_GID:-} == 1000:1000 ]] || refuse fixed_account
case $(systemd-detect-virt --vm) in qemu|kvm) ;; *) refuse offline_guest_required ;; esac
[[ $(findmnt -rn -M /mnt -t iso9660 -o OPTIONS) =~ (^|,)ro(,|$) &&
   $(blkid -s LABEL -o value "$(findmnt -rn -M /mnt -o SOURCE)") == BYWAY_LAUNCH_V8 ]] || refuse readonly_v8_iso
for f in /mnt /mnt/{run.sh,inner.sh,loader,dual.test,launch.sh,net.sh,topology.sh,reap.py,identity.py,launch-v4-peer.py,launch-v8-peer.py,tcp.py,v7-launch,v7-stub,v7-probe,byway-v8.desktop}; do
    [[ $(findmnt -rn -T "$f" -t iso9660 -o TARGET) == /mnt &&
       $(stat -c '%u:%g:%a' -- "$f") =~ ^0:0:[45][45][45]$ ]] || refuse root_owned_iso
done
[[ -x /usr/bin/curl && -x /usr/bin/zenity ]] || refuse installed_guest_apps_required
umask 077
cd /
log=$(mktemp /tmp/byway-v8-log.XXXXXXXX)
report() {
    local rc=$?
    trap - EXIT
    if [[ -c /dev/ttyS0 ]]; then
        { echo BYWAY_LAUNCH_V8_BEGIN; cat -- "$log"; echo "BYWAY_LAUNCH_V8_END rc=$rc"; } |
            timeout --kill-after=1s 5s sh -c 'cat >/dev/ttyS0' || :
    fi
    rm -f -- "$log"
    echo "BYWAY_LAUNCH_V8_END rc=$rc"
    if (( rc != 0 )); then echo 'V8 failed: discard the disposable overlay without retry'; fi
    exit "$rc"
}
trap report EXIT
trap 'exit 1' HUP INT TERM
echo 'V8: capture each Download complete dialog before clicking OK; wait for shortcut_ready between dialogs.'
exec 3</proc/self/ns/net
/usr/bin/env -i PATH="$PATH" BYWAY_IPV6_LAB=disposable-qemu BYWAY_DUALSTACK_PHASE=launch-v8 \
    SUDO_UID=1000 SUDO_GID=1000 timeout --kill-after=5s 73s unshare --net -- \
    /bin/bash /mnt/inner.sh </dev/null 2>&1 | tee "$log"
