#!/bin/bash
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
die() { echo "V11 launch refused: $*" >&2; exit 1; }
[[ $# == 0 && $0 == /mnt/run.sh && $EUID == 0 && ${SUDO_UID:-}:${SUDO_GID:-} == 1000:1000 && -t 0 && -t 1 ]] || die fixed_guest_entry
case $(systemd-detect-virt --vm) in qemu|kvm) ;; *) die VM ;; esac
[[ $(findmnt -rn -M /mnt -t iso9660 -o OPTIONS) =~ (^|,)ro(,|$) ]] || die readonly_medium
[[ $(ip -o link show | wc -l) == 1 && $(ip -o link show dev lo) == "1: lo:"* ]] || die external_network_present
[[ $(findmnt -rn -M /sys/fs/cgroup -o FSTYPE) == cgroup2 ]] || die cgroup2
for f in /usr/bin/{python3,curl,zenity,setpriv,nsenter,gio} /usr/sbin/{nft,ip}; do [[ -x $f ]] || die "missing $f"; done
command -v pgrep >/dev/null || die pgrep_required
if pgrep -x byway >/dev/null; then die active_old_daemon; fi
[[ $(systemctl show -p LoadState --value byway.service) == not-found ]] || die old_daemon_unit_present
for p in /mnt /mnt/{run.sh,inner.sh,byway,launch-offline.toml,v11-stub,v11-workflow,v11-launch,byway-v11.desktop,net.sh,topology.sh,tcp.py,launch-v8-peer.py,v11_runner.py,v11_evidence.py}; do
    [[ $(findmnt -rn -T "$p" -t iso9660 -o TARGET) == /mnt &&
       $(stat -c '%u:%g:%a' -- "$p") =~ ^0:0:(444|555)$ ]] || die root_owned_medium
done
umask 077
cd /
log=$(mktemp /tmp/byway-v11-launch.XXXXXXXX)
report() {
    local rc=$?
    trap - EXIT
    if [[ -c /dev/ttyS0 ]]; then
        { echo BYWAY_LAUNCH_V11_BEGIN; cat -- "$log"; echo "BYWAY_LAUNCH_V11_END rc=$rc"; } |
            timeout --kill-after=1s 5s sh -c 'cat >/dev/ttyS0' || :
    fi
    rm -f -- "$log"
    echo "BYWAY_LAUNCH_V11_END rc=$rc"
    if (( rc != 0 )); then echo 'V11 failed: discard the disposable overlay without retry'; fi
    exit "$rc"
}
trap report EXIT
trap 'exit 1' HUP INT TERM
echo 'Capture and acknowledge the ordinary dialog, then at shortcut_ready run as UID/GID 1000: gio launch /mnt/byway-v11.desktop'
echo 'Capture and acknowledge the direct dialog. Do not retry either launch.'
exec 3</proc/self/ns/net
/usr/bin/env -i PATH="$PATH" timeout --kill-after=3s 69s unshare --net -- \
    /bin/bash /mnt/inner.sh </dev/null 2>&1 | tee "$log"
