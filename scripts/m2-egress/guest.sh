#!/bin/sh
# Fixed sudo/TTY entry point, only on the dedicated disposable guest CD.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

refuse() { printf 'M2_EGRESS event=refused reason=%s\n' "$1" >&2; exit 1; }
[ "$#" -eq 0 ] || refuse arguments
[ -t 0 ] && [ -t 1 ] || refuse terminal_required
[ "$(id -u)" = 0 ] || refuse sudo_required
valid_id() {
    case "$1" in ''|0*|*[!0-9]*) return 1 ;; esac
    [ "${#1}" -le 10 ] && [ "$1" -lt 4294967295 ]
}
valid_id "${SUDO_UID:-}" && valid_id "${SUDO_GID:-}" || refuse caller_identity
[ "$0" = /mnt/run.sh ] || refuse fixed_iso_path_required
case "$(systemd-detect-virt --vm)" in qemu|kvm) ;; *) refuse qemu_required ;; esac
case ",$(findmnt -rn -M /mnt -t iso9660 -o OPTIONS)," in
    *,ro,*) ;; *) refuse readonly_iso_required ;;
esac
for file in run.sh inner.sh loader net.sh probe.py; do
    [ "$(findmnt -rn -T "/mnt/$file" -t iso9660 -o TARGET)" = /mnt ] ||
        refuse fixture_file_not_on_iso
done
cd /
umask 077
log=$(mktemp /tmp/byway-m2-egress-log.XXXXXXXX)
report() {
    rc=$?
    trap - EXIT
    text=$(cat -- "$log") || rc=1
    rm -f -- "$log" || rc=1
    printf '%s\n' "$text" || rc=1
    if [ -c /dev/ttyS0 ]; then
        printf 'BYWAY_M2_EGRESS_BEGIN\n%s\nBYWAY_M2_EGRESS_END rc=%s\n' "$text" "$rc" |
            timeout --kill-after=1s 5s sh -c 'cat >/dev/ttyS0' || :
    fi
    printf 'BYWAY_M2_EGRESS_END rc=%s\n' "$rc"
    exit "$rc"
}
trap report EXIT
trap 'exit 1' HUP INT TERM
exec 3</proc/self/ns/net
/usr/bin/env -i PATH="$PATH" BYWAY_IPV6_LAB=disposable-qemu \
    SUDO_UID="$SUDO_UID" SUDO_GID="$SUDO_GID" \
    timeout --kill-after=4s 25s unshare --net -- \
    /bin/bash /mnt/inner.sh </dev/null >"$log" 2>&1
