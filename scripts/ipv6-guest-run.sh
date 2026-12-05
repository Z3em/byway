#!/bin/sh
# Entry point copied to run.sh on the isolated guest CD.
set -eu
case "$(systemd-detect-virt --vm)" in
    qemu|kvm) ;;
    *) echo "Refusing to run outside the isolated QEMU guest." >&2; exit 1 ;;
esac
if [ "$(id -u)" != 0 ] || [ "${SUDO_UID:-0}" = 0 ]; then
    echo "Run this with sudo from your normal account in the disposable guest." >&2
    exit 1
fi
media=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d /tmp/byway-ipv6-fixture.XXXXXX)
clean() {
    rm -f -- "$work/loader" "$work/probe.py" "$work/run.sh" "$work/lab.log"
    rmdir -- "$work"
}
interrupted() {
    echo 'Interrupted: discard this disposable guest overlay before retrying.' >&2
    exit 1
}
trap clean EXIT
trap interrupted INT TERM HUP
chmod 0755 "$work"
install -m 0755 "$media/loader" "$work/loader"
install -m 0644 "$media/probe.py" "$work/probe.py"
install -m 0755 "$media/lab.sh" "$work/run.sh"
echo 'Running the IPv6 socket-hook prototype inside the offline guest.'
rc=0
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin BYWAY_IPV6_LAB=disposable-qemu \
    timeout --signal=TERM --kill-after=4s 60s bash "$work/run.sh" >"$work/lab.log" 2>&1 || rc=$?
cat -- "$work/lab.log"
if [ "$rc" -ne 0 ]; then
    echo "IPv6 fixture failed ($rc). If interrupted or cleanup failed, discard the overlay before retrying."
else
    echo 'IPv6 fixture passed.'
fi
# Relay only the synthetic lab log, never terminal input or system logs.
if [ -c /dev/ttyS0 ]; then
    timeout 2s sh -c '
        { printf "BYWAY_IPV6_GUARD_BEGIN\n"; cat -- "$1"; printf "BYWAY_IPV6_GUARD_END rc=%s\n" "$2"; } > /dev/ttyS0
    ' sh "$work/lab.log" "$rc" || :
fi
exit "$rc"
