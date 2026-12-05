#!/bin/sh
set -eu
case "$(systemd-detect-virt --vm)" in
    qemu|kvm) ;;
    *) echo "Refusing to run outside the isolated QEMU guest." >&2; exit 1 ;;
esac
if [ "$(id -u)" != 0 ] || [ "${SUDO_UID:-0}" = 0 ] || [ "${SUDO_GID:-0}" = 0 ]; then
    echo "Run this with sudo from your normal Ubuntu desktop account." >&2
    exit 1
fi
media=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d /tmp/byway-m2-fixture.XXXXXX)
trap 'rm -f -- "$work/fixture"; rmdir -- "$work"' EXIT
# The privilege-dropped test payload must be able to exec this copy.
chmod 0755 "$work"
install -m 0755 "$media/fixture" "$work/fixture"
echo "Running M2 proof in disposable guest network namespaces; no helper is installed."
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin BYWAY_M1_NETNS=1 BYWAY_M2_GUEST=1 \
    BYWAY_M2_UID="$SUDO_UID" BYWAY_M2_GID="$SUDO_GID" \
    "$work/fixture" -test.run='^TestM1Namespace$' -test.v
