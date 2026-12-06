#!/bin/sh
# Entry point copied to run.sh on the isolated guest CD.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
case "$(systemd-detect-virt --vm)" in
    qemu|kvm) ;;
    *) echo "Refusing to run outside the isolated QEMU guest." >&2; exit 1 ;;
esac
if [ "$(id -u)" != 0 ] || [ "${SUDO_UID:-0}" = 0 ]; then
    echo "Run this with sudo from your normal account in the disposable guest." >&2
    exit 1
fi
if [ "$#" -ne 0 ]; then exit 2; fi
media=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case "$(findmnt -rn -o FSTYPE,OPTIONS -T "$media")" in
    "iso9660 ro,"*|"iso9660 ro") ;;
    *) echo "Run from the mounted read-only evidence CD." >&2; exit 1 ;;
esac
exec 3</proc/self/ns/net
work=$(mktemp -d /tmp/byway-evidence-guest.XXXXXX)
clean() {
    rm -f -- "$work/evidence.log"
    rmdir -- "$work"
}
trap clean EXIT
trap 'echo "Interrupted; discard the disposable guest overlay before retrying." >&2; exit 1' INT TERM HUP
rc=0
env -i PATH="$PATH" BYWAY_EVIDENCE_NAMESPACE=disposable \
    timeout --signal=TERM --kill-after=4s 40s unshare --net -- \
    "$media/evidence.test" -test.v -test.timeout=30s -test.run '^TestIPv6Evidence(Replay|Kernel)' >"$work/evidence.log" 2>&1 || rc=$?
if [ "$rc" -eq 0 ]; then
    env -i PATH="$PATH" BYWAY_EVIDENCE_ROLLBACK_NAMESPACE=disposable \
        timeout --signal=TERM --kill-after=4s 40s unshare --net -- \
        "$media/evidence.test" -test.v -test.timeout=30s -test.run '^TestIPv6EvidenceRollback$' >>"$work/evidence.log" 2>&1 || rc=$?
fi
counts=$(awk '
    $1 == "---" && $2 == "PASS:" && $3 ~ /^TestIPv6EvidenceReplay[^/]*\// { replay++ }
    $1 == "---" && $2 == "PASS:" && $3 ~ /^TestIPv6EvidenceKernel\// { kernel++ }
    $1 == "---" && $2 == "PASS:" && $3 ~ /^TestIPv6EvidenceKernel\/watch_/ { watch++ }
    $1 == "---" && $2 == "PASS:" && $3 ~ /^TestIPv6EvidenceRollback\// { rollback++ }
    END { printf "%d %d %d %d\n", replay, kernel, watch, rollback }
' "$work/evidence.log")
if [ "$rc" -eq 0 ] && [ "$counts" != "22 10 5 5" ]; then
    echo "Missing or unexpected fixture subtest results." >>"$work/evidence.log"
    rc=1
fi
# Counts are for passing leaf subtests; watch is a subset of kernel.
read -r replay kernel watch rollback <<EOF
$counts
EOF
printf 'BYWAY_IPV6_EVIDENCE_ASSERTIONS replay=%s/22 kernel=%s/10 watch=%s/5 rollback=%s/5\n' \
    "$replay" "$kernel" "$watch" "$rollback" >>"$work/evidence.log"
cat -- "$work/evidence.log"
printf 'BYWAY_IPV6_EVIDENCE_END rc=%s\n' "$rc"
if [ -c /dev/ttyS0 ]; then
    timeout 10s sh -c '
        { printf "BYWAY_IPV6_EVIDENCE_BEGIN\n"; cat -- "$1"; printf "BYWAY_IPV6_EVIDENCE_END rc=%s\n" "$2"; } > /dev/ttyS0
    ' sh "$work/evidence.log" "$rc" || :
fi
exit "$rc"
