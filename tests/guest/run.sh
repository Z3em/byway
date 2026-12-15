#!/usr/bin/env bash
# Only on a disposable VM. Run from read-only media beside the normal binary.
set -euo pipefail
cd -- "$(dirname -- "$0")"
if [[ $EUID != 0 ]] || ! systemd-detect-virt --vm --quiet || [[ -e /etc/byway || -L /etc/byway ]]; then
    echo "Requires root in a fresh disposable VM without /etc/byway" >&2
    exit 1
fi
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
work=$(mktemp -d /run/byway-guest.XXXXXX)
trap 'rm -rf -- "$work"' EXIT

snapshot() {
    for family in -4 -6; do
        ip "$family" rule show
        ip "$family" route show table all
    done
    nft -s list ruleset
    find /sys/fs/bpf /sys/fs/cgroup -iname '*byway*' | sort
}

snapshot >"$work/before"
timeout 60 python3 -I -B host.py "$PWD/byway"
timeout 60 unshare --net python3 -I -B inventory.py
timeout 60 unshare --net python3 -IBu wire.py
for trial in 0 1 2 3; do
    timeout 60 unshare --net python3 -IBu direct.py "$trial"
done
timeout 60 unshare --mount --propagation private --net python3 -IBu direct.py 4
timeout 90 unshare --net python3 -IBu live.py
for trial in dual single faults incomplete before interrupted guard-before guard-interrupted; do
    timeout 90 unshare --mount --propagation private --net python3 -IBu switch.py "$trial"
done
timeout 90 unshare --net python3 -IBu direct.py coexist
timeout 90 unshare --net python3 -IBu desktop.py
timeout 90 unshare --net python3 -IBu shared.py
timeout 90 unshare --net python3 -IBu blocked.py
timeout 90 unshare --net python3 -IBu blocked.py shared
timeout 90 unshare --net python3 -IBu auxiliary.py
snapshot >"$work/after"
cmp -s "$work/before" "$work/after"
echo "PASS unchanged rules, routes, nftables and Byway pin/cgroup names"
