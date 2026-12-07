#!/bin/bash
# Same topology/barrier/comparator as the runtime guest, without a guest,
# cgroup changes, or host privileges.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
cd -- "$(dirname -- "$0")"
if (($# == 0)); then
    [[ $EUID != 0 ]] || { echo 'Run as an ordinary account' >&2; exit 1; }
    exec 3</proc/self/ns/net 4</proc/self/ns/user
    exec timeout --kill-after=1s 12s unshare -Urn -- /bin/bash ./runtime-readiness-test.sh inner
fi
[[ $# == 1 && $1 == inner && $EUID == 0 &&
   $(readlink /proc/self/fd/4) =~ ^user:\[ &&
   $(readlink /proc/self/fd/4) != "$(readlink /proc/self/ns/user)" ]]
source ../m2-egress/net.sh
source ./topology.sh
network_guard
observer= peer= peerfd=
work=$(mktemp -d "${TMPDIR:-/tmp/opencode}/byway-readiness.XXXXXXXX")
cleanup() {
    stop_network
    rm -f -- "$work/"{early,before,after,drift,diff}
    rmdir -- "$work"
}
trap cleanup EXIT
setup_dualstack_network
peer_snapshot >"$work/early"
runtime_wait_topology_ready
peer_snapshot >"$work/before"
! grep -Eq '(^|[[:space:]])(tentative|dadfailed)([[:space:]]|$)' "$work/before"
if grep -qw tentative "$work/early"; then
    echo "Runtime readiness: reproduced initial peer link-local DAD"
fi
sleep .25
peer_snapshot >"$work/after"
runtime_peer_snapshot_unchanged "$work/before" "$work/after"
peer_ip -6 route add 2001:db8:dead::/64 dev directp
peer_snapshot >"$work/drift"
if runtime_peer_snapshot_unchanged "$work/before" "$work/drift" 2>"$work/diff"; then
    echo 'Runtime readiness: accepted foreign peer route drift' >&2
    exit 1
fi
grep -q '^+2001:db8:dead::/64 dev directp' "$work/diff"
[[ $(wc -c <"$work/diff") -le 8300 ]]
echo 'Runtime readiness PASS: raw snapshots stable after DAD; foreign peer route drift still refused'
