#!/bin/bash
# Mechanical-only: no cgroup writes, nft, BPF or guest.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
cd -- "$(dirname -- "$0")"
if (($# == 0)); then
    [[ $EUID != 0 ]] || { echo 'Run as an ordinary account' >&2; exit 1; }
    exec 3</proc/self/ns/net 4</proc/self/ns/user
    exec timeout --kill-after=3s 15s unshare -Urn -- /bin/bash ./smoke.sh inner
fi
[[ $# == 1 && $1 == inner && $EUID == 0 &&
   $(readlink /proc/self/fd/4) == user:\[* &&
   $(readlink /proc/self/fd/4) != "$(readlink /proc/self/ns/user)" ]]
source ../m2-egress/net.sh
source ./topology.sh
network_guard
observer= peer= peerfd=
trap stop_network EXIT
setup_dualstack_network

e=$(ip -4 -N route get fibmatch 192.0.2.99 mark 0xca6c)
be=$(ip -4 -N route get fibmatch 192.0.2.99 mark 0x1ca6c)
[[ $e == *' dev hostpol '* && " $e " != *' table '* ]]
[[ " $be " == *' dev hostpol table 1818 '* ]]
[[ $(ip -4 route get 192.0.2.100 mark 0x10000) == *' dev hostpol src 198.51.100.2 '* ]]
[[ $(ip -6 route get 2001:db8:99::1 mark 0x10000) == *' dev hostpol src 2001:db8:20::2 '* ]]
if [[ -n ${BYWAY_DUALSTACK_TEST_BINARY:-} ]]; then
    [[ $BYWAY_DUALSTACK_TEST_BINARY == /* && -x $BYWAY_DUALSTACK_TEST_BINARY ]]
    BYWAY_DUALSTACK_MECHANICAL=1 "$BYWAY_DUALSTACK_TEST_BINARY" \
        -test.v -test.run '^TestDualStackMechanical$'
fi
printf 'DUALSTACK mechanical PASS\nE: %s\nB|E: %s\n' "$e" "$be"
