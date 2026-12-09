#!/bin/bash
set -euo pipefail
[[ $# == 0 && $EUID == 0 ]]
source /mnt/net.sh
source /mnt/topology.sh
network_guard
peer= peerfd=
setup_dualstack_network >/dev/null 2>&1
runtime_wait_topology_ready
exec {peerfd}<&-
snapshot() {
    ip -j -4 route show table all
    ip -j -6 route show table all
    ip -j -4 rule show
    ip -j -6 rule show
    nft -j list ruleset
}
clean() {
    [[ ! -e /run/byway-v7 && ! -L /run/byway-v7 &&
       ! -e /run/byway-v10 && ! -L /run/byway-v10 ]]
    ! compgen -G '/sys/fs/cgroup/byway-v9.*' >/dev/null
}
clean
before=$(snapshot)
/mnt/byway -config /mnt/launch-preflight.toml
clean
[[ $(snapshot) == "$before" ]]
echo 'V10 preflight witness: restored routing and nft baseline, owned groups and admission absent'
