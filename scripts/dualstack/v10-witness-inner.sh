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
[[ ! -e /run/byway-v7 && ! -L /run/byway-v7 &&
   ! -e /run/byway-v10 && ! -L /run/byway-v10 ]]
if compgen -G '/run/byway-v10-witness.*' >/dev/null ||
   compgen -G '/sys/fs/cgroup/byway-v9.*' >/dev/null; then
    echo 'V10 witness refused: stale endpoint or cgroup' >&2
    exit 1
fi
ip -6 route add 2001:db8:99::2/128 via 2001:db8:20::1 dev hostpol src 2001:db8:20::2 table 1918
ip -6 rule add pref 519 fwmark 0xf00/0xf00 lookup 1918
nft add table ip byway_witness_foreign
nft add chain ip byway_witness_foreign untouched
exec /usr/bin/python3 -I -S /mnt/witness.py
