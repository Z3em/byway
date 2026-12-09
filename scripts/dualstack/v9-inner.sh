#!/bin/bash
set -euo pipefail
[[ $# == 1 && $EUID == 0 && ( $1 == orderly || $1 == fault ) ]]
source /mnt/net.sh
source /mnt/topology.sh
network_guard
peer= peerfd= observer=
# The peer is a bounded sleep in its own topology namespace. No policy
# installation, cgroup placement, or admission is performed by this wrapper.
setup_dualstack_network >/dev/null
IFS= read -r peerstat <"/proc/$peer/stat"
read -r -a fields <<<"${peerstat##*) }"
[[ ${fields[1]:-} == "$BASHPID" && ${fields[19]:-} =~ ^[0-9]+$ ]]
runtime_wait_topology_ready
# A known unrelated rule/route and unhooked nft table test preservation.
ip -6 route add 2001:db8:99::2/128 via 2001:db8:20::1 dev hostpol src 2001:db8:20::2 table 1918
ip -6 rule add pref 519 fwmark 0xf00/0xf00 lookup 1918
nft add table ip byway_witness_foreign
nft add chain ip byway_witness_foreign untouched
exec {peerfd}<&-
# Python holds original peer and daemon pidfds; Bash waits only after the
# witness asks the exact topology child to terminate.
/usr/bin/python3 -I -S /mnt/witness.py "$1" "$peer" "${fields[19]}"
wait "$peer" || :
