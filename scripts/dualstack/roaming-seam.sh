#!/bin/bash
# Post-prepare roaming seam: no cgroup writes, no BPF, no guest, no VM.
# Runs the dsRoamRun crash window (verify -> set6 del -> start4) for real in a
# disposable unprivileged user/network namespace, with only the cgroup2/BPF
# hook-count query stubbed.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
cd -- "$(dirname -- "$0")"
if (($# == 0)); then
    [[ $EUID != 0 ]] || { echo 'Run as an ordinary account' >&2; exit 1; }
    [[ -n ${BYWAY_ROAMING_SEAM_BINARY:-} && ${BYWAY_ROAMING_SEAM_BINARY} == /* && -x $BYWAY_ROAMING_SEAM_BINARY ]] \
        || { echo 'BYWAY_ROAMING_SEAM_BINARY must be an absolute executable test binary' >&2; exit 1; }
    exec 3</proc/self/ns/net 4</proc/self/ns/user
    exec timeout --kill-after=3s 30s unshare -Urn -- /bin/bash ./roaming-seam.sh inner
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
if output=$(BYWAY_DUALSTACK_ROAMING_SEAM=1 "$BYWAY_ROAMING_SEAM_BINARY" \
    -test.v -test.run '^TestRoamingSeamPostPrepare$' 2>&1); then
    printf '%s\n' "$output"
else
    rc=$?
    printf '%s\n' "$output" >&2
    exit "$rc"
fi
if ! grep -Eq '^--- PASS: TestRoamingSeamPostPrepare \(' <<<"$output"; then
    printf 'Roaming seam did not run and pass; build with the byway_roaming_seam tag\n' >&2
    exit 1
fi
printf 'DUALSTACK roaming seam PASS\n'
