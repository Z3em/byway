#!/bin/bash
# Invoked only by the fixed driver, with no inherited namespace descriptors.
set -euo pipefail
source /mnt/net.sh
[[ $# == 3 && $1 =~ ^/sys/fs/cgroup/byway-dualstack\.[[:alnum:]]{8}$ ]]
case "$2:$3" in
    direct:v4first|direct:v6first|direct:roam4|direct:roam6|direct:roam0|host:host|control:unmanaged|absent:absent) ;;
    *) exit 41 ;;
esac
group=$1/$2
if try_self_move "$group"; then :
else echo "DUALSTACK placement refused: $2" >&2; exit 42
fi
# Even an unexpected successful absent placement must never send.
[[ $2 != absent ]]
IFS= read -r membership </proc/self/cgroup
[[ $membership == "0::${group#/sys/fs/cgroup}" ]]
read -r pid rest </proc/self/stat
exec 3<&-
exec /usr/bin/env -i /usr/bin/setpriv \
    --reuid "$SUDO_UID" --regid "$SUDO_GID" --clear-groups \
    --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs \
    /usr/bin/python3 -I -S /mnt/probe.py send "$3" "$SUDO_UID" "$SUDO_GID" \
    "$pid" "${group#/sys/fs/cgroup}"
