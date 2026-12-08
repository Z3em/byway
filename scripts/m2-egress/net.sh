# Shared topology for the disposable guest and the unprivileged mechanical
# smoke. Source only; functions have no standalone entry point.
try_self_move() {
    # Keep redirection on the builtin. In Bash a failed group redirection
    # with `if ! { ...; } >file` can skip the refusal branch.
    printf '0\n' 2>/dev/null >"$1/cgroup.procs"
}

network_guard() {
    local outer current
    outer=$(readlink /proc/self/fd/3)
    current=$(readlink /proc/self/ns/net)
    [[ $outer == net:\[* && $outer != "$current" ]] || return 1
    # Refuse before mutation unless this looks like a fresh netns.
    [[ $(ip -o link show | wc -l) == 1 && -z $(ip -o link show up) ]] &&
        [[ $(ip -o link show dev lo) == "1: lo:"* ]]
}

setup_network() {
    local i peer_ns side prefix
    network_guard || return 1
    local lifetime=60
    if [[ ${BYWAY_DUALSTACK_PHASE:-} == launch-v7 ]]; then lifetime=82; fi
    unshare --net -- sleep "$lifetime" & peer=$!
    for ((i=0;i<100;i++)); do
        peer_ns=$(readlink "/proc/$peer/ns/net" 2>/dev/null || :)
        [[ $peer_ns == net:\[* && $peer_ns != "$(readlink /proc/self/ns/net)" &&
           $peer_ns != "$(readlink /proc/self/fd/3)" ]] && break
        sleep .02
    done
    (( i < 100 )) || return 1
    # Target namespace is the live fixture child; it is bounded by the
    # supervising timeout. Pin its namespace for nsenter operations.
    exec {peerfd}<"/proc/$peer/ns/net"
    [[ $(readlink "/proc/self/fd/$peerfd") == "$peer_ns" ]] || return 1
    ip link set lo up
    peer_ip link set lo up
    for side in direct hostpol; do
        prefix=10
        [[ $side != hostpol ]] || prefix=20
        ip link add "$side" type veth peer name "${side}p" netns "$peer"
        ip link set "$side" up
        peer_ip link set "${side}p" up
        ip -6 addr add "2001:db8:$prefix::2/64" dev "$side" nodad
        peer_ip -6 addr add "2001:db8:$prefix::1/64" dev "${side}p" nodad
    done
    ip -4 addr add 198.51.100.2/24 dev hostpol
    peer_ip -4 addr add 198.51.100.1/24 dev hostpolp
    peer_ip -6 addr add 2001:db8:99::1/128 dev lo nodad
    peer_ip -4 addr add 192.0.2.99/32 dev lo
    ip -4 route add 192.0.2.99/32 via 198.51.100.1 dev hostpol src 198.51.100.2
    ip -6 route add 2001:db8:99::1/128 via 2001:db8:20::1 dev hostpol src 2001:db8:20::2
    [[ ${1:-} != dualstack ]] || return 0
    ip -6 route add 2001:db8:99::1/128 via 2001:db8:10::1 dev direct src 2001:db8:10::2 table 1717
    ip -6 rule add priority 217 iif lo to 2001:db8:99::1/128 fwmark 0x10000/0xffffffff lookup 1717
}

in_peer() { nsenter --net="/proc/self/fd/$peerfd" -- "$@"; }
peer_ip() { in_peer ip "$@"; }

start_observer() {
    local i
    in_peer /usr/bin/python3 -I -S "$1" peer "$work/done" >"$work/peer.log" 2>&1 & observer=$!
    for ((i=0;i<100;i++)); do
        grep -qx 'M2_EGRESS event=peer_ready' "$work/peer.log" && return 0
        kill -0 "$observer" 2>/dev/null || break
        sleep .02
    done
    return 1
}

stop_network() {
    # A running observer is bounded even if its shell is interrupted.
    if [[ -n $observer ]]; then wait "$observer" || :; fi
    if [[ -n $peer ]]; then kill "$peer" 2>/dev/null || :; wait "$peer" || :; fi
    if [[ -n $peerfd ]]; then exec {peerfd}<&-; fi
    # Namespace exit reclaims only its temporary routes, rules and links.
}
