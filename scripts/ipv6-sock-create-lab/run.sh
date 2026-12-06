#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
here=$PWD
target=2001:db8:99::1
other=2001:db8:99::2
mark=0x10000
oc=0xca6c
both=0x1ca6c

die() { echo "$*" >&2; exit 1; }
route_check() {
    local want=$1 route
    shift
    route=$(ip "$@")
    printf '%s\n' "$route"
    [[ " $route " == *" dev $want "* ]] || die "Expected $want: ip $*"
}
guard() {
    [[ $EUID == 0 && ${BYWAY_IPV6_LAB:-} == disposable-qemu ]] ||
        die 'Requires explicit BYWAY_IPV6_LAB=disposable-qemu and root in a disposable QEMU guest.'
    case $(systemd-detect-virt --vm) in qemu|kvm) ;; *) die 'QEMU/KVM required.';; esac
}
guard
if [[ $# == 0 ]]; then
    [[ -x $here/loader && -x $here/m1-fixture ]] || die 'Missing offline fixture binaries (see README).'
    exec 3</proc/self/ns/net
    exec unshare --net bash "$here/run.sh" inner
fi
outer=$(readlink /proc/self/fd/3)
current=$(readlink /proc/self/ns/net)
[[ $outer == net:\[* && $outer != "$current" ]] || die 'Not in the fixture network namespace.'

probe() {
    local role=$1 group=$2 phase=$3
    (
        if [[ -n $group ]]; then
            [[ $group =~ ^/sys/fs/cgroup/byway-ipv6-lab\.[[:alnum:]]{6}/(app|host)$ ]]
            # Move the exec'ing process before changing credentials or opening sockets.
            printf '%s\n' "$BASHPID" >"$group/cgroup.procs" || exit 1
        fi
        exec setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all \
            --ambient-caps=-all --bounding-set=-all --no-new-privs \
            python3 -IB "$here/probe.py" "$role" "$phase" "${group:-${app%/*}/control}"
    )
}
candidate() {
    ip -6 rule "$1" priority 217 to "$target/128" fwmark "$mark/$mark" lookup 1717
}
candidate_route() {
    ip -6 route "$1" "$target/128" via 2001:db8:10::1 dev direct src 2001:db8:10::2 table 1717
}
main_default() {
    ip -6 route "$1" default via 2001:db8:10::1 dev direct table main "${@:2}"
}
direct_address() {
    ip -6 addr "$1" 2001:db8:10::2/64 dev direct "${@:2}"
}
withdraw_candidate() {
    candidate del
    candidate_route del
}
install_candidate() {
    candidate_route add
    candidate add
}
fresh() {
    echo "LIFECYCLE fresh stage=$1 eligibility=$2"
    probe explicit-app "$app" "m1-$2"
    probe explicit-host-policy "${app%/*}/host" unmarked
    probe unmanaged '' unmarked
}
lifecycle() {
    # One unprivileged process keeps the same descriptors through all stages.
    # Its stdout is only the handshake; observations go to the fixture log.
    coproc HELD { probe held-app "$app" held; }
    local reader=${HELD[0]} writer=${HELD[1]} pid=$HELD_PID addr_state route_state
    held_step() {
        local ack
        printf '%s\n' "$1" >&"$writer"
        IFS= read -r -t 10 ack <&"$reader" && [[ $ack == "done $1" ]] ||
            die "Held probe did not acknowledge $1"
    }
    held_step initial
    fresh initial eligible

    # No automatic eligibility controller: the fixture explicitly withdraws
    # before perturbing either prerequisite and reinstalls only after restore.
    withdraw_candidate
    direct_address del
    addr_state=$(ip -6 -o addr show dev direct scope global)
    route_state=$(ip -6 route show table main default)
    [[ -z $addr_state ]] || die 'Direct global address remains'
    [[ $route_state == *"via 2001:db8:10::1 dev direct"* ]] ||
        die 'Address loss also removed direct main default'
    fresh address-absent fallback
    held_step address-absent
    direct_address add nodad
    install_candidate
    fresh address-restored eligible
    held_step address-restored

    withdraw_candidate
    main_default del
    route_state=$(ip -6 route show table main default)
    addr_state=$(ip -6 -o addr show dev direct scope global)
    [[ -z $route_state ]] || die 'Direct main default remains'
    [[ $addr_state == *"2001:db8:10::2/64"* ]] ||
        die 'Default loss also removed direct global address'
    fresh default-absent fallback
    held_step default-absent
    main_default add
    install_candidate
    fresh default-restored eligible
    held_step default-restored

    withdraw_candidate
    fresh candidate-only-withdrawn fallback
    held_step candidate-only-withdrawn
    install_candidate
    fresh candidate-reinstalled eligible
    held_step candidate-reinstalled
    printf 'quit\n' >&"$writer"
    wait "$pid"
}
automatic_expiry() (
    local watcher= reader writer status=0
    trap 'if [[ -n $watcher ]]; then
              kill -TERM "$watcher" 2>/dev/null || :
              wait "$watcher" || echo "EXPIRY observer exited with failure" >&2
          fi' EXIT
    trap 'exit 143' TERM
    trap 'exit 130' INT
    trap 'exit 129' HUP
    expiry_state() {
        local expected=$1 event
        IFS= read -r -t 12 event <&"$reader" || die "EXPIRY no observer event: $expected"
        echo "$event"
        [[ $event == "EXPIRY state=$expected "* ]] || die "EXPIRY expected $expected"
    }
    expiry_fresh() {
        local dev=vpn
        [[ $2 != eligible ]] || dev=direct
        route_check "$dev" -6 route get "$target" mark "$mark"
        fresh "automatic-$1" "$2"
    }

    echo 'EXPIRY BEGIN fixture snapshot/reconcile (no loss-point delete)'
    # Previous phases use manual policy; release it before the observer
    # starts. From here on only the observer writes candidate policy.
    withdraw_candidate
    coproc EXPIRY { exec python3 -IB "$here/expiry.py"; }
    watcher=$EXPIRY_PID reader=${EXPIRY[0]} writer=${EXPIRY[1]}
    expiry_state 'permanent/permanent policy=eligible'
    expiry_fresh initial eligible

    direct_address change nodad valid_lft 4 preferred_lft 4
    expiry_state 'finite/permanent policy=eligible'
    expiry_state 'absent/permanent policy=fallback'
    expiry_fresh address-expired fallback
    direct_address add nodad
    expiry_state 'permanent/permanent policy=eligible'
    expiry_fresh address-restored eligible

    main_default replace expires 4
    expiry_state 'permanent/finite policy=eligible'
    expiry_state 'permanent/absent policy=fallback'
    expiry_fresh default-expired fallback
    main_default replace
    expiry_state 'permanent/permanent policy=eligible'
    expiry_fresh default-restored eligible

    printf 'quit\n' >&"$writer"
    wait "$watcher" || status=$?
    watcher=
    (( status == 0 )) || die "EXPIRY observer failed: $status"
    echo 'EXPIRY PASS independently expired and restored both prerequisites'
)
assert_empty() {
    [[ -z $(cat "$1/cgroup.procs") ]] || die "Socket owners not drained from $1"
}
if [[ ${1:-} == attached || ${1:-} == detached ]]; then
    [[ ${2:-} =~ ^/sys/fs/cgroup/byway-ipv6-lab\.[[:alnum:]]{6}/app$ ]] ||
        die 'Invalid fixture app cgroup.'
fi
if [[ $# == 3 && $1 == attached ]]; then
    app=$2
    phase=$3
    case "$phase" in
        baseline)
            probe explicit-app "$app" baseline
            probe explicit-host-policy "${app%/*}/host" unmarked
            probe unmanaged '' unmarked
            ;;
        lifecycle) lifecycle ;;
        automatic-expiry) automatic_expiry ;;
        wireguard)
            source "$here/wireguard.sh"
            wireguard
            ;;
        seed-exact|seed-other|replace|merge)
            probe explicit-app "$app" "$phase"
            ;;
        *) die 'Invalid attached phase.' ;;
    esac
    assert_empty "$app"
    assert_empty "${app%/*}/host"
    echo 'Socket owners drained; returning to loader for detach.'
    exit 0
fi
if [[ $# == 2 && $1 == detached ]]; then
    app=$2
    probe app-after-detach "$app" unmarked
    exit 0
fi
[[ $# == 1 && $1 == inner ]] || die 'Invalid phase.'
[[ $(stat -f -c %t /sys/fs/cgroup) == 63677270 ]] || die 'Requires cgroup v2.'
for helper in ip nft; do
    command -v "$helper" >/dev/null || die "WG PREFLIGHT missing $helper; use a pre-provisioned offline guest."
done
if [[ -x $here/wg-offline ]]; then
    WG=$here/wg-offline
else
    WG=$(command -v wg) || die 'WG PREFLIGHT missing wg; build the ISO with a trusted wg executable or use a pre-provisioned guest.'
fi
"$WG" --version || die 'WG PREFLIGHT wg --version failed; provide a guest-compatible executable.'
export WG
ip link add wgcheck type wireguard || die 'WG PREFLIGHT kernel WireGuard unavailable.'
ip link del wgcheck
echo 'WG PREFLIGHT helper and kernel link checks passed'
scratch= cg= peer= server=
discard_notice() {
    echo 'Discard the offline overlay before retrying; do not broaden cleanup.' >&2
}
population() {
    local event value
    while read -r event value; do
        if [[ $event == populated && $value =~ ^[01]$ ]]; then
            printf '%s\n' "$value"
            return 0
        fi
    done <"$1/cgroup.events"
    return 1
}
drain_group() {
    local dir=$1 populated i
    populated=$(population "$dir") || return 1
    [[ $populated == 1 ]] || return 0
    printf '1\n' >"$dir/cgroup.kill" || return 1
    for ((i=0;i<40;i++)); do
        populated=$(population "$dir") || return 1
        [[ $populated != 0 ]] || return 0
        sleep .05
    done
    return 1
}
remove_groups() {
    local dir
    [[ $cg =~ ^/sys/fs/cgroup/byway-ipv6-lab\.[[:alnum:]]{6}$ ]] || return 1
    # Kill the owned subtree together, including the loader and any probes
    # that have moved from control into app or host.
    drain_group "$cg" || return 1
    for dir in "$cg/control" "$cg/app" "$cg/host" "$cg"; do
        if [[ -d $dir ]]; then
            [[ $(population "$dir") == 0 ]] || return 1
            rmdir -- "$dir" || return 1
        fi
    done
}
cleanup() {
    local status=$?
    trap - EXIT
    trap 'discard_notice; status=1' INT TERM HUP
    if [[ -n $cg ]] && ! remove_groups; then
        echo "Could not verify or remove the fixture cgroups: $cg" >&2
        discard_notice
        status=1
    fi
    if [[ -n $scratch ]] && ! { rm -f -- "$scratch/peer.log" "$scratch/wg-peer.log" && rmdir -- "$scratch"; }; then
        discard_notice
        status=1
    fi
    # All links/routes/rules belong to short-lived network namespaces.
    exit "$status"
}
trap cleanup EXIT
trap 'discard_notice; exit 130' INT
trap 'discard_notice; exit 143' TERM
trap 'discard_notice; exit 129' HUP
# Always invoked as a background job: exec keeps $! as the fixture PID.
in_control() {
    printf '%s\n' "$BASHPID" >"$cg/control/cgroup.procs" || exit 1
    exec "$@"
}
scratch=$(mktemp -d /tmp/byway-ipv6-net.XXXXXX)
cg=$(mktemp -d /sys/fs/cgroup/byway-ipv6-lab.XXXXXX)
echo "Fixture cgroups: $cg/{control,app,host}"
mkdir -- "$cg/control" "$cg/app" "$cg/host"
in_control unshare --net sleep infinity & peer=$!
for ((i=0;i<100;i++)); do
    peer_ns=$(readlink "/proc/$peer/ns/net" 2>/dev/null || :)
    [[ -n $peer_ns && $peer_ns != "$current" && $peer_ns != "$outer" ]] && break
    sleep .05
done
[[ -n $peer_ns && $peer_ns != "$current" && $peer_ns != "$outer" ]] || die 'Peer namespace unavailable.'
in_peer() { nsenter -t "$peer" -n -- "$@"; }
pip() { in_peer ip "$@"; }
ip link set lo up
pip link set lo up
for side in direct vpn; do
    prefix=10 v4prefix=203.0.113
    [[ $side != vpn ]] || { prefix=20; v4prefix=198.51.100; }
    ip link add "$side" type veth peer name "${side}p"
    ip link set "${side}p" netns "$peer"
    ip link set dev "$side" addrgenmode none
    pip link set dev "${side}p" addrgenmode none
    ip link set "$side" up
    pip link set "${side}p" up
    ip -6 addr add "2001:db8:$prefix::2/64" dev "$side" nodad
    pip -6 addr add "2001:db8:$prefix::1/64" dev "${side}p" nodad
    ip -4 addr add "$v4prefix.2/24" dev "$side"
    pip -4 addr add "$v4prefix.1/24" dev "${side}p"
done
ip -6 addr add fe80::2/64 dev vpn nodad
ip -6 addr add fe80::10/64 dev direct nodad
pip -6 addr add fe80::1/64 dev vpnp nodad
pip -6 addr add "$target/128" dev lo nodad
pip -6 addr add "$other/128" dev lo nodad
pip -4 addr add 192.0.2.99/32 dev lo
pip -4 addr add 192.0.2.100/32 dev lo
# Explicit synthetic fixture defaults; these sysctls are network-namespace local.
for dev in all direct vpn; do sysctl -qw "net.ipv4.conf.$dev.rp_filter=0"; done
for dev in all directp vpnp; do in_peer sysctl -qw "net.ipv4.conf.$dev.rp_filter=0"; done
main_default add
ip -6 route add default via 2001:db8:20::1 dev vpn table 51820
ip -4 route add default via 203.0.113.1 dev direct
ip -4 route add default via 198.51.100.1 dev vpn table 51820
for family in -4 -6; do
    ip "$family" rule add priority 218 lookup main suppress_prefixlength 0
    ip "$family" rule add priority 219 not fwmark "$oc/0xffffffff" lookup 51820
    ip "$family" rule show
done

# The mark by itself is neutral on zero-mark traffic in this synthetic RPDB.
# It is NOT neutral if combined with the exact exception mark.
for family in -4 -6; do
    dst=$other
    [[ $family != -4 ]] || dst=192.0.2.99
    route_check vpn "$family" route get "$dst" mark 0
    route_check vpn "$family" route get "$dst" mark "$mark"
    route_check direct "$family" route get "$dst" mark "$oc"
    route_check vpn "$family" route get "$dst" mark 0x20
    route_check vpn "$family" route get "$dst" mark "$both"
done
install_candidate
ip -6 rule show
route_check direct -6 route get "$target" mark "$mark"
route_check direct -6 route get "$target" mark 0x10020
route_check direct -6 route get "$target" mark "$both" # /128, not VPN exemption
route_check vpn -6 route get "$target" mark 0
route_check vpn -6 route get "$target" mark 0x20
route_check vpn -6 route get 2001:db8:20::1 mark "$mark"
route_check vpn -6 route get fe80::1 oif vpn mark "$mark"

in_control nsenter -t "$peer" -n -- python3 -IB "$here/probe.py" server >"$scratch/peer.log" 2>&1 & server=$!
for ((i=0;i<100;i++)); do
    grep -qx ready "$scratch/peer.log" && break
    kill -0 "$server" 2>/dev/null || break
    sleep .05
done
grep -qx ready "$scratch/peer.log" || { cat "$scratch/peer.log" >&2; die 'Probe server did not start.'; }
# Exactly one owned link per phase. Wait for close before loading the next;
# writer order within a program follows the emitted instructions.
for phase in seed-exact seed-other replace merge baseline; do
    in_control "$here/loader" "$cg/app" "$here/run.sh" "$phase" & loader=$!
    if ! wait "$loader"; then
        cat "$scratch/peer.log" >&2
        die "Loader or attached test phase failed: $phase."
    fi
done
BYWAY_IPV6_M1_FIXTURE=1 BYWAY_IPV6_FIXTURE_APP="$cg/app" \
    BYWAY_WG_PEER_PID="$peer" BYWAY_WG_PEER_NS="$peer_ns" BYWAY_WG_SCRATCH="$scratch" \
    in_control "$here/m1-fixture" '-test.run=^TestIPv6LifecycleFixtureM1$' -test.v & m1=$!
if ! wait "$m1"; then
    cat "$scratch/peer.log" >&2
    [[ ! -f $scratch/wg-peer.log ]] || cat "$scratch/wg-peer.log" >&2
    die 'M1 coexistence, IPv6 lifecycle, WireGuard or automatic expiry phase failed.'
fi
in_control bash "$here/run.sh" detached "$cg/app" & detached=$!
wait "$detached"
assert_empty "$cg/app"
assert_empty "$cg/host"
echo 'All fixture assertions passed.'
