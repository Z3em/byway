#!/bin/bash
set -euo pipefail
umask 077
die() { echo "DUALSTACK refused: $*" >&2; exit 1; }
[[ $# == 0 && $EUID == 0 && ${BYWAY_IPV6_LAB:-} == disposable-qemu ]] || die guest
[[ ${SUDO_UID:-} =~ ^[1-9][0-9]{0,9}$ && ${SUDO_GID:-} =~ ^[1-9][0-9]{0,9}$ ]] || die identity
(( SUDO_UID < 4294967295 && SUDO_GID < 4294967295 )) || die identity
case $(systemd-detect-virt --vm) in qemu|kvm) ;; *) die VM ;; esac
[[ $(findmnt -rn -M /mnt -t iso9660 -o OPTIONS) =~ (^|,)ro(,|$) ]] || die ISO
phase=${BYWAY_DUALSTACK_PHASE:-udp}
peer_mode=peer
case "$phase" in
    udp|observer-loss) probe=probe.py ;;
    orderly-stop) probe=probe.py; peer_mode=orderly-peer ;;
    ipv6-notify) probe=probe.py; peer_mode=notify-peer ;;
    runtime) probe=tcp.py; peer_mode=runtime-peer ;;
    launch-v4) probe=launch-v4-peer.py; peer_mode=launch-v4-peer ;;
    launch-v7) probe=launch-v7-peer.py; peer_mode=launch-v7-peer ;;
    launch-v8) probe=launch-v8-peer.py; peer_mode=launch-v8-peer ;;
    tcp) probe=tcp.py ;;
    *) die phase ;;
esac
witnessed=false
if [[ $phase == observer-loss || $phase == orderly-stop || $phase == ipv6-notify || $phase == runtime || $phase == launch-v4 || $phase == launch-v[78] ]]; then witnessed=true; fi
files=(dual.test "$probe" launch.sh identity.py net.sh topology.sh)
if $witnessed; then files+=(reap.py); fi
if [[ $phase == launch-v4 ]]; then files+=(tcp.py v4-launch v4-stub direct-probe host-probe); fi
if [[ $phase == launch-v[78] ]]; then files+=(tcp.py v7-launch v7-stub v7-probe "byway-${phase#launch-}.desktop"); fi
for f in "${files[@]}"; do
    [[ $(findmnt -rn -T "/mnt/$f" -t iso9660 -o TARGET) == /mnt ]] || die file
done
source /mnt/net.sh
source /mnt/topology.sh
network_guard || die namespace
protected() { [[ $(stat -c '%u:%g:%a' -- "$1") == 0:0:[57][0145][0145] ]]; }
if [[ $phase == launch-v4 ]]; then
    for f in /mnt /mnt/{v4-launch,v4-stub,direct-probe,host-probe}; do
        meta=$(stat -c '%u:%g:%a' -- "$f") || die launch_media_stat
        if [[ $meta != 0:0:[57][0145][0145] ]]; then
            echo "DUALSTACK launch media anchor $f has uid:gid:mode $meta; mount with -o ro,uid=0,gid=0" >&2
            die launch_media_owner
        fi
    done
    [[ $(< /proc/sys/fs/suid_dumpable) == 0 ]] || die launch_requires_suid_dumpable_zero
fi
if [[ $phase == launch-v[78] ]]; then
    [[ $SUDO_UID:$SUDO_GID == 1000:1000 ]] || die v7_fixed_account
    for f in /mnt /mnt/{v7-launch,v7-stub,v7-probe,dual.test,loader}; do
        protected "$f" || die v7_root_owned_readonly_media
    done
fi
[[ $(findmnt -rn -M /sys/fs/cgroup -o FSTYPE) == cgroup2 ]] || die cgroup2
protected /sys/fs/cgroup || die cgroup_root
work= cg= observer= peer= peerfd= controller=
observer_start= peer_start= controller_start=
remember_child() {
    local role=$1 pid stat
    local -a fields
    pid=${!role}
    IFS= read -r stat <"/proc/$pid/stat" || return 1
    # Field 3 (state) starts after the last ') '; fields 4 and 22
    # hold this wrapper's PID and the child's start time respectively.
    read -r -a fields <<<"${stat##*) }"
    [[ ${fields[1]:-} == "$BASHPID" && ${fields[19]:-} =~ ^[0-9]+$ ]] || return 1
    printf -v "${role}_start" '%s' "${fields[19]}"
}
reap_child() {
    local role=$1 mode=$2 start_var=${1}_start pid result=0
    pid=${!role}
    [[ -n $pid ]] || return 0
    reaped_pid=$pid reaped_status=
    /usr/bin/python3 -I -S /mnt/reap.py "$pid" "${!start_var:--1}" "$mode" || result=$?
    # Never wait or signal again by numeric PID after an uncertain result.
    printf -v "$role" ''
    if (( result > 1 )); then
        echo "DUALSTACK bounded reap incomplete: $role pid=$pid" >&2
        return 1
    fi
    reaped_status=0
    wait "$pid" || reaped_status=$?
    if (( result != 0 )); then
        echo "DUALSTACK bounded reap exceeded graceful deadline: $role pid=$pid" >&2
        return 1
    fi
}
cleanup() {
    local rc=$? child
    trap - EXIT
    trap '' HUP INT TERM
    if $witnessed; then
        # Failure cleanup is not a containment witness. Attempt all owned
        # children independently, even if a prior reap exhausted its budget.
        reap_child controller abort || rc=1
        reap_child observer abort || rc=1
        reap_child peer abort || rc=1
        if [[ -n $peerfd ]]; then exec {peerfd}<&- || rc=1; fi
    else
        stop_network
    fi
    if [[ -n $cg ]]; then
        for child in "$cg/direct" "$cg/host" "$cg/control" "$cg"; do
            if [[ -d $child ]]; then rmdir -- "$child" || rc=1; fi
        done
    fi
    if [[ -n $work ]]; then
        if [[ -f $work/peer.log ]]; then cat -- "$work/peer.log" || rc=1; fi
        if [[ $phase == launch-v8 ]]; then rm -f -- "$work/"curl-{ordinary,shortcut} || rc=1; fi
        rm -f -- "$work/"{peer.log,done,baseline,ready,witness,contained,verdict,stop,record.tmp,peer.before,peer.after,initial,deprecated,restored,recovery,attempts,stable_time,launch_orderly,launch_orderly_ack,launch_fault_armed} &&
            rmdir -- "$work" || rc=1
    fi
    if (( rc != 0 )); then echo 'DUALSTACK failure: discard disposable overlay'; fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d /tmp/byway-dualstack-net.XXXXXXXX)
cg=$(mktemp -d /sys/fs/cgroup/byway-dualstack.XXXXXXXX)
mkdir -- "$cg/direct" "$cg/host" "$cg/control"
for group in "$cg" "$cg/direct" "$cg/host" "$cg/control"; do
    protected "$group" && [[ $(stat -c '%u:%g:%a' "$group/cgroup.procs") == 0:0:644 ]] || die group
done
setup_dualstack_network
if $witnessed; then remember_child peer || die peer_identity; fi
if [[ $phase == ipv6-notify || $phase == runtime || $phase == launch-v4 || $phase == launch-v[78] ]]; then
    ip -6 route add 2001:db8:99::2/128 via 2001:db8:20::1 dev hostpol src 2001:db8:20::2 table 1918
    ip -6 rule add pref 519 fwmark 0xf00/0xffffffff lookup 1918
fi
if [[ $phase == runtime || $phase == launch-v4 || $phase == launch-v[78] ]]; then
    runtime_wait_topology_ready || die runtime_topology_not_ready
fi
# Exec so the pidfd held by the roaming controller refers to the observer,
# not to a shell waiting for it.
(
    exec /usr/bin/nsenter --net="/proc/self/fd/$peerfd" -- \
        /usr/bin/python3 -I -S "/mnt/$probe" "$peer_mode" "$work/done"
) >"$work/peer.log" 2>&1 & observer=$!
if $witnessed; then remember_child observer || die observer_identity; fi
for ((i=0;i<100;i++)); do
    grep -qx 'DUALSTACK event=peer_ready' "$work/peer.log" && break
    kill -0 "$observer" 2>/dev/null || die observer
    sleep .02
done
(( i < 100 )) || die observer_timeout
run_controller() {
    exec {peerfd}<&-
    try_self_move "$cg/control" || die controller_placement
    export BYWAY_DUALSTACK_GROUP="$cg" BYWAY_DUALSTACK_OBSERVER="$observer"
    local budget=19s
    if [[ $phase == launch-v[78] ]]; then budget=65s; fi
    exec /mnt/dual.test -test.run '^TestDualStackGuest$' -test.v -test.timeout="$budget"
}
if $witnessed; then
    export BYWAY_DUALSTACK_GROUP="$cg" BYWAY_DUALSTACK_OBSERVER="$observer"
    export BYWAY_DUALSTACK_LOSS_WORK="$work" BYWAY_DUALSTACK_LOSS_WRAPPER="$BASHPID"
    export BYWAY_DUALSTACK_LOSS_PEER_NS
    BYWAY_DUALSTACK_LOSS_PEER_NS=$(readlink "/proc/self/fd/$peerfd")
    diagnostic() {
        exec {peerfd}<&-
        export BYWAY_DUALSTACK_LOSS_ACTION="$1"
        exec /mnt/dual.test -test.run '^TestDualStackGuest$' -test.v -test.timeout=3s
    }
    await_record() {
        local i
        for ((i=0;i<200;i++)); do
            [[ ! -f $work/$1 ]] || return 0
            kill -0 "$controller" 2>/dev/null || return 1
            sleep .02
        done
        return 1
    }
    notify_probe_seen() {
        local stage=$1 dev=$2 source=$3 i
        await_record "$stage" || return 1
        for ((i=0;i<100;i++)); do
            if grep -qx "DUALSTACK event=ipv6_notify_peer stage=$stage family=4 dev=directp source=203.0.113.2" "$work/peer.log" &&
               grep -qx "DUALSTACK event=ipv6_notify_peer stage=$stage family=6 dev=$dev source=$source" "$work/peer.log"; then
                return 0
            fi
            kill -0 "$observer" 2>/dev/null || return 1
            sleep .02
        done
        return 1
    }
    notify_lifetime() {
        timeout --kill-after=.5s 1s /usr/sbin/ip -6 addr change 2001:db8:10::2/64 dev direct \
            nodad valid_lft forever preferred_lft "$1"
    }
    runtime_clock() {
        /usr/bin/python3 -I -S -c 'import time; print(time.monotonic_ns())'
    }
    runtime_bracket() {
        local stage=$1 cutoff i
        (diagnostic "$stage") || return 1
        cutoff=$(cat -- "$work/stable_time")
        [[ $cutoff =~ ^[0-9]+$ ]] || return 1
        # Observe elapsed attempts only; never grant a permit, and don't
        # extend a window based on packet ingress or attempt outcome.
        for ((i=0;i<180;i++)); do
            if [[ -f $work/attempts ]] &&
                awk -v cutoff="$cutoff" '$2>cutoff { n++ } END { exit !(n>=2) }' "$work/attempts"; then
                return 0
            fi
            kill -0 "$controller" 2>/dev/null || return 1
            sleep .02
        done
        return 1
    }
    peer_snapshot >"$work/peer.before" || die peer_baseline
    (diagnostic baseline)
    (run_controller) & controller=$!
    remember_child controller || die controller_identity
    export BYWAY_DUALSTACK_LOSS_CONTROLLER="$controller"
    if [[ $phase == launch-v[78] ]]; then
        # The controller owns its short admission/launch/drain budgets; give
        # it time for the single operator action before using bounded reap.
        for ((i=0;i<650;++i)); do
            kill -0 "$controller" 2>/dev/null || break
            sleep .1
        done
        reap_child controller finish && [[ $reaped_status == 0 ]] || die v7_controller_exit
        (diagnostic after)
        peer_snapshot >"$work/peer.after" || die v7_peer_post
        runtime_peer_snapshot_unchanged "$work/peer.before" "$work/peer.after" || die v7_peer_topology
        : >"$work/done"
        reap_child observer finish && [[ $reaped_status == 0 ]] || die v7_observer
        version=${phase#launch-}
        version=${version^^}
        count=12
        if [[ $phase == launch-v8 ]]; then count=2; fi
        grep -qx "$version event=peer_done count=$count" "$work/peer.log" || die launch_peer_matrix
        reap_child peer abort || die v7_peer_namespace_holder
        echo "$version event=mechanical_pass visual_readback=external"
        exit 0
    fi
    if [[ $phase == launch-v4 ]]; then
        await_record launch_orderly || die launch_v4_orderly
        (diagnostic launch_orderly)
        peer_snapshot >"$work/peer.after" || die peer_post
        runtime_peer_snapshot_unchanged "$work/peer.before" "$work/peer.after" || die peer_topology_changed
        echo 'V4 event=independent_peer stage=orderly foreign=unchanged'
        : >"$work/launch_orderly_ack"
        await_record launch_fault_armed || die launch_v4_observer_not_armed
        echo 'V4 event=independent_stimulus pending=true source=wrapper'
        notify_lifetime forever
        await_record contained || die launch_v4_containment
        reap_child controller finish && [[ $reaped_status == 0 ]] || die controller_exit
        (diagnostic after)
        peer_snapshot >"$work/peer.after" || die peer_post
        runtime_peer_snapshot_unchanged "$work/peer.before" "$work/peer.after" || die peer_topology_changed
        echo 'V4 event=independent_peer stage=fault foreign=unchanged'
        : >"$work/done"
        reap_child observer finish && [[ $reaped_status == 0 ]] || die observer_exit
        grep -qx 'V4 event=peer_done count=36' "$work/peer.log" || die launch_v4_peer
        echo 'V4 event=pass'
        exit 0
    fi
    await_record ready || die missing_parked_child
    if [[ $phase != runtime ]]; then (diagnostic before); fi
    if [[ $phase == runtime ]]; then
        runtime_bracket initial || die runtime_initial_bracket
        stamp=$(runtime_clock)
        echo "DUALSTACK event=runtime_edit stage=deprecated time=$stamp"
        notify_lifetime 0
        await_record deprecated || die missing_runtime_deprecation
        runtime_bracket deprecated || die runtime_deprecated_bracket
        stamp=$(runtime_clock)
        echo "DUALSTACK event=runtime_edit stage=restored time=$stamp"
        notify_lifetime forever
        await_record restored || die missing_runtime_recovery
        runtime_bracket restored || die runtime_restored_bracket
        stamp=$(runtime_clock)
        echo "DUALSTACK event=runtime_stop_requested time=$stamp controller=$controller"
        : >"$work/stop"
    elif [[ $phase == ipv6-notify ]]; then
        notify_probe_seen initial directp 2001:db8:10::2 || die notify_initial_probe
        echo 'DUALSTACK event=ipv6_notify_edit preferred_lft=0'
        notify_lifetime 0
        notify_probe_seen deprecated hostpolp 2001:db8:20::2 || die notify_deprecated_probe
        echo 'DUALSTACK event=ipv6_notify_edit preferred_lft=forever'
        notify_lifetime forever
        notify_probe_seen restored directp 2001:db8:10::2 || die notify_restored_probe
        # A same-value refresh queues a real datagram without dirtying the
        # recovered topology. The controller consumes it with a short buffer.
        echo 'DUALSTACK event=ipv6_notify_edit preferred_lft=forever refresh=true'
        notify_lifetime forever
    elif [[ $phase == orderly-stop ]]; then
        echo "DUALSTACK event=orderly_stop_requested controller=$controller"
        : >"$work/stop"
    else
        (diagnostic signal)
        reap_child observer finish || die observer_reap_failed
        echo "DUALSTACK event=observer_loss_reaped pid=$reaped_pid status=$reaped_status"
        [[ $reaped_status == 143 ]] || die unexpected_observer_exit
    fi
    await_record contained || die missing_containment
    peer_snapshot >"$work/peer.after" || die peer_post
    if [[ $phase == runtime ]]; then
        runtime_peer_snapshot_unchanged "$work/peer.before" "$work/peer.after" || die peer_topology_changed
    else
        cmp -s -- "$work/peer.before" "$work/peer.after" || die peer_topology_changed
    fi
    (diagnostic after)
    # Only the surviving wrapper can issue the success verdict.
    if [[ $phase == orderly-stop ]]; then
        echo "DUALSTACK event=orderly_stop_verdict controller=$controller observer=$observer"
    elif [[ $phase == ipv6-notify ]]; then
        echo "DUALSTACK event=ipv6_notify_verdict controller=$controller observer=$observer"
    elif [[ $phase == runtime ]]; then
        echo "DUALSTACK event=runtime_verdict controller=$controller observer=$observer"
    fi
    : >"$work/verdict"
    reap_child controller finish && [[ $reaped_status == 0 ]] || die controller_exit
    if [[ $phase == orderly-stop || $phase == ipv6-notify || $phase == runtime ]]; then
        kill -0 "$observer" 2>/dev/null || die observer_exited_before_finish
        : >"$work/done"
        reap_child observer finish && [[ $reaped_status == 0 ]] || die observer_exit
        event=${phase//-/_}
        grep -qx "DUALSTACK event=${event}_peer_done pid=$reaped_pid" "$work/peer.log" || die observer_did_not_finish
        echo "DUALSTACK event=${event}_reaped pid=$reaped_pid status=0"
        echo "DUALSTACK event=${event}_pass"
    else
        echo 'DUALSTACK event=observer_loss_pass'
    fi
    echo 'DUALSTACK assertions passed'
    exit 0
fi
(run_controller)
: >"$work/done"
wait "$observer"
observer=
echo 'DUALSTACK assertions passed'
