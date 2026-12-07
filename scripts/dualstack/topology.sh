# Source with the M2 topology primitives, in a fresh private netns only.
setup_dualstack_network() {
    setup_network dualstack || return 1
    ip -4 addr add 203.0.113.2/24 dev direct
    peer_ip -4 addr add 203.0.113.1/24 dev directp
    ip -4 route add default via 203.0.113.1 dev direct src 203.0.113.2 metric 100
    # Later inverted-exact lookup, not a tunnel and not the live host RPDB.
    ip -4 route add 192.0.2.99/32 via 198.51.100.1 dev hostpol src 198.51.100.2 table 1818
    ip -4 rule add priority 500 not fwmark 0xca6c/0xffffffff lookup 1818
    peer_ip -4 addr add 192.0.2.100/32 dev lo
    peer_ip -6 addr add 2001:db8:99::2/128 dev lo nodad
    ip -4 route add 192.0.2.100/32 via 198.51.100.1 dev hostpol src 198.51.100.2
    ip -6 route add 2001:db8:99::2/128 via 2001:db8:20::1 dev hostpol src 2001:db8:20::2
}

peer_snapshot() {
    peer_ip -o link show && peer_ip -o addr show &&
        peer_ip -4 route show table main && peer_ip -6 route show table main
}

# Runtime only: the explicit ULA/documentation addresses use nodad, but the
# automatic link-locals do not. Wait for both veth pairs (including our own
# side, before the address subscriber is armed) without changing DAD or
# filtering anything out of the subsequent topology witnesses.
runtime_veth_ready() {
    local dev=$1 expected=$2 side=$3 link addrs
    local -a cmd=(timeout --kill-after=.2s .5s ip)
    if [[ $side == peer ]]; then cmd=(in_peer "${cmd[@]}"); fi
    link=$("${cmd[@]}" -o link show dev "$dev") || return 2
    [[ $link == *'state UP '* && $link == *LOWER_UP* ]] || return 2
    addrs=$("${cmd[@]}" -o -6 addr show dev "$dev") || return 2
    awk -v expected="$expected" '
        $3 != "inet6" || /(^|[[:space:]])(dadfailed|deprecated)([[:space:]]|$)/ { bad=1 }
        $4 == expected && $5 == "scope" && $6 == "global" {
            global++
            if (/(^|[[:space:]])tentative([[:space:]]|$)/) pending=1
            next
        }
        $4 ~ /^fe80:.*\/64$/ && $5 == "scope" && $6 == "link" {
            local_count++
            if (/(^|[[:space:]])tentative([[:space:]]|$)/) pending=1
            next
        }
        { bad=1 }
        END {
            if (bad || global != 1 || local_count > 1) exit 2
            if (!local_count || pending) exit 1
        }
    ' <<<"$addrs"
}

runtime_wait_topology_ready() {
    local deadline=$((SECONDS+4)) spec status pending dev expected side
    while (( SECONDS < deadline )); do
        pending=0
        for spec in 'direct 2001:db8:10::2/64 local' 'hostpol 2001:db8:20::2/64 local' \
                    'directp 2001:db8:10::1/64 peer' 'hostpolp 2001:db8:20::1/64 peer'; do
            read -r dev expected side <<<"$spec"
            status=0
            runtime_veth_ready "$dev" "$expected" "$side" || status=$?
            case $status in
                0) ;;
                1) pending=1 ;;
                *) echo "DUALSTACK runtime topology readiness refused: dev=$dev expected=$expected side=$side" >&2
                   return 1 ;;
            esac
        done
        (( pending )) || return 0
        sleep .04
    done
    echo 'DUALSTACK runtime topology readiness timed out waiting for IPv6 link-local DAD' >&2
    return 1
}

runtime_peer_snapshot_unchanged() {
    if cmp -s -- "$1" "$2"; then return 0; fi
    echo 'DUALSTACK runtime peer topology snapshot diff (first 8192 bytes):' >&2
    diff -u --label peer.before --label peer.after -- "$1" "$2" | head -c 8192 >&2 || :
    printf '\n' >&2
    return 1
}
