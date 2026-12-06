# Sourced only by the guarded attached phase. No wg-quick, host configuration,
# forwarding, or real endpoints. Keep ephemeral keys on private pipes only.

wg_counters() {
    local stage=$1 family=$2 dst=$3 src=$4 port=$5
    nft -f - <<EOF
table inet byway_wg_lab {
    counter tx {}
    counter tx_exact {}
    counter saved {}
    counter rx {}
    counter reply_ct_exact {}
    counter restored {}

    chain observe_save {
        type filter hook postrouting priority mangle; policy accept;
        $family daddr $dst udp sport $port udp dport 52180 counter name tx
        $family saddr $src $family daddr $dst oifname "direct" udp sport $port udp dport 52180 meta mark $oc counter name tx_exact
        $family daddr $dst udp sport $port udp dport 52180 meta mark $oc ct mark set meta mark
        $family daddr $dst udp sport $port udp dport 52180 meta mark $oc ct mark $oc counter name saved
    }
    chain observe_restore {
        type filter hook prerouting priority mangle; policy accept;
        iifname "direct" $family saddr $dst $family daddr $src udp sport 52180 udp dport $port counter name rx
        iifname "direct" $family saddr $dst $family daddr $src udp sport 52180 udp dport $port ct direction reply ct mark $oc meta mark 0 counter name reply_ct_exact
        iifname "direct" $family saddr $dst $family daddr $src udp sport 52180 udp dport $port meta mark set ct mark
        iifname "direct" $family saddr $dst $family daddr $src udp sport 52180 udp dport $port meta mark $oc counter name restored
    }
}
EOF
    echo "WG OBSERVE phase=$stage outer=[$src]:$port -> [$dst]:52180 mark=$oc"
}

wg_assert_counters() {
    # One dump for the whole table, but counter reads are still not atomic.
    # Allow a bounded resample in case a final TCP FIN crosses the dump.
    python3 -IB -c '
import json, subprocess, sys, time
for _ in range(10):
    dump = subprocess.check_output(["nft", "-j", "list", "counters", "table", "inet", "byway_wg_lab"])
    counts = {c["name"]: c["packets"] for entry in json.loads(dump)["nftables"]
              if (c := entry.get("counter")) is not None}
    good = (counts["tx"] == counts["tx_exact"] == counts["saved"] > 0
            and counts["rx"] == counts["reply_ct_exact"] == counts["restored"] > 0)
    if good:
        break
    time.sleep(0.05)
print(f"WG MARKS phase={sys.argv[1]} skb/ct mark=0xca6c counters={counts}", flush=True)
assert good, counts
' "$1"
}

wg_timestamp() {
    # wg prints the public key alongside the timestamp; never relay it.
    "$@" | awk 'NF != 2 || $2 !~ /^[0-9]+$/ { bad=1 }
        { ts=$2 } END { if (bad || NR != 1) exit 1; print ts }'
}

wireguard() {
    local peer=${BYWAY_WG_PEER_PID:-} scratch=${BYWAY_WG_SCRATCH:-}
    local peer_ns control=${app%/*}/control
    [[ $peer =~ ^[1-9][0-9]*$ && $scratch =~ ^/tmp/byway-ipv6-net\.[[:alnum:]]{6}$ &&
        $(stat -c '%u:%a' -- "$scratch") == 0:700 ]] || die 'Invalid WG fixture context.'
    peer_ns=$(readlink "/proc/$peer/ns/net")
    [[ $peer_ns == "${BYWAY_WG_PEER_NS:-}" && $peer_ns == net:\[* &&
        $peer_ns != "$outer" && $peer_ns != "$current" &&
        $(cat "/proc/$peer/cgroup") == "0::${control#/sys/fs/cgroup}" ]] ||
        die 'Invalid WG fixture peer namespace.'
    in_peer() { nsenter -t "$peer" -n -- "$@"; }
    pip() { in_peer ip "$@"; }

    # Keep baseline links/listeners intact. Only table 51820 defaults are
    # replaced; the main default must carry the off-link outer endpoint.
    pip -4 addr add 192.0.2.180/32 dev lo
    pip -6 addr add 2001:db8:180::1/128 dev lo nodad
    pip link add wgpeer type wireguard
    pip link set wgpeer addrgenmode none
    pip -4 addr add 192.0.2.1/30 dev wgpeer
    pip -6 addr add 2001:db8:31::1/64 dev wgpeer nodad
    pip link set wgpeer up

    local peer_server i
    in_peer python3 -IB "$here/probe.py" wg-server >"$scratch/wg-peer.log" 2>&1 & peer_server=$!
    for ((i=0;i<100;i++)); do
        grep -qx ready "$scratch/wg-peer.log" && break
        kill -0 "$peer_server" 2>/dev/null || break
        sleep .05
    done
    grep -qx ready "$scratch/wg-peer.log" || die 'WG peer listener did not start.'

    set +x
    umask 077
    local stage family route_family dst src endpoint port old_index= index link
    local client_key peer_key client_pub peer_pub client_ts peer_ts
    local reader= writer= held_pid= ack route
    peer_key=$(in_peer "$WG" genkey)
    peer_pub=$(printf '%s\n' "$peer_key" | in_peer "$WG" pubkey 2>/dev/null)
    for stage in outer4 outer6; do
        if [[ $stage == outer4 ]]; then
            family=ip route_family=-4 dst=192.0.2.180 src=203.0.113.2
            endpoint=$dst:52180 port=52181
        else
            family=ip6 route_family=-6 dst=2001:db8:180::1 src=2001:db8:10::2
            endpoint=[$dst]:52180 port=52182
        fi

        # A new client key and new source port isolate the second session from
        # the previous crypto state and conntrack entry. setconf replaces the
        # old peer on the responder. Never log setconf diagnostics (key input).
        client_key=$("$WG" genkey)
        client_pub=$(printf '%s\n' "$client_key" | "$WG" pubkey 2>/dev/null)
        printf '[Interface]\nPrivateKey=%s\nListenPort=52180\n[Peer]\nPublicKey=%s\nAllowedIPs=192.0.2.2/32,2001:db8:31::2/128\n' \
            "$peer_key" "$client_pub" | in_peer "$WG" setconf wgpeer /dev/stdin >/dev/null 2>&1 ||
            die 'WG peer setconf failed (key-bearing diagnostics withheld).'
        ip link add wgtest type wireguard
        link=$(ip -o link show dev wgtest)
        index=${link%%:*}
        [[ $index =~ ^[1-9][0-9]*$ && $index != "$old_index" ]] ||
            die 'WG replacement device did not get a fresh ifindex.'
        ip link set wgtest addrgenmode none
        ip -4 addr add 192.0.2.2/32 dev wgtest
        ip -6 addr add 2001:db8:31::2/128 dev wgtest nodad
        printf '[Interface]\nPrivateKey=%s\nListenPort=%s\nFwMark=%s\n[Peer]\nPublicKey=%s\nEndpoint=%s\nAllowedIPs=0.0.0.0/0,::/0\n' \
            "$client_key" "$port" "$oc" "$peer_pub" "$endpoint" | "$WG" setconf wgtest /dev/stdin >/dev/null 2>&1 ||
            die 'WG client setconf failed (key-bearing diagnostics withheld).'
        unset client_key client_pub
        ip link set wgtest up
        ip -4 route replace default dev wgtest src 192.0.2.2 table 51820
        ip -6 route replace default dev wgtest src 2001:db8:31::2 table 51820

        route=$(ip "$route_family" route get "$dst" mark "$oc")
        [[ " $route " == *' dev direct '* ]] || die 'Exact outer mark did not select main default.'
        # Counterfactual RPDB lookup only; no synthetic edit to real WG skbs.
        route=$(ip "$route_family" route get "$dst" mark "$both")
        [[ " $route " == *' dev wgtest '* ]] || die 'Outer endpoint is not off-link in the inverted RPDB.'
        wg_counters "$stage" "$family" "$dst" "$src" "$port"
        client_ts=$(wg_timestamp "$WG" show wgtest latest-handshakes)
        peer_ts=$(wg_timestamp in_peer "$WG" show wgpeer latest-handshakes)
        [[ $client_ts == 0 && $peer_ts == 0 ]] || die 'WG handshake state not initially fresh.'
        echo "WG SESSION phase=$stage ifindex=$index latest-handshake-before=$client_ts/$peer_ts"

        if [[ $stage == outer4 ]]; then
            coproc WG_HELD { probe explicit-app "$app" wg-held; }
            reader=${WG_HELD[0]} writer=${WG_HELD[1]} held_pid=$WG_HELD_PID
        fi
        printf '%s\n' "$stage" >&"$writer"
        IFS= read -r -t 10 ack <&"$reader" && [[ $ack == "done $stage" ]] ||
            die "WG held socket did not acknowledge $stage."
        probe explicit-app "$app" "wg-$stage"
        probe explicit-host-policy "${app%/*}/host" "wg-$stage"
        probe unmanaged '' "wg-$stage"
        client_ts=$(wg_timestamp "$WG" show wgtest latest-handshakes)
        peer_ts=$(wg_timestamp in_peer "$WG" show wgpeer latest-handshakes)
        (( client_ts > 0 && peer_ts > 0 )) || die 'WG did not negotiate a fresh handshake on both ends.'
        echo "WG HANDSHAKE phase=$stage latest-handshake-after=$client_ts/$peer_ts"
        wg_assert_counters "$stage"
        nft delete table inet byway_wg_lab

        # Leave no opportunity for an off-allowlist packet to leak into the
        # synthetic baseline path while the device and its routes are removed.
        ip -4 route replace unreachable default table 51820
        ip -6 route replace unreachable default table 51820
        ip link del wgtest
        old_index=$index
        if [[ $stage == outer4 ]]; then
            if ip -6 route get "$other" mark "$mark" >/dev/null 2>&1; then
                die 'WG off-allowlist lookup unexpectedly viable with tunnel withdrawn.'
            fi
            echo 'WG RECONNECT old device removed; off-allowlist route unreachable'
        fi
    done
    printf 'quit\n' >&"$writer"
    wait "$held_pid"
    unset peer_key peer_pub
    kill "$peer_server"
    wait "$peer_server" || [[ $? == 143 ]]
    pip link del wgpeer
    pip -4 addr del 192.0.2.180/32 dev lo
    pip -6 addr del 2001:db8:180::1/128 dev lo
    ip -4 route replace default via 198.51.100.1 dev vpn table 51820
    ip -6 route replace default via 2001:db8:20::1 dev vpn table 51820
    echo 'WG PASS both outer families, held reconnect, baseline restored'
}
