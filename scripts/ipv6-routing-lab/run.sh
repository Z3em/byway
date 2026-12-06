#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
host_ns=$(readlink /proc/self/ns/net)
if [[ $# == 0 ]]; then
    exec 3</proc/self/ns/net
    exec unshare --user --map-root-user --net bash "$PWD/run.sh" isolated "$host_ns"
fi
if [[ $# != 2 || $1 != isolated || $2 != net:\[* || $host_ns == "$2" ||
      $(readlink /proc/self/fd/3 2>/dev/null || :) != "$2" ]]; then
    echo "The harness must enter a distinct network namespace before creating links." >&2
    exit 1
fi
peer_log=$(mktemp "$PWD/peer.XXXXXX")
peer= server=
cleanup() {
    if [[ -n $server ]]; then kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; fi
    if [[ -n $peer ]]; then kill "$peer" 2>/dev/null || true; wait "$peer" 2>/dev/null || true; fi
    rm -f -- "$peer_log"
}
trap cleanup EXIT
unshare --net sleep 30 & peer=$!
for ((i=0;i<30;i++)); do
    peer_ns=$(readlink "/proc/$peer/ns/net" 2>/dev/null || :)
    [[ -n $peer_ns && $peer_ns != "$host_ns" ]] && break
    sleep .05
done
[[ -n $peer_ns && $peer_ns != "$host_ns" ]]
pip() { nsenter -t "$peer" -n -- ip "$@"; }
ip link set lo up
pip link set lo up
for side in direct vpn; do
    prefix=10
    [[ $side != vpn ]] || prefix=20
    ip link add "$side" type veth peer name "${side}p"
    ip link set "${side}p" netns "$peer"
    ip link set "$side" up
    pip link set "${side}p" up
    ip -6 addr add "2001:db8:$prefix::2/64" dev "$side" nodad
    pip -6 addr add "2001:db8:$prefix::1/64" dev "${side}p" nodad
done
pip -6 addr add 2001:db8:99::1/128 dev lo nodad
ip -6 route add default via 2001:db8:10::1 dev direct
ip -6 route add default via 2001:db8:20::1 dev vpn table 51820
ip -6 route add default via 2001:db8:10::1 dev direct src 2001:db8:10::2 table 1717
ip -6 rule add priority 217 fwmark 0x100/0x100 lookup 1717
ip -6 rule add priority 218 lookup main suppress_prefixlength 0
ip -6 rule add priority 219 not fwmark 0xca6c lookup 51820
nsenter -t "$peer" -n -- nft -f - <<'NFT'
table ip6 fixture_peer {
    chain guard {
        type filter hook input priority filter; policy accept;
        iifname "directp" ip6 daddr 2001:db8:99::1 ip6 saddr != 2001:db8:10::/64 counter drop
        iifname "vpnp" ip6 daddr 2001:db8:99::1 ip6 saddr != 2001:db8:20::/64 counter drop
    }
}
NFT
nsenter -t "$peer" -n -- python3 "$PWD/probe.py" server >"$peer_log" 2>&1 & server=$!
for ((i=0;i<30;i++)); do
    grep -qx ready "$peer_log" && break
    kill -0 "$server" 2>/dev/null || { cat "$peer_log"; exit 1; }
    sleep .05
done
grep -qx ready "$peer_log"

probes() {
    local name=$1 mark=$2 bind=$3 expected=$4 mode result
    for mode in tcp udp sendto; do
        result=$(python3 "$PWD/probe.py" "$mode" "$mark" "$bind")
        printf '%s %s: %s\n' "$name" "$mode" "$result"
        [[ -z $expected || $result == "$expected" ]]
    done
}
drops() {
    nsenter -t "$peer" -n -- nft -j list chain ip6 fixture_peer guard |
        python3 -c 'import json,sys; print(sum(e["counter"]["packets"] for n in json.load(sys.stdin)["nftables"] for e in n.get("rule",{}).get("expr",[]) if "counter" in e))'
}

probes unmanaged 0 none 'host host-source'
probes pre-lookup-mark 0x120 none 'direct direct-source'
connected=2001:db8:20::1
[[ $(ip -6 route get "$connected") == *' dev vpn '* ]]
[[ $(ip -6 route get "$connected" mark 0x120) == *' dev direct '* ]]
echo 'Early mark with a direct default-only table overrides a connected host lookup.'
ip -6 rule add priority 216 fwmark 0x100/0x100 lookup main suppress_prefixlength 0
[[ $(ip -6 route get "$connected" mark 0x120) == *' dev vpn '* ]]
[[ $(ip -6 route get fe80::1 oif vpn mark 0x120) == *' dev vpn '* ]]
echo 'An earlier marked lookup that suppresses the main default preserves connected and link-local route selection.'
probes pre-lookup-mark-with-connected-lookup 0x120 none 'direct direct-source'
nft -f - <<'NFT'
table ip6 fixture_client {
    chain reroute {
        type route hook output priority -90; policy accept;
        ip6 daddr 2001:db8:99::1 meta mark 0x20 counter meta mark set 0x120
    }
}
NFT
before=$(drops)
probes late-mark-only 0x20 none ''
echo "Late-mark upstream source-filter matches: $(($(drops) - before))"
probes late-mark-explicit-source 0x20 direct 'direct direct-source'

nft -f - <<'NFT'
add chain ip6 fixture_client post { type nat hook postrouting priority srcnat; policy accept; }
add rule ip6 fixture_client post oifname "direct" ip6 daddr 2001:db8:99::1 meta mark 0x120 counter snat to 2001:db8:10::2
NFT
probes late-mark-with-NAT66 0x20 none 'direct direct-source'
probes unmanaged-during-NAT66 0 none 'host host-source'
nft delete table ip6 fixture_client
ip -6 rule del priority 217 fwmark 0x100/0x100 lookup 1717
ip -6 route del default via 2001:db8:10::1 dev direct src 2001:db8:10::2 table 1717
ip -6 rule del priority 216 fwmark 0x100/0x100 lookup main suppress_prefixlength 0
ip -6 addr del 2001:db8:10::2/64 dev direct
probes host-after-cleanup 0x20 none 'host host-source'
probes previously-marked-after-withdrawal 0x120 none 'host host-source'
