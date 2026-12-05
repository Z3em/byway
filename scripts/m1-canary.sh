#!/usr/bin/env bash
# Short-lived canary for one alternate uplink and an existing VPN baseline.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
usage() {
    echo "Usage (as desktop user): bash $0 IP_REPORTING_HTTPS_HOST PINNED_IPV4" >&2
    echo "                         bash $0 --udp PEER_IPV4 UDP_PORT" >&2
    echo "                         bash $0 --policy" >&2
    echo "Set BYWAY_CANARY_UPLINK, BYWAY_CANARY_VPN, BYWAY_CANARY_PRIORITY," >&2
    echo "BYWAY_CANARY_TABLE and BYWAY_CANARY_MARK; BYWAY_CANARY_MASK defaults to the mark." >&2
    exit 2
}
(( EUID != 0 )) || { echo "Run as your desktop user, not root." >&2; exit 2; }
transport=https token= peer= resolver=
if [[ ${1:-} == --udp ]]; then
    [[ $# == 3 && $3 =~ ^[0-9]{4,5}$ ]] || usage
    endpoint=$2
    port=$((10#$3))
    (( port >= 1024 && port <= 65535 )) || usage
    transport=udp
    peer="$endpoint:$port"
elif [[ ${1:-} == --policy ]]; then
    [[ $# == 1 ]] || usage
    transport=policy
    endpoint=2606:4700:4700::1111
    opts=(-q -6 --noproxy '*' --http1.1 --resolve "one.one.one.one:443:[$endpoint]" -H 'Connection: close' --connect-timeout 4 --max-time 5 --max-filesize 65536 --silent --fail)
    url=https://one.one.one.one/cdn-cgi/trace
    resolver=$(python3 - <<'PY'
import ipaddress
from pathlib import Path

addresses = set()
for line in Path("/etc/resolv.conf").read_text().splitlines():
    fields = line.split("#", 1)[0].split()
    if len(fields) >= 2 and fields[0] == "nameserver":
        addr = ipaddress.ip_address(fields[1])
        if addr.version == 4:
            addresses.add(str(addr))
if len(addresses) != 1:
    raise SystemExit("Policy canary needs exactly one configured IPv4 resolver.")
print(addresses.pop())
PY
    )
    dig=$(command -v dig)
else
    [[ $# == 2 && $1 =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || usage
    host=$1 endpoint=$2
    opts=(-q -4 --noproxy '*' --http1.1 --resolve "$host:443:$endpoint" -H 'Connection: close' -H 'Cache-Control: no-cache' --connect-timeout 4 --max-time 5 --max-filesize 65536 --silent --fail)
    url=https://$host/
fi
[[ $transport == policy ]] || python3 -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$endpoint"
uplink=${BYWAY_CANARY_UPLINK:-} vpn=${BYWAY_CANARY_VPN:-}
priority=${BYWAY_CANARY_PRIORITY:-} table=${BYWAY_CANARY_TABLE:-}
mark=${BYWAY_CANARY_MARK:-} mask=${BYWAY_CANARY_MASK:-$mark}
[[ $uplink =~ ^[[:alnum:]_.-]{1,15}$ && $vpn =~ ^[[:alnum:]_.-]{1,15}$ && $uplink != "$vpn" &&
   $priority =~ ^[1-9][0-9]{0,4}$ && $table =~ ^[1-9][0-9]{0,9}$ &&
   $mark =~ ^0x[0-9a-fA-F]{1,8}$ && $mask =~ ^0x[0-9a-fA-F]{1,8}$ ]] || usage
(( priority < 32766 && table <= 0xffffffff && table != 100 && (table < 252 || table > 255) &&
   mark != 0 && (mark & mask) == mark )) || usage
ordinary=$(command -v curl)
umask 077
tmp=$(mktemp -d "${TMPDIR:-/tmp}/byway-m1-canary.XXXXXX")
daemon= probe= keep_log=
probe_bin="$tmp/probe-client"
modes=(https)
[[ $transport != udp ]] || modes=(connected unconnected)
[[ $transport != policy ]] || modes=(ipv6 dns)

clean() {
    local tables family rules routes
    tables=$(sudo -n nft list tables) || return 1
    ! grep -Eq '^table (inet byway|ip byway_(m1_v1_[^ ]+|snat_[0-9]+))$' <<< "$tables" || return 1
    [[ ! -d /sys/fs/cgroup/byway ]] || return 1
    ! compgen -G '/sys/fs/cgroup/byway_m1_v1_*' >/dev/null || return 1
    for family in 4 6; do
        rules=$(ip -"$family" rule show) || return 1
        routes=$(ip -"$family" route show table all) || return 1
        ! grep -Eq "^${priority}:|lookup ${table}( |$)" <<< "$rules" || return 1
        ! grep -Eq " table ${table}( |$)" <<< "$routes" || return 1
    done
}

compare_ips() {
    python3 - "$@" <<'PY'
import ipaddress
import json
import pathlib
import sys

def address(path):
    try:
        body = pathlib.Path(path).read_text().strip()
        try:
            data = json.loads(body)
        except ValueError:
            data = body
        if isinstance(data, dict):
            values = [data[key] for key in ("ip", "query", "address") if key in data]
        elif isinstance(data, str):
            values = [line[3:] for line in data.splitlines() if line.startswith("ip=")] or [data]
        else:
            return None
        ips = {ipaddress.ip_address(value.strip()) for value in values}
        return next(iter(ips)) if len(ips) == 1 else None
    except (OSError, ValueError, AttributeError):
        return None

label, left, right, expected = sys.argv[1:]
a, b = address(left), address(right)
result = "unavailable" if a is None or b is None else "same" if a == b else "different"
print(f"{label}: {result}")
raise SystemExit(result != expected)
PY
}

dns_answer() {
    grep -q 'status: NOERROR' <<< "$1" && grep -Eq 'ANSWER: [1-9][0-9]*,' <<< "$1"
}

route_key() {
    ip -j "-$1" route get "$2" |
        python3 -c 'import json,sys; r=json.load(sys.stdin)[0]; print(*(r.get(k,"") for k in ("dev","gateway","prefsrc","src","table","type")))'
}

finish() {
    local status=$? mode
    trap - EXIT
    if [[ -n $probe ]]; then kill "$probe" 2>/dev/null || true; wait "$probe" 2>/dev/null || true; fi
    if [[ -n $daemon ]]; then
        echo "Waiting for the bounded M1 daemon to stop..."
        wait "$daemon" || true
        if clean && [[ $(ip -4 rule show) == "$before4" && $(ip -6 rule show) == "$before6" ]]; then
            echo "Cleanup verified: M1 objects absent; IPv4 and IPv6 rules unchanged."
            for mode in "${modes[@]}"; do
                if ordinary_request "$mode" "$tmp/after-$mode"; then
                    if [[ $mode == dns ]]; then
                        echo "dns: ordinary query still answered after cleanup."
                    else
                        compare_ips "$mode: ordinary public IP before vs after cleanup" \
                            "$tmp/baseline-$mode" "$tmp/after-$mode" same || status=1
                    fi
                else
                    echo "$mode: ordinary request failed after cleanup."
                    status=1
                fi
            done
        else
            echo "Cleanup not verified; do not repeat. Inspect M1 logs in $tmp/daemon.log locally." >&2
            exit 1
        fi
    fi
    rm -f -- "$tmp"/{byway,probe-client,probe-dig,ordinary-udp,canary.toml,{baseline,after,bound,managed,unmanaged}-{https,connected,unconnected,ipv6,dns}}
    if [[ -z $keep_log ]]; then
        rm -f -- "$tmp/daemon.log"
        rmdir -- "$tmp"
    fi
    exit "$status"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

go build -mod=readonly -o "$tmp/byway" .
if [[ $transport == udp ]]; then
    go build -mod=readonly -o "$probe_bin" ./scripts/m1-udp-probe
    ordinary="$tmp/ordinary-udp"
    cp -- "$probe_bin" "$ordinary"
else
    ordinary=$(readlink -f -- "$ordinary")
    cp -- "$ordinary" "$probe_bin"
fi
extra_app=
if [[ $transport == policy ]]; then
    cp -- "$dig" "$tmp/probe-dig"
    extra_app=", \"$tmp/probe-dig\""
fi
cat >"$tmp/canary.toml" <<EOF
interface = "$uplink"
apps = ["$probe_bin"$extra_app]
reconcile = "2s"

[m1]
priority = $priority
table = $table
mark = $mark
mask = $mask
EOF
if [[ $transport == policy ]]; then
    printf 'passthrough = ["%s/32"]\n' "$resolver" >>"$tmp/canary.toml"
fi
sudo -v
clean || { echo "Preflight found a conflict, stale Byway state, or unavailable nftables inspection."; exit 1; }
sudo -n test -w /sys/fs/cgroup/cgroup.procs || { echo "Root cannot write to the cgroup v2 mount."; exit 1; }
before4=$(ip -4 rule show)
before6=$(ip -6 rule show)
family=4
[[ $transport != policy ]] || family=6
baseline_route=$(ip -"$family" route get "$endpoint")
[[ $baseline_route == *" dev $vpn "* ]] || { echo "Ordinary lookup did not select the configured VPN."; exit 1; }
if [[ $transport == policy ]]; then
    dns_route=$(ip -4 route get "$resolver")
    [[ $dns_route == *" dev $vpn "* ]] || { echo "Configured IPv4 resolver does not route via the configured VPN."; exit 1; }
    gateway=$(ip -4 -j route show default dev "$uplink" | python3 -c 'import json,sys; rows=sorted(json.load(sys.stdin), key=lambda r:r.get("metric",0)); print(rows[0]["gateway"])')
    lan_route=$(ip -4 route get "$gateway")
    [[ $lan_route == *" dev $uplink "* && $lan_route != *' via '* ]] ||
        { echo "Gateway is not on-link in the ordinary lookup."; exit 1; }
    lan_key=$(route_key 4 "$gateway")
    dns_key=$(route_key 4 "$resolver")
    ipv6_key=$(route_key 6 "$endpoint")
fi
ordinary_request() {
    local mode=$1 output=$2 answer
    if [[ $mode == https || $mode == ipv6 ]]; then
        "$ordinary" "${opts[@]}" -o "$output" "$url"
    elif [[ $mode == dns ]]; then
        answer=$(printf 'example.com. A\n' |
            "$dig" -r -4 "@$resolver" -f - +tries=1 +time=2 +noall +comments +answer) || return 1
        dns_answer "$answer"
    else
        printf '%s\n' "$token" |
            "$ordinary" -peer "$peer" -mode "$mode" -output "$output" >/dev/null
    fi
}
if [[ $transport == udp ]]; then
    read -rsp 'Paste the temporary UDP token (hidden): ' token
    echo
    [[ $token =~ ^[0-9a-f]{64}$ ]] || { echo "Invalid token."; exit 1; }
fi
for mode in "${modes[@]}"; do
    ordinary_request "$mode" "$tmp/baseline-$mode" || { echo "$mode: baseline failed; nothing started."; exit 1; }
    if [[ $mode == dns ]]; then
        echo "dns: configured IPv4 resolver answered before M1."
    else
        compare_ips "$mode: baseline endpoint reports a readable public IP" \
            "$tmp/baseline-$mode" "$tmp/baseline-$mode" same
    fi
done

echo "Canary reserves priority $priority, table $table and mark/mask $mark/$mask."
echo "The daemon checks IPv4 routing conflicts; it cannot prove this bit is unused by every firewall/mark writer."
echo "Review any mark/filter changes since the scoped SNAT trial locally."
read -rp 'Start the temporary canary? [y/N] ' confirmation
[[ $confirmation == y || $confirmation == Y ]] || exit 1

sudo -n timeout --signal=TERM --kill-after=3s 55s "$tmp/byway" -config "$tmp/canary.toml" >"$tmp/daemon.log" 2>&1 &
daemon=$!
group=
for ((i=0;i<35;i++)); do
    group=$(sed -nE 's/.*msg="M1 IPv4 policy active" cgroup=\/sys\/fs\/cgroup(\/byway_m1_v1_[0-9a-f]+) .*/\1/p' "$tmp/daemon.log" | head -n 1)
    [[ -n $group ]] && break
    kill -0 "$daemon" 2>/dev/null || break
    sleep .1
done
if [[ -z $group ]]; then
    keep_log=yes
    echo "M1 did not publish policy. Inspect $tmp/daemon.log locally; do not paste raw addresses."
    exit 1
fi
source4=
if [[ $transport != policy ]]; then
    marked_route=$(ip -4 route get "$endpoint" mark "$mark")
    [[ $marked_route == *" dev $uplink "* && $marked_route == *" table $table "* ]] ||
        { echo "Marked lookup did not select the M1 uplink/table."; exit 1; }
    source4=$(awk 'NR==1 {for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}' <<< "$marked_route")
    ip -o -4 addr show dev "$uplink" |
        awk -v src="$source4" '{split($4,a,"/"); if(a[1]==src) found=1} END{exit !found}'
    echo "M1 marked lookup selected the alternate uplink."
fi

request() {
    local mode=$1 label=$2 expected=$3 client=$4 group_line= actual= reader writer result= code=0 success
    local -a bind=()
    if [[ $mode == https || $mode == ipv6 ]]; then
        [[ $label != bound ]] || bind=(--interface "host!$source4")
        success=200
    elif [[ $mode != dns ]]; then
        [[ $label != bound ]] || bind=(-source "$source4")
        success=reply
    fi
    coproc REQUEST {
        if [[ $mode == https || $mode == ipv6 ]]; then
            exec "$client" "${opts[@]}" --config - "${bind[@]}" -o "$tmp/$label-$mode" \
                --write-out '%{http_code} %{local_ip}' "$url"
        elif [[ $mode == dns ]]; then
            exec "$client" -r -4 "@$resolver" -f - +tries=1 +time=2 +noall +comments +answer
        else
            exec "$client" -peer "$peer" -mode "$mode" "${bind[@]}" -output "$tmp/$label-$mode"
        fi
    }
    probe=$REQUEST_PID
    writer=${REQUEST[1]}
    exec {reader}<&"${REQUEST[0]}"
    for ((i=0;i<30;i++)); do
        if [[ $(readlink "/proc/$probe/exe" 2>/dev/null || :) == "$client" ]]; then
            group_line=$(grep '^0::' "/proc/$probe/cgroup" 2>/dev/null || :)
            case "$group_line" in
                "0::$group") actual=managed ;;
                0::*) actual=unmanaged ;;
                *) actual= ;;
            esac
            [[ $actual == "$expected" ]] && break
        fi
        sleep .1
    done
    [[ $actual == "$expected" ]] || { echo "$mode $label: expected cgroup not verified; probe not released."; return 1; }
    echo "$mode $label: $expected cgroup verified before socket creation."
    if [[ $mode == dns ]]; then
        printf 'example.com. A\n' >&"$writer"
    elif [[ $mode != https && $mode != ipv6 ]]; then
        printf '%s\n' "$token" >&"$writer"
    fi
    exec {writer}>&-
    if [[ $mode == dns ]]; then
        IFS= read -r -d '' -u "$reader" result || true
    else
        IFS= read -r -u "$reader" result || true
    fi
    exec {reader}<&-
    wait "$probe" || code=$?
    probe=
    if [[ $mode == dns ]]; then
        [[ $code == 0 ]] && dns_answer "$result" ||
            { echo "dns: configured IPv4 resolver did not return an answer."; return 1; }
        echo "dns: configured IPv4 resolver returned an answer to the enrolled client."
        return 0
    fi
    echo "$mode $label: probe exit $code, ${result%% *}."
    [[ $code == 0 && $result == "$success "* ]] || return 1
    [[ $label != bound || ${result#* } == "$source4" ]]
}

mark_counts() {
    local nft_table
    nft_table=$(sed -nE 's/.*msg="M1 IPv4 policy active" .* nft_table=(byway_m1_v1_[0-9a-f]+) .*/\1/p' "$tmp/daemon.log" | tail -n 1)
    [[ -n $nft_table ]] || return 1
    printf '%s ' "$nft_table"
    sudo -n nft -j list chain ip "$nft_table" output |
        python3 -c 'import json,sys; data=json.load(sys.stdin); xs=[e["counter"]["packets"] for n in data["nftables"] for e in n.get("rule",{}).get("expr",[]) if "counter" in e]; assert len(xs)==2; print(*xs)'
}

if [[ $transport == policy ]]; then
    [[ $(route_key 4 "$gateway") == "$lan_key" ]] ||
        { echo "On-link gateway route lookup changed."; exit 1; }
    [[ $(route_key 4 "$resolver") == "$dns_key" ]] ||
        { echo "Ordinary resolver route lookup changed."; exit 1; }
    [[ $(route_key 6 "$endpoint") == "$ipv6_key" ]] ||
        { echo "Native IPv6 route lookup changed."; exit 1; }
    echo "On-link gateway, ordinary resolver, and native IPv6 route lookups unchanged."
    before_marks=$(mark_counts)
    request ipv6 managed managed "$probe_bin"
    compare_ips "Managed native IPv6 vs ordinary baseline" "$tmp/managed-ipv6" "$tmp/baseline-ipv6" same
    request dns managed managed "$tmp/probe-dig"
    [[ $(mark_counts) == "$before_marks" ]] ||
        { echo "M1 output mark counters changed or policy was rebuilt; DNS exclusion not verified."; exit 1; }
    echo "M1 output mark counters unchanged with explicit IPv4 resolver passthrough."
    echo "IPv6 and configured IPv4 resolver canary passed; cleanup verification follows."
    exit 0
fi

for mode in "${modes[@]}"; do
    request "$mode" bound managed "$probe_bin"
    compare_ips "$mode: bound control vs VPN baseline" "$tmp/bound-$mode" "$tmp/baseline-$mode" different
    request "$mode" managed managed "$probe_bin"
    compare_ips "$mode: managed unbound vs bound control" "$tmp/managed-$mode" "$tmp/bound-$mode" same
    request "$mode" unmanaged unmanaged "$ordinary"
    compare_ips "$mode: unmanaged while M1 active vs VPN baseline" "$tmp/unmanaged-$mode" "$tmp/baseline-$mode" same
done
echo "IPv4 $transport canary passed; cleanup verification follows."
