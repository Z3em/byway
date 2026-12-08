#!/bin/sh
# Offline bundle only. Invoke from the exported tree; never boots a VM.
set -eu
[ "$#" -eq 1 ] || { echo "Usage: sh $0 OUTPUT.iso" >&2; exit 2; }
case "$1" in /*) output=$1 ;; *) output=$PWD/$1 ;; esac
[ ! -e "$output" ] && [ ! -L "$output" ] || { echo "Refusing ISO overwrite" >&2; exit 1; }
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo"
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/byway-dualstack-iso.XXXXXXXX")
clean() {
    chmod u+w "$work/cd"
    rm -f -- "$work/image" "$work/cd/dual.test" "$work/cd/loader" "$work/cd/run.sh" \
        "$work/cd/inner.sh" "$work/cd/launch.sh" "$work/cd/net.sh" "$work/cd/probe.py" \
        "$work/cd/identity.py" "$work/cd/topology.sh" "$work/cd/tcp.py" "$work/cd/reap.py" \
        "$work/cd/v4-stub" "$work/cd/v4-launch" "$work/cd/direct-probe" "$work/cd/host-probe" \
        "$work/cd/launch-v4-peer.py"
    rmdir -- "$work/cd" "$work"
}
mkdir -- "$work/cd"
trap clean EXIT
trap 'exit 1' HUP INT TERM
export GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64
sh scripts/fixture-go.sh test -mod=readonly -tags 'byway_dualstack_fixture byway_ipv6_evidence_fixture' \
    -trimpath -c -o "$work/cd/dual.test" .
go build -mod=readonly -trimpath -ldflags '-X main.fixedDualStack=yes' \
    -o "$work/cd/loader" scripts/ipv6-sock-create-lab/loader.go
go build -mod=readonly -trimpath -o "$work/cd/v4-launch" ./testdata/guest/launchv4/client
[ "$(uname -m)" = x86_64 ] || { echo "Guest native probes require an x86_64 builder" >&2; exit 1; }
native=testdata/guest/launchv4/native
cc -static -no-pie -O2 -Wall -Wextra -Werror -o "$work/cd/v4-stub" "$native/stub.c"
cc -static -no-pie -O2 -Wall -Wextra -Werror -o "$work/cd/direct-probe" "$native/probe.c"
cc -static -no-pie -O2 -Wall -Wextra -Werror -DHOST_PROBE -o "$work/cd/host-probe" "$native/probe.c"
sed 's/M2_EGRESS/DUALSTACK/g; s/byway-m2-egress-log/byway-dualstack-log/g
/^\[ "\$#" -eq 0 \] || refuse arguments$/c\
 case "$#:${1-}" in 0:) mode=full ;; 1:udp) mode=udp ;; 1:tcp) mode=tcp ;; 1:observer-loss) mode=observer-loss ;; 1:ipv6-notify) mode=ipv6-notify ;; 1:launch-v4) mode=launch-v4 ;; 1:all) mode=all ;; *) refuse arguments ;; esac
/^log=$(mktemp /i\
run_phase() (\
phase=$1\
frame=BYWAY_DUALSTACK\
if [ "$phase" = ipv6-notify ]; then frame=BYWAY_IPV6_NOTIFY; fi\
 if [ "$phase" = runtime ]; then frame=BYWAY_RUNTIME; fi\
if [ "$phase" = launch-v4 ]; then frame=BYWAY_LAUNCH_V4; fi
s/printf .BYWAY_DUALSTACK_BEGIN\\n%s\\nBYWAY_DUALSTACK_END rc=%s\\n. "\$text"/printf "%s_BEGIN\\n%s\\n%s_END rc=%s\\n" "$frame" "$text" "$frame"/
s/printf .BYWAY_DUALSTACK_END rc=%s\\n. "\$rc"/printf "%s_END rc=%s\\n" "$frame" "$rc"/
s/BYWAY_IPV6_LAB=disposable-qemu/BYWAY_IPV6_LAB=disposable-qemu BYWAY_DUALSTACK_PHASE="$phase"/' \
    scripts/m2-egress/guest.sh >"$work/cd/run.sh"
cat >>"$work/cd/run.sh" <<'EOF'
)

suite_marker() {
    if [ -c /dev/ttyS0 ]; then
        printf '%s\n' "$1" | timeout --kill-after=1s 5s sh -c 'cat >/dev/ttyS0' || :
    else
        printf '%s\n' "$1"
    fi
}

if [ "$mode" = all ] || [ "$mode" = full ]; then
    suite_marker BYWAY_DUALSTACK_ALL_BEGIN
    # Keep these as simple commands: errexit must stop at the first phase
    # failure, including the isolate's timeout or the report's failure.
    run_phase udp
    run_phase tcp
    run_phase observer-loss
    run_phase orderly-stop
    suite_marker 'BYWAY_DUALSTACK_ALL_END rc=0'
    run_phase ipv6-notify
    suite_marker 'BYWAY_IPV6_NOTIFY_SUITE_END rc=0'
    run_phase runtime
    suite_marker 'BYWAY_RUNTIME_SUITE_END rc=0'
    if [ "$mode" = full ]; then
        run_phase launch-v4
    fi
else
    run_phase "$mode"
fi
EOF
sh -n "$work/cd/run.sh"
cp -- scripts/dualstack/inner.sh scripts/dualstack/launch.sh scripts/dualstack/probe.py scripts/dualstack/topology.sh "$work/cd/"
cp -- scripts/dualstack/tcp.py scripts/dualstack/reap.py scripts/dualstack/launch-v4-peer.py "$work/cd/"
cp -- scripts/m2-egress/net.sh "$work/cd/"
cp -- scripts/m2-egress/probe.py "$work/cd/identity.py"
chmod 0555 "$work/cd" "$work/cd/loader" "$work/cd/dual.test"
chmod 0555 "$work/cd/v4-stub" "$work/cd/v4-launch" "$work/cd/direct-probe" "$work/cd/host-probe"
chmod 0444 "$work/cd/"*.sh "$work/cd/"*.py
xorriso -as mkisofs -quiet -V BYWAY_DUALSTACK -R -J -uid 0 -gid 0 -o "$work/image" "$work/cd"
(set -C; cat -- "$work/image" >"$output")
printf 'Built offline BYWAY_DUALSTACK CD: %s\n' "$output"
