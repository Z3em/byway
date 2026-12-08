#!/bin/sh
# Separate, reproducible v7 CD; does not boot a guest or alter the v5 CD.
set -eu
death=no
if [ "${1-}" = --death-only ]; then death=yes; shift; fi
[ "$#" -eq 1 ] || { echo "Usage: sh $0 [--death-only] OUTPUT.iso" >&2; exit 2; }
case "$1" in /*) output=$1 ;; *) output=$PWD/$1 ;; esac
[ ! -e "$output" ] && [ ! -L "$output" ] || { echo "Refusing ISO overwrite" >&2; exit 1; }
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo"
umask 077
[ "$(uname -sm)" = 'Linux x86_64' ] || { echo 'Requires Linux x86_64 builder' >&2; exit 1; }
work=$(mktemp -d "${TMPDIR:-/tmp/opencode}/byway-launch-v7.XXXXXXXX")
clean() {
    chmod u+w "$work/cd"
    rm -f -- "$work/image" "$work/cd/"*
    rmdir -- "$work/cd" "$work"
}
mkdir -- "$work/cd"
trap clean EXIT
trap 'exit 1' HUP INT TERM
export GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1788739200
go build -mod=readonly -trimpath -buildvcs=false -o "$work/cd/v7-launch" ./testdata/guest/launchv7/client
for n in stub probe; do
    cc -static -no-pie -O2 -Wall -Wextra -Werror -o "$work/cd/v7-$n" "testdata/guest/launchv7/native/$n.c"
done
volume=BYWAY_LAUNCH_V7
if [ "$death" = yes ]; then
    volume=BYWAY_LAUNCH_V7_DEATH
    go build -mod=readonly -trimpath -buildvcs=false -o "$work/cd/v7-death" ./testdata/guest/launchv7/death
    cp scripts/dualstack/run-v7-death.sh "$work/cd/run-death.sh"
    bash -n "$work/cd/run-death.sh"
    chmod 0555 "$work/cd/v7-death"
else
    sh scripts/fixture-go.sh test -mod=readonly -tags 'byway_dualstack_fixture byway_ipv6_evidence_fixture' \
        -trimpath -buildvcs=false -c -o "$work/cd/dual.test" .
    go build -mod=readonly -trimpath -buildvcs=false -ldflags '-X main.fixedDualStack=yes' \
        -o "$work/cd/loader" scripts/ipv6-sock-create-lab/loader.go
    cp scripts/dualstack/run-v7.sh "$work/cd/run.sh"
    cp scripts/dualstack/inner.sh scripts/dualstack/launch.sh scripts/dualstack/topology.sh \
        scripts/dualstack/tcp.py scripts/dualstack/reap.py scripts/dualstack/launch-v4-peer.py \
        scripts/dualstack/launch-v7-peer.py scripts/dualstack/byway-v7.desktop \
        scripts/m2-egress/net.sh "$work/cd/"
    cp scripts/m2-egress/probe.py "$work/cd/identity.py"
    bash -n "$work/cd/run.sh"
    chmod 0555 "$work/cd/dual.test" "$work/cd/loader"
    chmod 0444 "$work/cd/"*.py "$work/cd/byway-v7.desktop"
fi
chmod 0444 "$work/cd/"*.sh
chmod 0555 "$work/cd" "$work/cd/v7-launch" "$work/cd/v7-stub" "$work/cd/v7-probe"
touch -d "@$SOURCE_DATE_EPOCH" "$work/cd" "$work/cd/"*
xorriso -as mkisofs -quiet --modification-date=2026090700000000 -V "$volume" -R -J \
    -uid 0 -gid 0 -o "$work/image" "$work/cd"
(set -C; cat -- "$work/image" >"$output")
printf 'Built offline %s CD: %s\n' "$volume" "$output"
