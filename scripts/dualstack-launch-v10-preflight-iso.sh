#!/bin/sh
# Build the no-listener preflight image or its separate test-only witness.
set -eu
witness=no
if [ "${1-}" = --witness ]; then witness=yes; shift; fi
[ "$#" -eq 1 ] || { echo "Usage: sh $0 [--witness] OUTPUT.iso" >&2; exit 2; }
case "$1" in /*) output=$1 ;; *) output=$PWD/$1 ;; esac
[ ! -e "$output" ] && [ ! -L "$output" ] || { echo "Refusing ISO overwrite" >&2; exit 1; }
[ "$(uname -sm)" = 'Linux x86_64' ] || exit 1
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp/opencode}/byway-v10-build.XXXXXXXX")
mkdir "$work/cd"
clean() {
    chmod u+w "$work/cd"
    rm -f -- "$work/image" "$work/cd/"*
    rmdir -- "$work/cd" "$work"
}
trap clean EXIT
trap 'exit 1' HUP INT TERM
export GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1788739200
native=testdata/guest/launchv7/native
cc -DBYWAY_V10 -static -no-pie -O2 -Wall -Wextra -Werror -o "$work/cd/v10-stub" "$native/stub.c"
cc -DBYWAY_V10 -static -no-pie -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections \
    -Wl,--gc-sections -o "$work/cd/v10-workflow" "$native/workflow.c"
stub=$(sha256sum "$work/cd/v10-stub"); stub=${stub%% *}
workflow=$(sha256sum "$work/cd/v10-workflow"); workflow=${workflow%% *}
if [ "$witness" = yes ]; then set -- -tags byway_v10_witness; else set --; fi
go build "$@" -mod=readonly -trimpath -buildvcs=false \
    -ldflags "-X main.v10StubSHA=$stub -X main.v10WorkflowSHA=$workflow" -o "$work/cd/byway" .
cat >"$work/cd/launch-preflight.toml" <<'EOF'
[protected]
uid = 1000
gid = 1000
preset = "direct"
EOF
profile=preflight
volume=BYWAY_PREFLIGHT_V10
if [ "$witness" = yes ]; then
    profile=witness
    volume=BYWAY_WITNESS_V10
    cp scripts/dualstack/v10-witness.py "$work/cd/witness.py"
    chmod 0444 "$work/cd/witness.py"
    python3 -c 'from pathlib import Path; import sys; p=Path(sys.argv[1]); compile(p.read_bytes(), str(p), "exec")' "$work/cd/witness.py"
fi
cp "scripts/dualstack/v10-$profile-run.sh" "$work/cd/run.sh"
cp "scripts/dualstack/v10-$profile-inner.sh" "$work/cd/inner.sh"
cp scripts/dualstack/topology.sh scripts/m2-egress/net.sh "$work/cd/"
bash -n "$work/cd/run.sh"
bash -n "$work/cd/inner.sh"
chmod 0444 "$work/cd/"*.sh "$work/cd/"*.toml
chmod 0555 "$work/cd" "$work/cd/byway" "$work/cd/v10-stub" "$work/cd/v10-workflow"
touch -d "@$SOURCE_DATE_EPOCH" "$work/cd" "$work/cd/"*
xorriso -as mkisofs -quiet --modification-date=2026090700000000 -V "$volume" -R -J \
    -uid 0 -gid 0 -o "$work/image" "$work/cd"
(set -C; cat -- "$work/image" >"$output")
printf 'Built offline %s: %s\n' "$volume" "$output"
