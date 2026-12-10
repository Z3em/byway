#!/bin/sh
# Build the fixed, untagged actual-daemon offline download bundle.
set -eu
[ "$#" -eq 1 ] || { echo "Usage: sh $0 OUTPUT.iso" >&2; exit 2; }
case "$1" in /*) output=$1 ;; *) output=$PWD/$1 ;; esac
[ ! -e "$output" ] && [ ! -L "$output" ] || { echo "Refusing ISO overwrite" >&2; exit 1; }
[ "$(uname -sm)" = 'Linux x86_64' ] || exit 1
cd "$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp/opencode}/byway-v11-build.XXXXXXXX")
mkdir "$work/cd"
clean() {
    chmod u+w "$work/cd"
    rm -f -- "$work/image" "$work/cd/"*
    rmdir -- "$work/cd" "$work"
}
trap clean EXIT
trap 'exit 1' HUP INT TERM
export GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1788739200
native=testdata/guest/launchv7/native
cc -DBYWAY_V11 -static -no-pie -O2 -Wall -Wextra -Werror -o "$work/cd/v11-stub" "$native/stub.c"
cc -DBYWAY_V11 -static -no-pie -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections \
    -Wl,--gc-sections -o "$work/cd/v11-workflow" "$native/workflow.c"
cc -static -no-pie -O2 -Wall -Wextra -Werror -o "$work/cd/v11-launch" "$native/client_v11.c"
stub=$(sha256sum "$work/cd/v11-stub"); stub=${stub%% *}
workflow=$(sha256sum "$work/cd/v11-workflow"); workflow=${workflow%% *}
client=$(sha256sum "$work/cd/v11-launch"); client=${client%% *}
go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags "-X main.v11StubSHA=$stub -X main.v11WorkflowSHA=$workflow -X main.v11ClientSHA=$client" -o "$work/cd/byway" .
cat >"$work/cd/launch-offline.toml" <<'EOF'
[protected]
uid = 1000
gid = 1000
preset = "direct"
offline_download = true
EOF
cp scripts/dualstack/v11-run.sh "$work/cd/run.sh"
cp scripts/dualstack/v11-inner.sh "$work/cd/inner.sh"
cp scripts/dualstack/v11_runner.py scripts/dualstack/v11_evidence.py scripts/dualstack/byway-v11.desktop \
    scripts/dualstack/launch-v8-peer.py scripts/dualstack/tcp.py scripts/dualstack/topology.sh scripts/m2-egress/net.sh "$work/cd/"
bash -n "$work/cd/run.sh"
bash -n "$work/cd/inner.sh"
python3 -c 'from pathlib import Path; import sys; [compile(Path(p).read_bytes(), p, "exec") for p in sys.argv[1:]]' "$work/cd/"*.py
chmod 0444 "$work/cd/"*.sh "$work/cd/"*.toml "$work/cd/"*.py "$work/cd/"*.desktop
chmod 0555 "$work/cd" "$work/cd/byway" "$work/cd/v11-stub" "$work/cd/v11-workflow" "$work/cd/v11-launch"
touch -d "@$SOURCE_DATE_EPOCH" "$work/cd" "$work/cd/"*
xorriso -as mkisofs -quiet --modification-date=2026090700000000 -V BYWAY_LAUNCH_V11 -R -J \
    -uid 0 -gid 0 -o "$work/image" "$work/cd"
(set -C; cat -- "$work/image" >"$output")
printf 'Built offline fixed launch: %s\n' "$output"
