#!/bin/sh
# Offline backend-witness CD; builds only, does not boot or activate anything.
set -eu
[ "$#" -eq 1 ] || { echo "Usage: sh $0 OUTPUT.iso" >&2; exit 2; }
case "$1" in /*) output=$1 ;; *) output=$PWD/$1 ;; esac
[ ! -e "$output" ] && [ ! -L "$output" ] || { echo "Refusing ISO overwrite" >&2; exit 1; }
[ "$(uname -sm)" = 'Linux x86_64' ] || { echo "Requires Linux x86_64 builder" >&2; exit 1; }
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo"
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp/opencode}/byway-backend-v9.XXXXXXXX")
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
go build -mod=readonly -trimpath -buildvcs=false -o "$work/cd/byway" .
cp scripts/dualstack/v9-run.sh "$work/cd/run.sh"
cp scripts/dualstack/v9-inner.sh "$work/cd/inner.sh"
cp scripts/dualstack/v9-witness.py "$work/cd/witness.py"
cp scripts/dualstack/topology.sh scripts/m2-egress/net.sh "$work/cd/"
cat >"$work/cd/protected.toml" <<'EOF'
[protected]
uid = 1000
gid = 1000
preset = "direct"
EOF
bash -n "$work/cd/run.sh"
bash -n "$work/cd/inner.sh"
python3 - "$work/cd/witness.py" <<'PY'
import sys
with open(sys.argv[1], "rb") as source:
    compile(source.read(), sys.argv[1], "exec")
PY
chmod 0444 "$work/cd/"*.sh "$work/cd/"*.py "$work/cd/protected.toml"
chmod 0555 "$work/cd" "$work/cd/byway"
touch -d "@$SOURCE_DATE_EPOCH" "$work/cd" "$work/cd/"*
xorriso -as mkisofs -quiet --modification-date=2026090700000000 -V BYWAY_BACKEND_V9 -R -J \
    -uid 0 -gid 0 -o "$work/image" "$work/cd"
(set -C; cat -- "$work/image" >"$output")
printf 'Built offline BYWAY_BACKEND_V9 CD: %s\n' "$output"
