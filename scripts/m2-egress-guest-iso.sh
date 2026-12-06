#!/bin/sh
# Offline bundle only. Does not boot or change a VM.
set -eu
[ "$#" -eq 1 ] || { echo "Usage: sh $0 OUTPUT.iso" >&2; exit 2; }
case "$1" in /*) output=$1 ;; *) output=$PWD/$1 ;; esac
[ ! -e "$output" ] && [ ! -L "$output" ] || { echo "Refusing ISO overwrite" >&2; exit 1; }
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo"
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/byway-m2-egress-iso.XXXXXXXX")
trap 'chmod u+w "$work/cd"; rm -f -- "$work/image" "$work/cd/loader" "$work/cd/run.sh" "$work/cd/inner.sh" "$work/cd/net.sh" "$work/cd/probe.py"; rmdir -- "$work/cd" "$work"' EXIT
mkdir -- "$work/cd"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath \
    -ldflags '-X main.fixedEgress=yes' -o "$work/cd/loader" scripts/ipv6-sock-create-lab/loader.go
cp -- scripts/m2-egress/guest.sh "$work/cd/run.sh"
cp -- scripts/m2-egress/inner.sh scripts/m2-egress/net.sh scripts/m2-egress/probe.py "$work/cd/"
# Staging is private via the parent directory. On the ISO the dropped
# user must be able to traverse the root and read the fixed Python file.
chmod 0555 "$work/cd" "$work/cd/loader"
chmod 0444 "$work/cd/"*.sh "$work/cd/probe.py"
xorriso -as mkisofs -quiet -V BYWAY_M2_EGRESS -R -J -uid 0 -gid 0 -o "$work/image" "$work/cd"
(set -C; cat -- "$work/image" >"$output")
printf 'Built offline BYWAY_M2_EGRESS CD: %s\n' "$output"
