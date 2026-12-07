#!/bin/sh
# Build the offline prototype bundle; this does not boot or change a VM.
set -eu
if [ "$#" -ne 1 ]; then
    echo "Usage: sh $0 OUTPUT.iso" >&2
    exit 2
fi
case "$1" in
    /*) output=$1 ;;
    *) output=$PWD/$1 ;;
esac
if [ -e "$output" ] || [ -L "$output" ]; then
    echo "Refusing to overwrite an existing ISO." >&2
    exit 1
fi
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo"
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/byway-m2-iso.XXXXXX")
trap 'rm -f -- "$work/image" "$work/cd/fixture" "$work/cd/run.sh" "$work/cd/probe.sh"; rmdir -- "$work/cd" "$work"' EXIT
mkdir -- "$work/cd"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 sh scripts/fixture-go.sh test -mod=readonly -c -o "$work/cd/fixture" .
cp -- scripts/m2-guest-run.sh "$work/cd/run.sh"
cp -- scripts/m2-guest-probe.sh "$work/cd/probe.sh"
xorriso -as mkisofs -quiet -V BYWAY_M2 -R -J -o "$work/image" "$work/cd"
(set -C; cat -- "$work/image" > "$output")
printf '%s\n' "Built offline BYWAY_M2 CD: $output"
