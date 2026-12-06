#!/bin/sh
# Build the offline IPv6 lab CD. Does not boot or change a VM.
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
fixture=scripts/ipv6-sock-create-lab
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/byway-ipv6-iso.XXXXXX")
trap 'rm -f -- "$work/image" "$work/cd/loader" "$work/cd/probe.py" "$work/cd/lab.sh" "$work/cd/run.sh"; rmdir -- "$work/cd" "$work"' EXIT
mkdir -- "$work/cd"
GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -o "$work/cd/loader" "$fixture/loader.go"
cp -- "$fixture/probe.py" "$work/cd/probe.py"
cp -- "$fixture/run.sh" "$work/cd/lab.sh"
cp -- scripts/ipv6-guest-run.sh "$work/cd/run.sh"
xorriso -as mkisofs -quiet -V IPV6_GUARD -R -J -o "$work/image" "$work/cd"
(set -C; cat -- "$work/image" > "$output")
printf '%s\n' "Built offline IPV6_GUARD CD: $output"
