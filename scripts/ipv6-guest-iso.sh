#!/bin/sh
# Build the offline IPv6 lab CD. Does not boot or change a VM.
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "Usage: sh $0 OUTPUT.iso [TRUSTED_WG_EXECUTABLE]" >&2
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
wg=
if [ "$#" -eq 2 ]; then
    case "$2" in
        /*) wg=$2 ;;
        *) wg=$PWD/$2 ;;
    esac
    if [ ! -f "$wg" ] || [ ! -r "$wg" ] || [ ! -x "$wg" ]; then
        echo "Optional wg input must be a readable, executable regular file." >&2
        exit 2
    fi
fi
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo"
fixture=scripts/ipv6-sock-create-lab
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/byway-ipv6-iso.XXXXXX")
trap 'rm -f -- "$work/image" "$work/cd/loader" "$work/cd/m1-fixture" "$work/cd/probe.py" "$work/cd/expiry.py" "$work/cd/wireguard.sh" "$work/cd/wg-offline" "$work/cd/lab.sh" "$work/cd/run.sh"; rmdir -- "$work/cd" "$work"' EXIT
mkdir -- "$work/cd"
GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -o "$work/cd/loader" "$fixture/loader.go"
GO111MODULE=on GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    sh scripts/fixture-go.sh test -mod=readonly -tags byway_ipv6_lifecycle_fixture -trimpath -c -o "$work/cd/m1-fixture" .
cp -- "$fixture/probe.py" "$work/cd/probe.py"
cp -- "$fixture/expiry.py" "$work/cd/expiry.py"
cp -- "$fixture/wireguard.sh" "$work/cd/wireguard.sh"
cp -- "$fixture/run.sh" "$work/cd/lab.sh"
cp -- scripts/ipv6-guest-run.sh "$work/cd/run.sh"
if [ -n "$wg" ]; then
    install -m 0555 -- "$wg" "$work/cd/wg-offline"
fi
xorriso -as mkisofs -quiet -V BYWAY_WG -R -J -o "$work/image" "$work/cd"
(set -C; cat -- "$work/image" > "$output")
printf '%s\n' "Built offline BYWAY_WG CD: $output"
