#!/bin/sh
# Build the offline read-only evidence test CD. Does not boot a VM.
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
work=$(mktemp -d "${TMPDIR:-/tmp}/byway-evidence-iso.XXXXXX")
clean() {
    rm -f -- "$work/image" "$work/cd/evidence.test" "$work/cd/run.sh"
    rmdir -- "$work/cd" "$work"
}
mkdir -- "$work/cd"
chmod 0755 "$work/cd"
trap clean EXIT
trap 'exit 1' INT TERM HUP
GO111MODULE=on GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    sh scripts/fixture-go.sh test -mod=readonly -tags byway_ipv6_evidence_fixture -trimpath -c -o "$work/cd/evidence.test" .
chmod 0555 "$work/cd/evidence.test"
install -m 0555 -- scripts/ipv6-evidence-guest-run.sh "$work/cd/run.sh"
xorriso -as mkisofs -quiet -V BYWAY_EVIDENCE -R -J -o "$work/image" "$work/cd"
(set -C; cat -- "$work/image" > "$output")
printf '%s\n' "Built offline BYWAY_EVIDENCE CD: $output"
