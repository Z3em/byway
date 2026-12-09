#!/bin/sh
# Run Go with fixture and archive sources restored to their original package.
set -eu

usage() {
    echo "Usage: sh $0 {list|test|vet} [Go arguments (test supports -c)]" >&2
    exit 2
}
case "${1-}" in
    list|test|vet) command=$1; shift ;;
    *) usage ;;
esac
for arg do
    case "$arg" in
        -args|--args) [ "$command" != test ] || break ;;
        -overlay|--overlay|-overlay=*|--overlay=*|-C|--C|-C=*|--C=*)
            echo "fixture-go: -overlay and -C are managed by the wrapper" >&2
            exit 2 ;;
    esac
done

repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$repo"
umask 077
overlay=$(mktemp "${TMPDIR:-/tmp}/byway-fixture-overlay.XXXXXXXX")
trap 'rm -f -- "$overlay"' EXIT
trap 'exit 1' HUP INT TERM
python3 - "$repo" >"$overlay" <<'PY'
import json
import os
import sys
from pathlib import Path

root = Path(sys.argv[1])
replace = {}
guest = (
    "dualstack_guest_fixture_test.go",
    "dualstack_launch_v4_fixture_test.go",
    "dualstack_launch_v7_fixture_test.go",
    "dualstack_launch_v8_fixture_test.go",
    "dualstack_launch_v8_conntrack_test.go",
    "dualstack_notify_fixture_test.go",
    "dualstack_observer_loss_fixture_test.go",
    "dualstack_roaming_fixture_test.go",
    "dualstack_roaming_seam_test.go",
    "dualstack_runtime_fixture_test.go",
    "dualstack_tcp_fixture_test.go",
    "ipv6_evidence_linux.go",
    "ipv6_evidence_linux_test.go",
    "ipv6_lifecycle_fixture_test.go",
    "ipv6_rollback_fixture_test.go",
    "m1_netns_test.go",
    "m2_guest_test.go",
)
sources = {name: root / "testdata" / "guest" / name for name in guest}
archive = root / "testdata" / "archive" / "ipv6"
sources.update({
    "ipv6_plan.go": archive / "plan.go",
    "ipv6_plan_test.go": archive / "plan_test.go",
    "ipv6_lifecycle_contract_test.go": archive / "contract_test.go",
})
for name, source in sources.items():
    virtual = root / name
    if os.path.lexists(virtual):
        sys.exit(f"fixture-go: root path collision: {virtual}")
    if not source.is_file() or not os.access(source, os.R_OK):
        sys.exit(f"fixture-go: missing or unreadable fixture: {source}")
    replace[str(virtual)] = str(source)
json.dump({"Replace": replace}, sys.stdout)
PY

go "$command" -overlay="$overlay" "$@"
