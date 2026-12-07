# Go functional fixtures

Use `sh scripts/fixture-go.sh {list|test|vet}` with the usual Go options
(including `test -c` for guest binaries). The wrapper requires Python 3
and runs Go from the repository root, so relative paths resolve there.
It generates a temporary overlay; it does not copy files into the root.
Go sees the original root filenames and package `main`, preserving access
to unexported internals and the source basenames used in serial logs.

These are opt-in namespace and guest fixtures, including the tagged IPv6
evidence collector used only by the fixtures, not daemon source. Use the
wrapper even for M1/M2 fixture runs that take no build tags. Raw Go
commands, including with guest fixture build tags, do not include these
files. Plain `go test ./...` and `go vet ./...` still cover the colocated
unit tests and need no wrapper. The wrapper also supplies the
[archived IPv6 planner and its tests](../archive/ipv6/), which some of
these fixtures reuse.

See the [M1 namespace](../../docs/m1-v1.md), [M2 guest](../../docs/m2-v1.md),
[dual-stack](../../docs/dualstack-guest-fixture.md),
[IPv6 evidence](../../docs/ipv6-evidence-fixture.md), and
[IPv6 lifecycle](../../scripts/ipv6-sock-create-lab/README.md) instructions
for the relevant tags and runner commands.
