# Archived IPv6 v1 planner

The planner and its contract are historical, offline code, not daemon
policy. See the [v1 design](../../../docs/ipv6-production-v1.md).
Some guest fixtures still reuse the planner. From the repository root,
run its historical tests without a VM:

```sh
sh scripts/fixture-go.sh test -run '^TestIPv6(Plan|LifecycleContract)' .
```

The wrapper overlays these files into their original Go package. The
normal build and `go test ./...` do not include the archive.
