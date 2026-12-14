# Normal-binary guest checks

Use a **fresh disposable offline Linux VM**. The guest runner requires
root, `systemd-detect-virt`, Python 3, `ip`, `nft`, `unshare`, `nsenter`,
`wg`, `mount`, veth and WireGuard kernel support, GNU coreutils and the
[M3 amd64 kernel features](../../README.md#fixed-direct-policy-m3-disposable-linux-guest-only).
Start with unused `/etc/byway` and `/run/byway`. It creates a temporary administrator configuration
there. The test deliberately authorizes a Python interpreter for an isolated
probe user. Do not copy that configuration onto a workstation.

1. On a matching Linux architecture, build from the repository root with
   `CGO_ENABLED=0 go build -o /path/to/staging/byway .`.
2. Copy `tests/guest/{run.sh,host.py,inventory.py,wire.py,direct.py}` and the repository's
   `example.toml` and `example-policies.toml` into that staging directory. Present it
   read-only with execution enabled; preserve the binary's execute bits.
3. As root in the guest, run `bash /mnt/run.sh` if mounted at `/mnt`.
   The runner launches applications as non-root and uses root for planning,
   network fixtures and the two temporary M3 services.
4. Require exit zero and the final unchanged-inventory message. Discard
   the overlay after testing, particularly on failure.

The inventory compares both families' rules and routes, stateless nftables
output and Byway-named pin and cgroup paths. It is not a trace of every
system call. M1 tests ambient `host` execution only; no direct path or
service is installed. M2 creates synthetic links, routes, rules and nftables
state in a separate guest network namespace. The fixture compares link,
address, routing and firewall dumps around each planner invocation. It
copies unknown fingerprints solely to test opt-in on synthetic states;
real administrators must review the individual assumptions. A proposal
does not attest to packet delivery. Exiting the namespace discards its state.

The M3 wire fixture uses two fresh network namespaces. Two synthetic LANs
connect the client to a peer that also terminates a full-tunnel WireGuard
link. An ordinary process and the normal `host` launcher must both use the
tunnel for off-link traffic. Peer input counters distinguish plaintext
ingress from the tunnel's outer packets. Echo replies identify the source;
separate drop counters distinguish a firewall verdict from a lost reply.

`direct.py` runs the same matrix through the broker, with both families
ready and then with each uplink default removed in turn. It tests a
surviving app across broker loss (the lost foreground status diagnostic
is expected). Two further trials force failure at the owner listener and
at pin-directory creation, the latter in a private mount namespace.
Each trial compares network state, checks pin and cgroup removal and
requires refusal of the issued mark. The five boot-scoped records remain
under `/run/byway`; discard the overlay rather than rerunning in place.
