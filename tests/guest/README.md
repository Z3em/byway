# Normal-binary guest checks

Use a **fresh disposable offline Linux VM**. The guest runner requires
root, `systemd-detect-virt`, Python 3, `ip`, `nft`, `unshare`, `nsenter`,
`wg`, `/usr/bin/nslookup`, `mount`, `iptables-legacy`, `ip6tables-legacy`
and their `-save` tools, bridge, veth, macvlan, nft netdev ingress,
legacy xtables NAT/filter, WireGuard and LWT BPF kernel support, GNU coreutils and the
[amd64 kernel features](../../README.md#direct-policy-disposable-linux-guest-only).
Start with unused `/etc/byway` and `/run/byway`. It creates a temporary administrator configuration
there. The test deliberately authorizes a Python interpreter for an isolated
probe user. Do not copy that configuration onto a workstation.

1. On a matching Linux architecture, build from the repository root with
   `CGO_ENABLED=0 go build -o /path/to/staging/byway .`.
2. Copy `tests/guest/run.sh`, all `tests/guest/*.py` and the repository's
   `example.toml` and `example-policies.toml` into that staging directory. Present it
   read-only with execution enabled; preserve the binary's execute bits.
3. As root in the guest, run `bash /mnt/run.sh` if mounted at `/mnt`.
   The runner launches applications as non-root and uses root for planning,
   network fixtures and the temporary supervisor, owner and broker.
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

`shared.py` joins both peer ports to a single bridge and counts ingress
before the bridge combines those paths. It also mounts a legacy cgroup v1
`devices` hierarchy alongside the unified hierarchy, verifying that a
second `/proc/PID/cgroup` line does not break child placement. The two
IPv4 defaults share a gateway; both physical IPv6 defaults lack a global
source. A separate veth and bridge exercise a connected container endpoint
with synthetic legacy NAT and forwarding rules. The fixture checks masked
denial on a tunnel miss, both slots, previously empty tables, bridge
creation/removal and unchanged legacy rules. It does not run Docker or
AmneziaWG.

`blocked.py` exercises version 2 routing policies through the normal owner
and broker. It compares default traffic against a working dual-stack tunnel,
including IPv4-mapped sockets, positive LAN and scoped controls, family loss
and recovery, no ready families, broker downtime, interrupted forwarding
restoration and switching. A netlink listener checks for guard and selector
deletions during refreshes. `blocked.py shared` uses the shared-gateway
topology and checks a specific IPv6 VPN route. The separate `family_guard.py` kernel
experiment uses `SO_MARK` in a disposable VM, not the Byway classifier;
it is deliberately outside the normal-binary count.
Run `timeout 90 unshare --net python3 -IBu /mnt/blocked.py lost-guard`
only in its own fresh overlay. This destructive test replaces an owned
guard with a lookalike. Require refusal and discard the overlay.

`auxiliary.py` exercises the bounded auxiliary-only compatibility variant
with version 2 policies in the shared-gateway topology. It covers fresh
review binding, partial and unequal rules, unsafe orderings, populated
tables and live evidence drift, without changing a real VPN. Require
refusal even after accepting available unknowns and verified cleanup.

`direct.py` runs the same matrix through the broker, with both families
ready and then with each uplink default removed in turn. It tests a
surviving app across broker loss (the lost foreground status diagnostic
is expected). Two further trials force failure at the owner listener and
at pin-directory creation, the latter in a private mount namespace.
Each trial compares network state, checks pin and cgroup removal and
requires refusal of the issued mark. Boot-scoped records remain
under `/run/byway`; discard the overlay rather than rerunning in place.

`live.py` keeps both gateways reachable and checks peer ingress through
different MAC addresses. It changes gateways and addresses with the broker
down, exercises router advertisements, and stops the owner or kills it
while its supervisor is paused. The test resumes the supervisor without
supplying it any recovery evidence. To also suspend the **entire guest**,
only in an unattended disposable VM with RTC wake support, invoke the
runner with `BYWAY_GUEST_SUSPEND=1`. This uses `rtcwake -m mem` and checks
that boot time advanced during sleep, not just ordinary elapsed time.

For record-loss, corruption and supervisor-loss checks, use **a separate fresh overlay
per command**, not the normal suite's overlay:

```sh
timeout 90 unshare --net python3 -IBu /mnt/live.py missing
timeout 90 unshare --net python3 -IBu /mnt/live.py corrupt
timeout 90 unshare --net python3 -IBu /mnt/live.py supervisor
```

The first two trials intentionally destroy the only on-disk recovery record.
Require refusal and expired forwarding, then discard the overlay. Do not
reconstruct the record or attempt to reclaim the remaining objects.

`switch.py` runs dual-stack and IPv4-only replacement trials, then forces
prepublication failure and incomplete retirement with private bind mounts.
Interruption trials require a prepared checkpoint, check the pinned mark on
each side of publication and kill only the supervised worker. Leases must
expire before recovery; no authority comes from the harness. A missed timing
window fails the trial rather than counting a different checkpoint.
`direct.py coexist` checks early and late destination rules, masked readers,
packet-mark writers and verdicts, a more-specific VPN path, local output
drop counters, duplicate services and fresh-mark restarts.
For the destructive ownership
test use another **fresh overlay** and discard it afterward:

```sh
timeout 90 unshare --net python3 -IBu /mnt/switch.py uncertain
```

`desktop.py` uses synthetic session data and real Linux supplementary
groups. It applies quick-style rules in the isolated client namespace,
then asks a fixture-only DNS server on the peer for the source of a TXT
request. `egress.test.` never goes to the system or an external resolver.
The tunnel is WireGuard, not a test of the AmneziaWG kernel module. The
[runit templates](../../contrib/runit/README.md) require a separate guest
with runit tools and are not enabled by `run.sh`.
