# Native IPv6 bypass: v1 routing design lab

This records a controlled mechanism comparison and the next prototype,
not approval to enable a production mechanism. M1 leaves native IPv6 on host policy. The goal of this track is to
add opt-in direct IPv6 for explicitly placed workloads where the chosen uplink
has usable IPv6, preserving host policy for everything else. Automatic process
enrollment, DNS enforcement, and kill switches are not in scope.

## Reproduce the isolated experiment

```sh
bash scripts/ipv6-routing-lab/run.sh
```

Requires Linux, usable unprivileged user/network namespaces, `ip`, `nft`,
`nsenter`, and Python 3. The harness verifies a distinct network namespace
before configuring its two links. It uses documentation prefixes and
disposable peer and client namespaces, without touching host rules, cgroups,
VPN configuration, or real endpoints. Its synthetic socket marks stand in
for an explicitly placed application; this experiment does not attach a
production socket hook or run a launcher. It tests the IPv6 side of a
dual-stack design; it does not exercise simultaneous IPv4 and IPv6 traffic.

## Kernel observations

The fixture put the uplink lookup ahead of a full-tunnel-style inverted mark
selector, and the peer listened separately on the two incoming interfaces.
The peer rejected IPv6 sources from the wrong link prefix, so a marked
lookup alone was not sufficient to pass.

| Case | TCP, connected UDP and unconnected UDP |
| --- | --- |
| Unmarked | Peer saw host-policy ingress and its expected source. |
| Socket marked before lookup | Peer saw direct ingress and the direct source, without NAT. |
| Mark assigned in an IPv6 OUTPUT route chain | All three timed out; the peer's wrong-source filter counted matches. The direct table already declared a preferred source. |
| Same late mark, explicit direct source binding | Peer saw direct ingress and the direct source. |
| Same late mark, narrowly scoped lab NAT66 | All three reached the direct peer with the direct source; the unmanaged control still used host policy. |
| After removal of the lab rules and direct source | Fresh probes, including sockets carrying the former routing mark, used host policy again. |

An early mark and a default-only direct table initially overrode a connected
route. A preceding marked lookup of `main` with its default suppressed
preserved connected and link-local **route lookups** while leaving public
traffic direct in the fixture. The test did not send link-local probes or
certify this RPDB ordering for an arbitrary host.

## Next design and acceptance gates

The [archived production v1 draft](ipv6-production-v1.md) defines the
offline-only IPv6 planner and its original gates. For the explicit-placement
track see the [current dual-stack draft](dualstack-explicit-v3.md).

The [offline socket-create fixture](../scripts/ipv6-sock-create-lab/README.md)
implements a synthetic dual-stack guest test for these gates; it does not
enable or approve production policy.

### Original guest result (unconditional OR)

The fixture passed on Ubuntu 26.04 in a disposable, offline QEMU overlay.
The kernel loaded and attached the cgroup program. Unprivileged IPv6 TCP,
connected UDP, and unconnected UDP reached the selected peer over the
direct link with the direct source, without NAT. On one unconnected UDP
socket, alternating selected and unselected destinations took the expected
direct and host-policy paths. Same-UID unmanaged and explicit host-policy
controls, connected and scoped link-local probes, and fresh native and
IPv4-mapped traffic retained their expected paths. Fresh sockets fell back
after withdrawal and no longer carried the fixture bit after detach.

**Remaining compatibility gate:** mapped IPv4 carried the socket mark even
though its ordinary path was unchanged in this fixture. In both families,
the fixture mark combined with the exact VPN exception mark changed the
synthetic RPDB decision. This is not a generally neutral mark or evidence
of live VPN compatibility. The test did not automate fallback for RA or
address expiry, prove behavior of established sockets on withdrawal, or
exercise forced interruption recovery in the guest.

### Guarded follow-up (guest passed)

The fixture now sets the reserved bit only when the `AF_INET6` socket mark
is zero; every nonzero mark is preserved by the guard. Synthetic stores to
the real socket mark before the shared guard test the exact exception
(`0xca6c`) and an unrelated mark (`0x20`). Separate variants write after the
guard: replacement restores the exact exception without residual bits;
OR still creates `0x1ca6c` and misses the exception in both families. The
variants fix instruction order within one fixture program, not execution
order across real hooks. Acceptance requires reading back the real socket
mark, checking both families' route decisions, and observing ingress and
source for native IPv6 and mapped IPv4 packets. The exact exemption taking
the host's direct default is distinct from Byway's `/128` rule; the latter
can still match the merged mark, so off-allowlist probes are essential.
The prior source filter and `/128` scope are unchanged.

The offline Ubuntu guest returned exit status zero. The serial log verified
the socket mark, peer interface, and peer-observed source for TCP and both
UDP modes in every phase. The guarded hook preserved the seeded exact and
unrelated marks, and full replacement restored the exact exemption. A later
merge still broke the exemption for off-allowlist IPv6 and mapped IPv4; the
allowlisted IPv6 destination remained direct for a different reason (the
Byway lookup). Unmanaged and explicit host-policy controls passed. Fresh
sockets fell back while still marked after manual withdrawal, and the
fixture verified zero marks on fresh sockets after all five owned links
closed.

This is a guard against one creation-time collision, not a solution for
arbitrary mark writers. If the combined mark conflicts with host policy,
opt out and keep the M1 IPv6 behavior. Do not rewrite VPN policy, require
IPv6-only sockets, relax desktop authorization, add NAT66, or enroll
workloads automatically to work around the conflict.

### Guest lifecycle and M1 coexistence

The expanded offline guest fixture passed (`BYWAY_IPV6_LIFECYCLE_END rc=0`).
With real M1 IPv4 routing, nft marking, and SNAT active in the same namespace,
fresh IPv6 TCP, connected UDP, and unconnected UDP fell back to host policy
when the fixture withdrew IPv6 eligibility. Removing and restoring the
direct address and main-table default independently passed, as did
withdrawing eligibility without changing either prerequisite. Fresh probes
returned to direct after each reinstall. Native and mapped IPv4 bypass,
explicit host policy, unmanaged, connected, and link-local controls passed.
M1 marking and SNAT counters recorded both TCP and UDP, and M1 unpublish
and BPF detach passed.

On the held sockets, unconnected UDP switched paths; connected UDP timed
out during withdrawal and reached direct again on recovery. Established
TCP timed out on the first withdrawal and subsequent samples contained
stale echoes. Those samples do not establish TCP recovery or migration.

The [offline guest's automatic-expiry phase](../scripts/ipv6-sock-create-lab/README.md)
also passed. Real kernel timers independently expired the direct address
and main-table default while the other prerequisite remained usable. A
fixture-owned observer withdrew and restored eligibility; fresh TCP and
both UDP modes followed host policy on withdrawal and returned to direct
after recovery. M1 IPv4 and host-policy controls passed, as did observer
cleanup, BPF detach, and the WireGuard regression in the same run.
The four measured last-old-snapshot-to-policy intervals were 107–111 ms
against the fixture's two-second bound. The test only asserts fresh flows
after observation, uses no Router Advertisements, and does not validate
a production controller.

### Real WireGuard tunnel in the offline guest

The [guest fixture](../scripts/ipv6-sock-create-lab/README.md) also passed
with real kernel WireGuard endpoints inside the disposable VM. Marked IPv6
allowlist hits bypassed the tunnel; marked misses and host-policy controls
reached the tunnel peer. Native and mapped IPv4 controls passed alongside
real M1 marking and SNAT, with positive TCP and UDP counter deltas.

For both IPv4 and IPv6 outer UDP, tuple-scoped nftables counters confirmed
that every observed outbound packet had the exact `0xca6c` mark and saved
it to conntrack. Every counted inbound reply restored that mark. The
fixture recreated the client tunnel with a new interface and switched outer
address families; both peers showed fresh handshakes, and the same held
IPv6 connected UDP socket exchanged traffic before and after the change.
That is not a guarantee of uninterrupted traffic or TCP migration.
The injected OR collision still ran as a separate negative control.

This validates the Linux WireGuard fixture, not the installed AmneziaWG
revision or the workstation’s routing policy.

### Production work still open

- The [independent mark-coexistence handoff](handovers/ipv6-mark-investigation-handoff.md)
  treats the synthetic collision as a parallel production-compatibility
  question, not a blocker for continued isolated prototype development.
- A cgroup socket-create hook passed the guest prototype, applying the mark
  before initial route and source selection. NAT66 remains a lab
  comparator, not a default or a fallback. If an early hook cannot
  preserve other paths in supported production configurations, keep M1
  IPv6 behavior rather than add translation by default.
- For the prototype, restrict the direct IPv6 lookup to explicit off-link
  test destinations, so other traffic continues through the host RPDB.
  A lookup miss leaves the socket mark set: verify that this bit remains
  neutral to host policy, including inverted IPv4/IPv6 rules and mapped
  IPv4 flows. Do not equate looking up `main` with following host policy.
- The guarded dual-stack controls passed in the guest. Production admission
  still needs a way to identify compatible mark writers and reject
  incompatible or unverified combinations on supported platforms. Validate
  externally managed address/default-route changes and fallback/recovery.
- Keep current host-policy fallback if a direct IPv6 address or route is
  unavailable. Do not equate any fallback with VPN-only enforcement. A
  default advertised on an uplink with only a link-local address is not
  evidence of direct Internet reachability.
- Withdraw eligibility when either the direct default or its usable address
  is lost. Detaching a socket hook does not clear a mark on already-open
  sockets. Do not claim transparent migration or unconditional re-arming
  based on the held-socket observations above.
