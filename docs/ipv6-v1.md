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

The [offline socket-create fixture](../scripts/ipv6-sock-create-lab/README.md)
implements a synthetic dual-stack guest test for these gates; it does not
enable or approve production policy.

### Guest result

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

### Production work still open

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
- With the synthetic dual-stack controls verified, validate compatibility
  with actual mark writers and externally managed address/default-route
  changes on supported platforms, including fallback and recovery.
- Keep current host-policy fallback if a direct IPv6 address or route is
  unavailable. Do not equate any fallback with VPN-only enforcement. A
  default advertised on an uplink with only a link-local address is not
  evidence of direct Internet reachability.
- Withdraw eligibility when either the direct default or its usable address
  is lost. Detaching a socket hook does not clear a mark on already-open
  sockets. Test established flows separately, and do not claim transparent
  migration or unconditional re-arming of old sockets.
