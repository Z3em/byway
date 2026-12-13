# Byway architecture — v2

**Archived draft from `8e8e429`.** See the [current architecture](../ARCHITECTURE.md).
The [accepted handoff contract](../HANDOFF.md#accepted-product-contract)
governs this design. [Architecture v1](ARCHITECTURE-v1.md) is
archived. This revision authorizes no code, service or activation changes.

## Contract and ownership

Byway changes default interface selection for explicitly launched apps,
not the system default or the VPN/firewall's authority. The launch broker
authenticates the permitted non-root caller of `byway APP [ARG ...]`
without a sudo prompt, resolves a trusted
administrator-configured program, verifies exact child placement before
exec and reports effective policy before release. It runs the child
unprivileged with literal arguments, foreground streams and exit status;
detach is explicit. `host` stays ambient and out of the direct cgroup.
Refuse failed or unauthorized launches, never retry as `host`. No scanner
or adoption; existing browser instances, independent resolvers and
inherited or passed sockets retain their own policy.

An independent resident policy owner controls the cgroup classifier,
mark allocation and routing lifecycle. Only the administrator configures
or switches policy; launch rights confer no such authority. The broker
neither publishes nor tears down policy. With unchanged valid policy,
surviving apps can open fresh sockets during and after broker restart;
streams and status are not reattached.

The direct profile names only the physical interface. System services
retain association, addresses, DHCP, RA and DNS. Follow changes of network
on that interface automatically, without reconfiguration. Resolve and verify live
device identity, not just its name or index. Use valid routes and normal
source selection, including temporary addresses and IPv6 link-local
gateways; a link-local source alone does not establish Internet readiness.
Preserve local, connected and scoped link-local treatment. No spare
address, exclusive uplink, Byway NAT or `notrack`. Admission is strict,
delivery best effort: traffic may fail or use ambient policy when direct
routing stops working. A successful launch or switch is not wire evidence.

## Classification and freshness

Pin the cgroup v2 socket-create BPF link and active map independently of
the broker. Mark eligible fresh sockets before first route and source
selection; preserve existing nonzero marks and do not claim those sockets
take Byway's path. Use separate IPv4 and IPv6 routing selectors with
full-width matches; mapped traffic follows IPv4. Destination handling
belongs to routing, not the socket-create hook. `main suppress_prefixlength
0` suppresses only `/0`, not all non-LAN routes; more-specific VPN routes
in `main` can still win.

The owner maintains only Byway's own routing tables and rules. It rescans
on startup, relevant kernel events and periodically, without requiring
integration with a particular network manager. Reconcile link, address, route and
RA changes, rejecting expired defaults and withdrawing obsolete direct
paths. Revalidate before direct child admission and publication; serialize
reconciliation and admission with cutover (including child release).
Serialization governs Byway operations, not concurrent foreign kernel
changes. Never treat a stale snapshot as verified.

| Admission or replacement condition | Decision |
|---|---|
| Both families verified ready and compatible | Report both direct |
| One ready, other positively unavailable | Report one direct and the other ambient only if its marked ambient treatment is verified unchanged |
| Neither ready; stale or changed state not yet reverified; ownership lost; relevant conflict or unknown | Refuse |
| Applicable foreign denial demonstrably preserved | Keep the denial authoritative; that denial alone is not incompatibility |

Compatibility requires bounded **positive** checks for affected routing
decisions, masked mark readers and writers (socket and packet), and
foreign firewall verdicts and their dependencies. Check active, local,
missing-family and retired-mark paths, including partial retirement:
a missed direct lookup or an unchanged rule is not proof of unchanged
treatment. A writer may also trigger a second lookup. Neither mere foreign
state presence nor an administrator's assurances decide compatibility.
Do not defeat applicable denials, modify foreign policy, or flush rules or
conntrack. Reservation and authority are administrative prerequisites,
separate from observable compatibility.

**Recommendations pending user decision:** no override of relevant
unknowns and no implicit authority over destination-specific VPN policy.
Stale-route prevention during policy-owner outage is unresolved: a pinned
classifier keeps working but cannot keep copied routes current. Startup
recovery and periodic scans alone do not meet outage freshness. Do not
relax the accepted no-stale-gateway contract to approve this design.

## Publication, retirement and recovery

An administrator can switch Ethernet ↔ Wi-Fi for all apps using the
policy without rebooting, restarting Byway or relaunching the apps.
The boundary is socket creation, not the first send or the next request.

Reserve fresh full-width marks before exposure, including return trips to
the same interface. Record issuance before staging; never reuse an issued
mark within a boot. An empty cgroup does not prove socket or packet
retirement. Routing slots, unlike marks, may be reused only after verified
retirement. Exhaustion refuses a switch and preserves verified active policy.

| Phase | Required action |
|---|---|
| Prepare | Record intent and stage the replacement's routing inventory for both families, including verified ambient treatment for any absent family. Keep the old selection in place. |
| Publish | Revalidate and use one writer to replace the initialized mark entry in a single-entry **regular BPF hash** with `BPF_EXIST`. This is atomic entry replacement, not compare-and-swap or a routing transaction. New eligible sockets see old or new, not an intermediate policy. |
| Retire | Withdraw old direct rules before removing their local exceptions; verify retirement before freeing the slots. Add no reject rules. Old sockets may fail or use ambient routing, but their mark must not grant the new Byway path. No migration promise. |
| Verify | Check the selected mark and its effective routing, then report active policy and cleanup separately. |

Keep a protected, interruption-safe record scoped to boot and network
namespace, including cgroup, link, program and map identities and
relationships, issued marks, and active/staged/retiring routing inventories.
Restrict mutation to the authorized owner; verify protection, identities
and inventories against the kernel on restart and before relying on them.
The kernel active value identifies the publication point only when
corroborated by that record; it is not proof of ownership. Never adopt
objects by name, reconstruct authority from kernel state alone, or touch
historical residue.

| Failure or interruption | Recovery and report |
|---|---|
| Before publication, old verified | Leave old policy active, report failed switch; remove only verified inactive staging, reporting any residue. |
| After publication, record still shows old | If prepared intent and verified kernel state corroborate the new policy, reconcile the record and finish verified retirement. |
| New policy verified, retirement incomplete | Report new policy for fresh sockets and incomplete cleanup; resume verified cleanup, no automatic rollback. |
| Record, ownership or active policy uncertain | Refuse new direct admission and switches; do not adopt, guess, destructively clean up or claim rollback. |

## Evidence and implementation gates

[Device binding](../DEVICE-BIND.md) broke local behavior or missed first
unconnected UDP and affected later sends; a binding/routing hybrid would
add lifecycle complexity without evidence of a benefit. [Policy routing
research](../POLICY-ROUTING.md) supports early marking for first UDP, shows
the stale-copy failure, and demonstrates RA refresh/expiry, masked-reader
conflicts and interrupted publication/retirement in a guest. Prefer
periodic rescans over relying on events alone to detect drift; the guest
did not establish an event-only failure bound. Copied expiry alone misses
renewal; reconciliation evidence is convergence, not outage safety. Prefer
bounded compatibility checks over a general firewall interpreter, blanket
desktop refusal or administrator assurances alone. Guest results are not
normal-binary, production ownership/recovery or desktop compatibility proof.

Use focused launch and lifecycle unit tests and one reusable isolated
wire test of the **normal binary** before desktop trials:

- With two uplinks and an ambient tunnel, observe peer ingress, source
  and replies for native IPv4/IPv6 and mapped TCP/UDP, including first
  `sendto` and alternating remote/local sends on one socket. Compare
  `host`, ordinary VPN, LAN/loopback/scoped traffic and foreign verdicts
  with baseline, including mark-dependent denials and masked conflicts
  hidden by active selectors.
- Keep the same app running across broker stop/restart and live A → B → A.
  Include concurrent fresh sockets, a live one-family replacement and
  retired marks on retained sockets. Verify observations and reports for
  preparation failure, interruption after publication, incomplete cleanup,
  exhaustion and ownership loss.
- Exercise same-interface network change, recreated devices, route and
  address changes, RA refresh/expiry and owner outage. Check stale or
  changed state is not admitted as verified and that expired gateways
  are not retained. Verify protected recovery rather than adoption.

These are gates, not results. Implementation, migration and desktop
activation require separate approval.
