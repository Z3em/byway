# Byway architecture — v3

**Implemented on `dev`: M1 `host`, M2 planning and M3 fixed `direct` in a disposable guest.**
The unprivileged CLI handles `host` directly. M3 separates the broker
and owner but does not yet reconcile live routes, recover the owner or
switch uplinks. See the [milestone results](IMPLEMENTATION-v1.md).
This revision resolves three product questions from [v2](ARCHITECTURE-v2.md):
administrator acceptance of compatibility uncertainty, destination overrides
and supervised recovery. Where these decisions differ from the
[original handoff](../HANDOFF.md#accepted-product-contract), this revision
takes precedence. No implementation or desktop activation is implied.
See the [implementation plan](IMPLEMENTATION-v1.md) for milestones and checks.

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

The only required network setting in a direct profile is the physical
interface. System services
retain association, addresses, DHCP, RA and DNS. Follow changes of network
on that interface automatically, without reconfiguration. Resolve and verify live
device identity, not just its name or index. Use valid routes and normal
source selection, including temporary addresses and IPv6 link-local
gateways; a link-local source alone does not establish Internet readiness.
Preserve local, connected and scoped link-local treatment. No spare
address, exclusive uplink, Byway NAT or `notrack`. Admission is strict,
delivery best effort: traffic may fail or use ambient policy when direct
routing stops working. A successful launch or switch is not wire evidence.

### Routing scope

By default, override only default routing. Preserve destination-specific
routes, including intentional VPN routes. An administrator may explicitly
select additional off-link destinations to override **per policy**. This
does not change another policy, edit foreign routes or authorize changing
firewall verdicts. For example, a corporate prefix stays on its existing
route unless the administrator explicitly includes it in that policy.

Distinguish a default implemented by multiple routes (such as two IPv4
`/1` routes) from intentional destination policy. Prefix length alone
cannot establish intent. The [M2 planner](../../../README.md#read-only-policy-planning-m2)
requires an explicit matching pair in one forwarding context and uses
exact per-policy CIDRs for specific overrides. It does not install routes.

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
| One ready, other positively unavailable | Report the available family direct and the other ambient; apply the compatibility checks below to both |
| Neither ready; readiness uncertain; stale state; ownership lost; known conflict | Refuse |
| Relevant compatibility unknown, no known conflict | Refuse by default. Only an explicit administrator opt-in covering that uncertainty permits proceeding; report the assumption |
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

**Opt-in accepts risk, not proof.** Identify the unresolved interaction
and affected policy before release or publication. Distinguish
administrator-assumed compatibility from verified compatibility in status
and diagnostics. An ordinary caller cannot opt in. Acceptance does not
authorize a known conflict, override a destination route, excuse missing
ownership evidence or turn unknown family readiness into availability.

### Policy-manager failure

Use service supervision to restart the policy owner automatically.
Keep the pinned classifier and published selection intact across restart.
Before resuming direct admissions or changes, verify ownership, reconcile
against live network state and verify the resulting policy. Report
unresolved state rather than treating a restarted process as recovery.

Supervision reduces downtime but cannot keep copied routes current while
the owner is absent. Preventing stale routing during that gap remains an
implementation requirement to resolve. No expiry timer, automatic policy
withdrawal or maximum outage duration has been selected.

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
  hidden by active selectors. Test default refusal, explicit administrator
  opt-in and known conflicts even with opt-in. Compare default routing,
  split defaults and destination overrides across policies.
- Keep the same app running across broker stop/restart and live A → B → A.
  Include concurrent fresh sockets, a live one-family replacement and
  retired marks on retained sockets. Verify observations and reports for
  preparation failure, interruption after publication, incomplete cleanup,
  exhaustion and ownership loss.
- Exercise same-interface network change, recreated devices, route and
  address changes, RA refresh/expiry and supervised restart after owner
  failure, including a network change during the outage. Check stale or
  changed state is not admitted as verified and that expired gateways
  are not retained. Verify protected recovery rather than adoption.

These are gates, not results. Implementation, migration and desktop
activation require separate approval.
