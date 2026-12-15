# Byway architecture — v8

This revision extends [v7](archive/ARCHITECTURE-v7.md) with a second,
bounded auxiliary routing arrangement. **Not shipped as a desktop
service.** See the [implementation plan](IMPLEMENTATION.md) for gates and
tested scope.
Desktop activation and migration are separate decisions.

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
delivery best effort: traffic may fail when direct routing stops working.
A successful launch or switch is not wire evidence.

### Desktop launch boundary

Version 3 retains one administrator-selected UID/GID and the two-slot
publication protocol. Supplementary groups and session environment are
independent opt-ins, disabled by default. Bind them to the verified profile.
Older profiles keep their original interpretation. This is still a
cooperative same-UID launcher, not a sandbox or an account login service.

- Use the kernel credentials of the original connection, never a caller's
  group claims or an account database. Corroborate `SO_PEERGROUPS` against
  the living peer's credentials with pidfd and namespace checks. Reject
  GID zero, invalid IDs, incomplete or excessive evidence. Preserve actual
  multiplicity. Independently compare the gated child at admission and
  immediately before release. Never inherit the broker's groups.
- Keep user session data out of privileged packet payloads, logs, records,
  gate arguments and process startup environments. Transfer a bounded
  allowlist directly between the CLI and the unprivileged gate; only the
  target's exec receives it. No arbitrary environment import, descriptor
  passing to the app, remote displays or general bus transports.
- Recognize `wireguard` and `amneziawg` link kinds only under the same
  positively checked default-only routing shape. A name, a tool's origin
  or an empty table is not authorization. Do not waive extra unresolved
  forwarding rules or exempt a firewall table by name. Keep opaque nftables
  interactions bound to the full reviewed evidence.
- Verify the child's unified placement from `/proc/PID/cgroup`: require
  one well-formed `0::/byway-guest` entry and reject malformed or duplicate
  unified entries, while permitting valid legacy cgroup v1 lines in a
  hybrid setup. Do not use the legacy hierarchies for classifier ownership.
- The administrator provisions bpffs. Runit services start disabled.
  Run the owner supervisor once, not in an external cold-restart loop.
  Only the surviving supervisor can restart its worker. Broker restart is
  independent. Service scripts never manufacture acceptance or clean residue.

### Routing scope

By default, override only default routing. Preserve destination-specific
routes, including intentional VPN routes. An administrator may explicitly
select additional off-link destinations to override **per policy**. This
does not change another policy, edit foreign routes or authorize changing
firewall verdicts. For example, a corporate prefix stays on its existing
route unless the administrator explicitly includes it in that policy.

Distinguish a default implemented by multiple routes (such as two IPv4
`/1` routes) from intentional destination policy. Prefix length alone
cannot establish intent. The [M2 planner](../../README.md#read-only-policy-planning-m2)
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
| One ready, other positively unavailable | In the new policy report the ready family direct and the absent family blocked for default traffic; check both |
| Neither ready; readiness uncertain; stale state; ownership lost; known conflict | Refuse |
| Relevant compatibility unknown, no known conflict | Refuse by default. Only an explicit administrator opt-in covering that uncertainty permits proceeding; report the assumption |
| Applicable foreign denial demonstrably preserved | Keep the denial authoritative; that denial alone is not incompatibility |

### Automatic missing-family blocking

Apply the new semantics automatically in a versioned direct policy; an
operator selects an interface, not a permanent family mask. Existing
policies retain ambient fallback until explicitly migrated and reviewed.
Bind semantics into planning, acceptance fingerprints, admission, switching
and recovery. Never promote old acceptance or live state to the new policy.

For each active full-width mark, keep both families' lookup rules, main
exceptions, scoped throws and a device-independent higher-metric
`unreachable default` in the owned tables. Only ready families additionally
get the preferred leased unicast default. Stage and verify the whole
protective set before exposing a mark. A missing default must fail locally
rather than fall through to a host default. IPv4-mapped traffic follows
IPv4. Applications choose whether to try the other family.

During same-uplink refresh, replace only leased forwarding paths, never
remove the active protection to rebuild a generation. Revoke stale leases
before replacement. With neither family usable, refuse admission and keep
the guards. Uncertain evidence cannot authorize renewal or a claim of
verified absence. Preserve the one-second bound below. Report loss of
ownership, never assume a missing guard still protects traffic.

This governs default lookups for eligible sockets with the active mark.
It does not disable a protocol, suppress DNS answers or guarantee VPN
isolation. More-specific routes (even VPN prefixes in `main`), unmarked
resolvers, foreign mark changes and retired sockets are not covered.
A mark's DNS sockets still follow this routing: a resolver reachable only
through a blocked default is unavailable, while a preserved specific route
or application-level resolver reachable directly may still work. Host
resolver configuration and ordinary applications are not changed.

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

### Auxiliary routing proof

Beyond stock and quick-style rules, support exactly two arrangements,
both checked in both families including a blocked or legacy ambient one.
Require unique ordered priorities, complete route evidence, and empty
auxiliary tables distinct from both tunnel tables and all reserved tables.

1. **Complete masked pair:** local → reserved slots → main suppressing
   defaults → inverted full-mark tunnel lookup → IPv4-only masked lookup
   and unreachable → unconditional auxiliary lookup → main → optional
   stock default. The adjacent IPv4 rules must use the same positive,
   explicitly masked `iif lo` predicate with no additional selectors.
   Neither zero nor any relevant Byway mark may match. Include future
   selections and retained issued marks; do not rely on successful tunnel
   forwarding to hide a denial.
2. **Explicitly bounded auxiliary-only variant (version 2 direct
   policies):** no masked lookup or unreachable rule in either family,
   and exactly one plain unconditional auxiliary lookup in each family,
   using the same table. IPv4 requires local → all reserved slot
   priorities → quick suppression → inverted tunnel lookup → auxiliary →
   main → optional default. IPv6 requires local → all slots → auxiliary →
   quick suppression → inverted tunnel lookup → main → optional default.
   The auxiliary lookup may precede quick rules only in this exact role,
   with both tables independently verified empty. No unreachable
   exemption is granted.

Reject partial masked pairs, extra selectors, arbitrary table exemptions
or permutations, populated or unverifiable tables, and every unsupported
denial. Surface a strict-shape or ordering failure as a non-waivable
conflict in owner-compatible planning. Accepted unknown issues cannot
override it. Bind the variant's review evidence separately from earlier
arrangements so old approvals cannot silently authorize it.

Check emptiness again before renewing authority; emptiness is an
observation, not a promise. Keep ordinary rule, mark, route and firewall
conflict checks. This proof does not authorize arbitrary unused tables,
identify the installer of a rule, or dispense with review of foreign
interactions. It does not establish ownership or authorize cleanup of
retained controller state.

Bridge runtime counters and countdowns are not forwarding configuration.
Keep bridge identity, membership, port state, addresses, routes and
firewall evidence in scope. A topology change can stop lease renewal and
admission until reviewed evidence is restored or replaced. Never infer
equivalence from a bridge name or unchanged firewall text alone.

### Policy-manager failure

Use service supervision to restart the policy owner automatically.
Keep the pinned classifier and published selection intact across restart.
Before resuming direct admissions or changes, verify ownership, reconcile
against live network state and verify the resulting policy. Report
unresolved state rather than treating a restarted process as recovery.

**Approved M4 contract, not implemented in M3.** A network change just
after validation may leave the old gateway authorized for up to **one
second**. Enforce this independently of userspace at `LWT_OUT` on Byway's
own direct defaults for both families, including packets from retained
sockets. Do not rely on supervisor timing or a socket-creation check.

- Target revalidation every 250 ms in addition to kernel notifications.
  Use suspend-inclusive boot time. The deadline is the earlier of the
  earliest supporting observation plus one second and any known upstream
  expiry. Scan or publication delays consume that budget; they never extend
  it. Refuse unverifiable enforcement. Do not renew stale or uncertain
  evidence, or let a replacement renew an older generation.
- At or after the deadline, or without a valid lease, drop packets at
  the route check. Do not retry via `host` or force VPN fallback. This
  temporary interruption can cause errors, timeouts and connection loss.
  It is not a new firewall rule or a substitute for withdrawing invalid
  forwarding routes. The active guard must survive their withdrawal;
  ordinary ambient routing may apply after mark retirement.
- Packets already past the check may be queued, transmitted or delivered
  later. The bound is on authorization, **not wire time or recovery time**.
  An outage can persist until ownership and live policy are verified.
  An expired route can still be selected; expiry proves neither withdrawal
  nor cleanup. See the [lease evidence](OUTAGE.md#option-b--route-local-deadlines).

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
| Prepare | Record intent and stage the replacement's routing inventory for both families, including verified default blocking for absent families under the new policy. Keep the old selection in place. |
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

[Device binding](DEVICE-BIND.md) broke local behavior or missed first
unconnected UDP and affected later sends; a binding/routing hybrid would
add lifecycle complexity without evidence of a benefit. [Policy routing
research](POLICY-ROUTING.md) supports early marking for first UDP, shows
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
  changed state is not admitted as verified. Test the one-second deadline
  separately from queued delivery, withdrawal and verified recovery.

These are gates, not results. Implementation, migration and desktop
activation require separate approval.
