# Native IPv6 production design — v1 draft (offline only)

> **Archived for the explicit-placement track.** The current candidate is
> [Explicit dual-stack placement — v3 draft](dualstack-explicit-v3.md).
> Keep this document and its planner/lifecycle assertions as historical
> IPv6-direct/IPv4-host evidence; they do not model dual-stack admission.

This draft is not approval to activate IPv6 bypass. The uncalled `planIPv6`
function consumes an explicit request and a typed snapshot, and returns a
zero plan with a refusal reason, or one exact route and one exact rule intent.
There is no production collector, configuration option, launcher path,
daemon caller, network write or lease timer. The separate
[offline routing-evidence fixture](ipv6-evidence-fixture.md) exercises the
planner but cannot establish production trust. [The lab guide](ipv6-v1.md)
remains the lifecycle evidence record; this draft specifies a narrower
production candidate.

## Placement and scope

- Allow only protected, explicitly authorized **pre-exec** enrollment for one
  native IPv6 destination `/128`, with host-policy IPv4. No automatic process
  matching, existing-process moves, IPv4 bypass for this profile, DNS policy,
  NAT66, broad default, or VPN kill switch. Host policy may itself be direct.
- Refuse when legacy/reactive M1 is present or its absence is unproven. A
  sibling cgroup alone does not prevent an M1 rescan from moving the workload,
  and removes the operational M1 IPv4 socket match. Nesting under M1,
  placing bits on a common ancestor, and modifying watchers/late marking
  are not alternatives admitted by v1. Explicit IPv4 semantics and M1
  coexistence need separate design, approval and proof.
- The future socket-create guard is early and applies only to `AF_INET6`
  with a zero mark; leave nonzero marks unchanged. This includes some
  IPv4-mapped sockets. Only a native IPv6 hit on the exact local-output
  rule takes the new lookup. For misses (including mapped IPv4), the mark
  remains set: **host RPDB** equivalence must be demonstrated, not replaced
  by an extra lookup of `main`. The route's preferred source is not a
  rewrite or a promise to handle arbitrary source binds, packet-info
  overrides, per-socket device binding or cached routes.

## Evidence contract and admission

The trust boundary is the snapshot producer, not kernel introspection by
the planner. The producer must supply a coherent observation epoch with
complete visible routing evidence and trusted scoped placement, ownership
and mark-path assertions bound to the exact proposed request, not reusable
for a different bit, table, priority, source or destination. Zero-valued
unknown facts do not authorize anything. Slices are borrowed read-only and
must not change during the call; the output contains no aliases. The caller
supplies `now`, maximum age and a
positive safety margin; the planner reads no clock. Report the oldest sample
time for the epoch, not dump completion. Convert kernel finite lifetimes to
conservative absolute deadlines at observation (including rounding and dump
delay); never restart a lifetime when parsing or rechecking a cached dump.
Use one clock domain. The plan's exclusive `UseBefore` is the minimum of
freshness, default, gateway proof and selected source preferred/valid
deadlines, minus the margin. It is not a kernel timer or a validity guarantee
until that instant. Interrupted, inconsistent, truncated or lossy dumps and
an unobservable prerequisite cannot be called complete. The planner is not
a parser, authority check, security boundary, or generic snapshot framework.

- Require an up, carrier-present standalone interface with namespace/link
  incarnation and ifindex, one plain single-hop gateway default in IPv6
  `main`, and exactly one matching plain device route in `main` for the
  directly reachable gateway on that interface. A link-local gateway is
  scoped by ifindex; address fields do not carry textual zones. Reject
  unsupported route forms (e.g. ECMP, nexthop objects, source-specific
  routes, throw, relevant route extensions, or unknown metadata). Do not
  normalize these into a simple route. Default alternatives and competing
  gateway proofs are refused even if metrics might pick a winner.
- Honor the main default's explicit preferred source if it is usable on
  the uplink. Refuse a conflicting request or an unusable route preference;
  do not silently select a different source. Without a route preference, a
  request may name a usable preferred global source; otherwise exactly one
  such address must be available. Known tentative,
  deprecated, DAD-failed or expired addresses do not qualify. Unknown flags
  or lifetimes are not proof. For source and destination, the implementation
  conservatively uses `2000::/3` minus special-use blocks and is not an
  authoritative registry or reachability check. Any matching nondefault
  IPv6 route in any observed table blocks the destination, whether it is
  connected, local, unreachable, or potentially foreign policy. A matching
  local-table or local-type route also blocks it regardless of prefix length. This is
  deliberately stricter than trying to prove a table irrelevant. Complete
  local-address/route coverage is required; the gateway and the uplink's
  own addresses are not off-link targets.
- Request a single nondefaulted mark bit, disjoint from the **entire**
  configured M1 mask and external known reservations in both families.
  Supply a vacant dedicated table (no routes or rule references in either
  family) and a positive unused IPv6 rule priority strictly before all
  observed nonlocal IPv6 rules. Keep the unqualified priority-zero local
  lookup first. The route intent is a single unicast `/128` with gateway,
  ifindex and preferred source; the same-link proof is required for its
  on-link nexthop intent in an otherwise empty table. The IPv6 rule is an
  `iif lo` local-output lookup with the same destination and an exact
  full-width `mark/mask`. No default route, second gateway-prefix route or
  foreign rule edits are part of the plan. Future kernel encoding and
  readback of these exact shapes require independent validation.
- Supply complete normalized IPv4 and IPv6 RPDBs (including order,
  selectors, actions, suppressors and unknown attributes). The admitted
  subset is unconditional lookups, plain masked mark lookups, and
  inversion of a full-width mark selector alone, optionally with
  default-prefix suppression on `main`. There are no gotos, implicit
  control-flow assumptions, l3mdev, additional selectors, duplicate
  priorities or unknown flags/actions. On a host miss, compare the selector
  outcome at zero vs the candidate bit in **each** family. A plain zero
  selector that sees the new bit changes outcome; a disjoint plain mask
  stays neutral. A plain mask overlapping the bit is refused even when
  this pair happens to compare equal. For an inverted exact selector on a
  different nonzero mark, both inputs fail exact equality and select the
  same lookup. An inverted exact zero or candidate selector changes outcome.
  This is selector equivalence under the stated model, not an M1 exception
  parser or a general-purpose RPDB evaluator.
- Mark reservations alone do not prove actual mark transitions. The
  assertion must cover both families and all relevant socket/packet paths,
  including external BPF, mark readers, writes/relookups, conntrack feedback,
  and control over creation/use of the reserved mark. Unknown writers,
  readers or foreign BPF block admission. Profile effects must preserve
  the entire mark. A verified replacement or full copy is admissible only
  in an independently isolated scope with a known complete reserved value
  and no flow of its mark state back to the profile. For a tunnel, this can
  describe encapsulation's own socket/outer tuple and exact save/restore
  without asserting that any installed tunnel qualifies. Neither operation
  is an OR. The planner conservatively rejects OR effects, including the
  lab's injected merge of the candidate bit with the exact exception mark.
  The lab saw real WireGuard full-mark behavior; it did **not** observe
  that synthetic merge in real WireGuard or establish AmneziaWG parity.
  An empty effect list requires affirmative evidence of no effects; Linux
  offers no globally complete automatic mark-writer inventory.

## Future operational contract (ordered; not implemented)

1. **Close entry; reserve and verify.** Obtain restart-only authority over
   the reservation, namespace/link, placement, bit and exact route/rule
   keys. No concurrent entry or transfer and no pre-existing residue or
   lingering marked sockets of unclear ownership. Recheck all admission
   facts and deadline immediately before use; subscribe before dumping and
   resnapshot on gaps. Observe continuously thereafter; the race between
   observation and use is not closed by this draft.
2. **Stage route, then rule, then mark attachment.** Create exclusively,
   never replace: verify exact route and ownership before creating the rule,
   verify exact rule/priority before attaching the scoped, guarded hook.
   Keep entry closed, verify hook identity and placement, and revalidate
   evidence and safety margin before allowing the first exec. A prepared
   route/rule must be inert for all other work by exclusive mark ownership.
   Kernel rejection of any encoding is a refusal, not an excuse to widen it.
3. **Contain before cleanup.** On expiry, drift, observation loss, startup
   failure, or stop: close enrollment, detach the verified owned marking
   attachment promptly, withdraw the verified exact owned rule (before
   the route), then remove the verified exact owned route. Containment must
   be able to withdraw the rule even if detaching fails or blocks; detach
   alone cannot affect already marked sockets. If the rule cannot be
   verified/withdrawn, do not report host fallback or continue normal
   operation. Keep entry closed and escalate.
4. **Treat errors and partial state explicitly.** Require positive ACK and
   exact readback at each step. Timeout, conflicting readback, duplicate,
   or uncertain ACK/owner means entry stays closed; reconcile before
   treating anything as installed/removed. Roll back only independently
   provable owned effects in containment order. An exact matching tuple is
   an identity for comparison, not proof of ownership. Never blind-delete,
   flush a table, delete a foreign replacement, clear socket marks, or move
   live PIDs. When only the route was staged, prove no rule is present before
   withdrawing that route. Cleanup failure/residue blocks any new activation.
5. **Account for remaining sockets and lost neutrality.** Fresh marked
   lookups may use host policy once the owned rule is gone only if current
   host policy still treats lingering marks neutrally. If RPDB or mark
   writers drifted, do not promise safety for those sockets. Withdrawal
   does not invalidate every cached destination or migrate established
   flows. Independent containment, refusal/escalation on uncertain state,
   and a restart-only reservation are required; no automatic rearm.

## Before any runtime proposal

`TestIPv6LifecycleContract` is an offline, privilege-free ordering contract:
it drives the real planner with synthetic evidence, scripts ownership and
operation outcomes, and represents fixed-probe release as an event, not an
exec. Its serial clock, evidence projection, and pending-detach status are
not runtime concurrency, kernel ACK or ownership evidence, an atomic
snapshot, a neutrality proof, or a hardware test.

Require review of launcher authorization (who can opt in, cgroup protection,
inheritance and FD transfer, placement-before-socket and host-policy IPv4),
and exact kernel behavior of `iif lo`, gateway/route encoding and rollback.
Test interruption/lost ACK, ownership conflicts, observer loss, finite
expiry and renewal with real RA, route/address moves, exact supported
AmneziaWG revision/configuration and outer-family changes, and independent
containment when fallback neutrality no longer holds. Re-arm needs explicit
authority plus a proven new epoch and socket/residue policy; a successful
fixture reinstall is not proof. The prior lab kernel-timer fixture did
not use RA; neither it nor its manual M1 coexistence solves production
placement or established-flow recovery. Offline tests do not discharge
these operational checks.
