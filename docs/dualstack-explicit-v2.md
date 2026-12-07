# Explicit dual-stack placement — v2 design draft (offline only)

> Archived for the historical both-ready regression. The current draft is
> [v3](dualstack-explicit-v3.md).

This supersedes the [IPv6-only candidate](ipv6-production-v1.md) on the
explicit-placement track, not reactive M1 or legacy. It does not activate or
approve a runtime mode. The existing v1 planner and lifecycle suite retain
their original IPv4-host assertions. Do not feed the v2 topology to that
planner by hiding rules or describing its IPv4 path as unmodified host policy.

## Proposed contract

The same protected direct subtree supplies the socket cgroup selector for
IPv4 and the socket-create attachment for IPv6. An explicit host sibling uses
host policy for both. Host policy means the full pre-existing policy, not
necessarily a VPN and not forced `main`. The fixture requires verified
readiness of **both** families before direct entry and runs the host
control while both are staged. This does not select a production launch
policy for partial readiness. Verify the same PID and
membership through pre-exec placement and credential drop before the first
socket; a descendant inherits only its actual cgroup. Missing placement or
partial readiness refuses entry. Withdrawal keeps the existing process in
place; test only fresh sockets, not established socket migration.

A future separately authorized opt-in explicit mode would exclude reactive M1
and legacy, not change either contract. A protected sibling is not sufficient
isolation from a privileged reactive rescan that can move PIDs. No process
discovery, per-family groups, arbitrary commands, new daemon/config, launcher
authorization channel, Steam/Proton, NAT66, DNS or VPN configuration is part
of this draft.

## Fixture and its limits

See the [guest run sheet](dualstack-guest-fixture.md). The fixture uses one
IPv4 off-link destination `/32` and one native IPv6 off-link destination
`/128`. IPv4 uses the actual M1 planner, reconciler, renderer, cgroup socket
selector and stop path, without the watcher. Thirty-two canonical disjoint
passthrough prefixes cover the complement of the IPv4 hit; existing connected
and special exclusions still apply before marking or SNAT. The owned IPv4
table contains an additional read-only packet counter chain for this fixture.
IPv6 uses the existing unpinned BPF socket-create program: it writes
`B = 0x10000` only to a whole-zero `AF_INET6` socket mark. The native IPv6
RPDB rule is local (`iif lo`), full-width `B/0xffffffff`, with exactly one
gateway route and preferred source in the owned table. This uses synthetic
intent with the evidence fixture's exclusive ACK/readback/rollback seam,
not the v1 admission planner or a claim that production evidence is trusted.

IPv4-mapped sockets are `AF_INET6` at creation and IPv4 on the wire. M1
writes `M = 0x100` under mask `0x300`, preserving `B`, so the direct mapped
hit must show socket mark `B` and IPv4 packet mark `B|M`; a native IPv4 hit
shows socket mark zero and packet mark `M`. The later synthetic inverted
rule's host exception is **exact** `E = 0xca6c`. `B|E` is not `E`. Compare
their RPDB paths using labeled counterfactual lookups, not a live collision
or a supported merge. An OR writer affecting the admitted profile remains
unsupported (the retained v1 planner has a refusal test).

Run two explicit fixture epochs. In each, hold one already placed direct PID
through direct/direct, withdrawal of one family, then host/host. The other
epoch withdraws the opposite family first. No re-placement or replacement
within an epoch. No new admission during withdrawal. M1 releases marking and
SNAT before its exact owned rule and route. IPv6 attempts to close its owned
attachment; a detach failure must not block verified withdrawal of its exact
rule. Prove the rule absent before withdrawing the route. Do not delete
foreign state or move tasks to force removal. Remove only empty fixture
groups; on ambiguous ACK, ownership or cleanup, fail and discard the overlay.

## Before any production proposal

Prove exclusive control and coherent, fresh evidence for both families
including the whole socket/packet mark path and interactions with existing
host rules. Any shared evidence drift can invalidate both admissions. Resolve
ownership, time/ACK ambiguity, RA and source-route churn, and real launch
authorization separately. The offline fixture establishes none of these
production facts. It does not cover established flows, arbitrary source
binding, real VPN tunneling, packet feedback via external mark writers, or
deployed launch integration. TCP is not part of this fixture increment.
