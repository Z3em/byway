# M4 investigation — forwarding while the policy owner is absent

**Decision pending.** Restarting the owner cannot prevent stale forwarding
between a network change and successful reconciliation. A live `main`
lookup tracks changes but does not generally select the requested uplink.
An independent per-uplink table worked **when maintained**; the experiments
do not establish that ordinary network services provide one.

Two complete runs on disposable offline Ubuntu 26.04 LTS guests (amd64,
`7.0.0-14-generic`) reproduced the results below. The normal binary was
built from `72e793a`. Scripts remain on `dev-outage` at `843f3b2`; see
`git show 843f3b2:experiments/outage/README.md`. Each trial used isolated
network namespaces, two veth uplinks and a full-tunnel WireGuard control.
The guest's initial namespace rules, routes and firewall compared equal.
The interrupted owner's pins, cgroup and ledger were discarded with the
overlay, not recovered. No desktop or production policy changes.

## Normal binary: replies concealed an obsolete gateway

The broker launched an authorized non-root application on A. The fixture
gave A two reachable next hops with different MAC addresses, arriving on
distinct peer interfaces. Peer counters distinguished them independently of
`ip route get`. No BPF loader or policy supervisor stood in for Byway.

| State | UDP requests observed at original hop |
|---|---:|
| Before killing the owner | 9/9 |
| Owner killed, no network change | 9/9 |
| Both live defaults on A replaced with new gateways | 12/12 |
| Both live defaults on A removed | 9/9 |

Each nine-request sample covered IPv4, native IPv6 and mapped IPv4 on
fresh, retained connected and retained unconnected sockets. Replacement
also tested three sockets created before the outage but first used after
the change. All received valid replies. After replacement the exempted
main lookup showed the new gateways; Byway's mark still selected the old
ones. A new launch was refused. Ordinary traffic still used WireGuard.
This tests gateway changes with stable addresses and links, not roaming.

## Alternative lookups: synthetic controls, not M4

Separate trials used manually marked sockets or route queries. Each kept
the main-table specific-route lookup before the candidate default.

| Fixture state | Live main | Main suppressing group 0 | Separate A table |
|---|---|---|---|
| A preferred; both links group 0 | A | WireGuard | A |
| A preferred; only A outside group 0 | A | A | A |
| B preferred; only A outside group 0 | B | WireGuard | A |
| B preferred; A and B in distinct nonzero groups | B | B | A |

IPv4 and IPv6 lookups agreed. Suppression rejected the winning result;
it did not search for a less preferred default on A. Only the fixture
changed group membership. A negative filter is not a positive uplink ID.

With A preferred and selected, both live-main variants sent all 12 UDP
probes to the new hop immediately after main changed. The separate table
sent all 12 to the old hop until the fixture independently updated it.
It then sent all nine to the new hop, even after B became preferred.
This models the dependency on a route provider, not an atomic update.

On separate-table withdrawal, fresh and retained unconnected UDP used
WireGuard, then returned to A after restoration. Connected UDP timed out
for all families during withdrawal. IPv4 and mapped IPv4 recovered;
native IPv6 still timed out after restoration and another gateway change.
Tunnel TX increased, with no matching peer ingress for those timeouts.
The first trial assumed all connected sockets would recover; subsequent
trials measured them separately. The cause and duration are unproven.
Do not infer retained-socket behavior from a fresh route query.

## Real IPv6 router advertisements (route queries only)

The peer advertised a link-local router for 12 seconds, renewed for 90,
shortened to five, let it expire, restored it, and finally withdrew it
with lifetime zero. A static copy still selected the router after expiry
and withdrawal. Main selected B; filtering group 0 fell through to
WireGuard. A better-metric B also won while A's advertisement was valid.
The specific B LAN and ordinary tunnel lookup stayed unchanged.

One preliminary run saw an RA route without an `expires` field near
expiry. The final probe required disappearance **and** loss of selection.
Do not treat a missing lifetime as proof of a permanent RA route. The
M3 fixed-policy check tests field presence; M4 needs to handle ambiguous
RA evidence explicitly. See also the [copied-deadline trial](POLICY-ROUTING.md#what-survives-a-route-watcher-outage).

## Decision needed before implementing recovery

1. Keep strict freshness. Investigate support limited to independently
   maintained, verified per-interface routing (or another authoritative
   mechanism). Refuse unsupported topologies. Do not silently require
   network-manager changes or assume that a second table is current.
2. Keep arbitrary interface selection on ordinary hosts. Decide whether
   a bounded stale interval is acceptable, then test independent enforcement
   for both families and previously marked sockets. A positive lease can
   be stale immediately after renewal. Restart alone provides no bound.

Neither option is implemented. No bound was measured or guaranteed.
These results rule out the tested general solutions, not all Linux
mechanisms. TCP, physical device replacement, equal-cost paths, real
provider behavior, owner recovery and outage-time enforcement remain open.
