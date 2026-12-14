# M4 investigation — forwarding while the policy owner is absent

**Option B implemented for the disposable guest.** See the
[lease contract](ARCHITECTURE.md#policy-manager-failure).
Restarting the owner cannot prevent stale forwarding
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

## Alternatives considered before approval

1. Keep strict freshness. Investigate support limited to independently
   maintained, verified per-interface routing (or another authoritative
   mechanism). Refuse unsupported topologies. Do not silently require
   network-manager changes or assume that a second table is current.
2. Keep arbitrary interface selection on ordinary hosts. Decide whether
   a bounded stale interval is acceptable, then test independent enforcement
   for both families and previously marked sockets. A positive lease can
   be stale immediately after renewal. Restart alone provides no bound.

Neither option is implemented in Byway. The initial outage trials did not
measure a bound.
These results rule out the tested general solutions, not all Linux
mechanisms. TCP, physical device replacement, equal-cost paths, real
provider behavior, owner recovery and outage-time enforcement were outside
the initial trials.

## Option B — route-local deadlines

**Investigation, not a policy change.** See `dev-lease` at `fdc5714`,
`git show fdc5714:experiments/lease/README.md`. Six fresh offline guests
on the same Ubuntu kernel tested `LWT_OUT` and `LWT_XMIT`, each with
250, 500 and 1000 ms deadlines. Initial-namespace network inventories
matched. The synthetic routing tables and manually marked sockets isolate
the mechanism; the production owner, broker and classifier were not
modified. The short-lived publisher exited before gateway replacement.

### Native expiration

Twice, `ip` accepted `expires 7` on both defaults. After eight seconds
IPv4 still selected the original hop and all four marked UDP cases reached
it. No expiry was shown for IPv4. IPv6 still displayed an expired entry
but fresh lookups selected WireGuard. Fresh connected and unconnected
and retained unconnected UDP used the tunnel; retained connected IPv6
timed out. Command success and dump presence alone proved neither
enforcement nor usable lifetime.

### Kernel deadline on the direct default

The test attached a BPF check only to synthetic direct routes. A regular
hash entry held an absolute boot-time deadline. No entry or a check at
or after expiry returned `BPF_DROP`; otherwise the packet continued
normally. Both hooks supported `bpf_ktime_get_boot_ns` in this guest.
An initial lease was extended before expiry. The last update then set a
test deadline, and the fixture replaced the live gateways about 2 ms
after the start of this final lease. No process had to run at expiry.

| Hook | Lease ms | Last pass relative to deadline (ms) | First drop (ms) | Old-hop IPv4 burst arrivals |
|---|---:|---:|---:|---:|
| OUT | 250 | -1.52 | +1.57 | 79 |
| OUT | 500 | -0.63 | +2.47 | 160 |
| OUT | 1000 | -1.63 | +1.47 | 321 |
| XMIT | 250 | -0.35 | +2.75 | 79 |
| XMIT | 500 | -1.96 | +1.15 | 159 |
| XMIT | 1000 | -2.21 | +0.91 | 321 |

The boundary sender sampled about every 3 ms. These are sample times,
not timer latency. Stale traffic continued almost the full lease. Peer
counts matched admitted burst packets. No sampled late check passed.

- **90/90 post-expiry probes dropped:** across six trials, each tested
  fresh, retained connected, retained unconnected and delayed-first-use
  UDP plus fresh TCP over IPv4, IPv6 and mapped IPv4. UDP reported
  `EPERM`; TCP connect timed out within the 120 ms observation window.
  Separate established TCP tests also showed drops and no new peer data.
- The expired default remained selected. There was **no automatic ambient
  retry**. Ordinary WireGuard and marked connected-LAN probes still worked.
- A new mark, route, program and independent deadline reached the new
  gateway (nine probes per trial). Renewing that separate generation did
  not restore delivery on the old connected UDP sockets. This is not a
  test of live switch publication or production crash recovery.
- **12/12 deliberately queued packets arrived late.** Separate IPv4 and
  IPv6 packets passed before expiry and waited for neighbor resolution.
  Supplying their MACs 317–323 ms after expiry yielded peer ingress and
  replies with zero further passes. Neither hook bounded wire time. That
  delay was chosen by the test and is not an upper bound.

Two quiet-guest runs of 30 normal `--plan guest` invocations had median
wall times of 11.4 and 11.7 ms (overall range 10.4–14.4 ms). This measures
neither a complete ownership/renewal cycle nor desktop load or CPU usage.

### Approved interpretation and remaining work

The approved M4 contract sets a one-second maximum **age of supporting evidence at the
route check**, with delivery failure after expiry and an exception for
packets already past the check. It is not a bound on physical transmission
or on how long a stale installed route can affect source selection.
Use route-local `LWT_OUT` with a 250 ms renewal target. Expiry drops
traffic on the expired route, not an automatic switch to ambient routing.

Anchor each deadline to the earliest supporting sample,
not completion of a slow scan. Cap it at known upstream validity. Do not
renew ambiguous, conflicting, partially verified or superseded state.
Keep deadlines isolated across replacements. Stop admissions on uncertainty,
withdraw invalid selectors when possible and reconcile before resuming.
An expired lease is not proof of withdrawal, cleanup or ownership.

## Integrated M4 results

On Ubuntu 26.04, kernel `7.0.0-14-generic`, the [normal guest suite](../../tests/guest/README.md)
passed 63 checks with CGO enabled and disabled. Three more fresh overlays
per build confirmed refusal after missing or corrupt records and supervisor
death. No harness-supplied checkpoint or recovery authority was used.

- With the broker down, peer ingress counters distinguished two reachable
  gateways. Fresh sockets followed address changes. Real RAs extended,
  shortened, expired, returned and withdrew. A negative remaining lifetime
  can persist in dumps before garbage collection; do not infer absence.
- Killing the worker while its supervisor was stopped left direct defaults
  installed. Fresh, retained connected, unconnected and delayed-first UDP
  failed with `EPERM` across IPv4, IPv6 and mapped IPv4 after expiry.
  Resuming supervision reconciled the changed network and reopened admission.
  Guest memory suspend advanced boot time by an additional 3.98 and 3.52 s.
  Delayed witness responses stopped forwarding. Removing both deadline
  entries stopped it even before the earlier deadline; restoration used fresh
  generations. Exact comparison boundaries are unit-tested, not inferred
  from wall-clock scheduling.
- Device unregister can flush IPv4 routes without an individual route
  deletion notice. The supervisor retains deletion of the selected ifindex;
  verified vacancy is still mandatory. A same-name veth with a new index
  restored service. The dynamic scope excludes its stock local IPv6
  multicast entry, whose position changes on recreation.
- Raw dumps contained the LWT name only. The supervisor witnesses exclusive
  installation, notifications and checkpoint identity; names alone cannot
  establish ownership. This depends on the exclusive reservation documented
  in the [README](../../README.md#what-happens-if-the-network-changes-or-the-policy-owner-stops).

Queued delivery and established TCP expiry were measured in the earlier
laboratory, not repeated in this suite. Hardware roaming, sustained load,
offload and rerouting coverage, and desktop VPN compatibility remain unverified.
