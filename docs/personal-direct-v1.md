# Personal CLI direct routing and switching, v1 plan

**Archived:** superseded by [direct routing v2](personal-direct-v2.md).
The disposable IPv4 direct wire smoke passed. The
[personal CLI host launch](personal-cli-mvp.md) passed in a disposable
guest. Ordinary direct and live switch remain unavailable.

The intended personal setup is **ambient routing through a VPN versus
direct Ethernet**. `host` still means the ambient policy; Byway does not
start or manage the tunnel. A distinct VPN path does not by itself
guarantee that ordinary traffic cannot use the same Ethernet uplink
(for example, for the tunnel's own transport or for LAN traffic).

For the first two-uplink candidate, the VPN transport stays on Ethernet
and `direct` uses a separate Wi-Fi-like link in the disposable topology.
The test owns and reserves its direct IPv4 source before conntrack in
both directions; that assumption is not granted on the workstation.
Use the real CLI and daemon, a test-owned L3 tunnel over the Ethernet
leg, and an independent peer on each path. The user's ordinary
`curl -4 https://ip.me` matched their VPN egress; that is the reference
for a later, separately approved desktop canary, not direct evidence.

The candidate is compiled only with `byway_personal_direct_fixture` and
requires explicit fixture configuration. It does not enable ordinary
`direct` or `--switch`. The first no-NIC guest rehearsal stopped before
admission: the pinned netlink library decoded the tunnel endpoints but
not the tunnel's bound underlay index. Independent review also found
that the initial fixture mistakenly put direct traffic on the Ethernet
leg. Neither that artifact nor its run qualifies as two-uplink evidence.
With the legs separated and raw tunnel readback fixed, the next no-NIC
run reached daemon readiness and the foreign-NAT refusal control passed.
The first direct launch in that run was refused before payload release
because a rule referenced a chain before its definition in the nftables
batch. Staging all chains before rules resolved the refusal.

## Disposable wire result

The tagged binary and `scripts/personal-direct-fixture-smoke.py` passed
through the real configured-app CLI and daemon in a fresh QEMU guest
with no NIC and a checked read-only transfer disk. Ordinary traffic
used the IPIP tunnel, with the encapsulated packets captured on the
Ethernet leg. The Wi-Fi-like peer observed the first direct TCP SYN
and connected, unconnected, and mapped-IPv4 UDP using the pinned
gateway and fixture source without source NAT. The originating sockets
received tagged replies. The native IPv6 test had no tagged peer
packet; ordinary IPv6 remained reachable.

The daemon refused foreign fixture NAT. An ordinary UDP socket bound to
the direct source before daemon startup could not emit its tagged
packet or receive the independently injected reply. After `SIGKILL`,
the existing direct UDP socket still worked on the permitted route
but a fresh socket did not. Replacing the next hop on the same link,
removing the marked route, and lowering the Wi-Fi-like link produced
no forbidden tagged UDP egress. The comparison traffic remained
functional. The wrapper removed the staged binary; the VM was shut
down with deliberately retained fixture guards, not reusable host
state. The fault probes were UDP, not tests of old TCP flows or live
policy changes.

Candidate SHA-256:
`e5a3e01fdd43dba437358418ab58559cf343a6838f4d49db68c036cfcf15fdfa`.
The guest serial log contains both zero exit markers and 60 extracted
peer capture/socket records. This does not establish that the real
Wi-Fi address can be used exclusively, that the actual VPN permits this
path, or that a workstation canary is ready.

## MVP iteration

The disposable fixture has served its purpose. Build the first usable
direct launch in the real Byway binary and adapt the existing smoke to
exercise that build; do not make a new fixture for each change. Keep the
initial target to one configured IPv4 app on the separate uplink. An
unsupported or unverifiable setup still refuses direct. Desktop
activation is separate, and live switching is not part of this first
direct-launch iteration.

## Why ordinary direct still refuses

The first implementation stage explicitly refuses unavailable `direct`
and live switching in normal builds. Reusing the M1 source
translation in the default conntrack zone is not sufficient: Linux
associates a flow by tuple, namespace and zone, not by cgroup. An
existing direct translation can therefore affect ambient traffic sharing
the original tuple. A guard matching only marked direct traffic does not
cover that ambient packet. Dedicated conntrack zones would also require
verified reply demultiplexing and are not the first backend.

The candidate uses **no Byway source NAT**. It must choose the direct
route and source before the socket's first routing decision, including
for ordinary unbound TCP and UDP sockets. An incompatible explicit bind
must fail closed, not be rewritten. Test foreign NAT and matching
ambient/direct tuples independently; if existing ambient state can
interfere, keep direct unavailable rather than requiring users to bind
their apps, reserving ports or addresses, or adding a proxy.

Source review found that removing Byway's own NAT rules does not remove
the shared connection-tracking state. A direct flow can affect whether
an ambient flow with the same tuple is translated, and an ambient NAT
binding can affect a direct reply. Outbound `notrack` alone does not
isolate replies. No wire test established either failure on the user's
setup. `direct` and switching remain unavailable pending an enforceable
isolation boundary or disjoint wire tuples.

## Direct routing

Start with IPv4 direct and an independently verified deny for native
IPv6 from direct groups. Test mapped IPv4 on the wire. The administrator
chooses the uplink and pins its on-link gateway; a source can be inferred
only when there is one eligible address. An absent, changed, or ambiguous
configuration must refuse unavailable direct launches. The host-only
profile keeps ambient routing without installing any direct policy.

For covered traffic from sockets created in a managed group, select the
group's current policy at packet output. The marked direct route must
have a terminal failure path, not ambient fallback. Verify an independent
late packet guard against the expected interface, next hop, and wire
source. Reject an on-link gateway-address case if the route lookup
cannot distinguish it from use of the pinned gateway. The guard must
prevent fallback before the daemon hears about route loss, and must
remain effective if the daemon
exits while direct traffic can still exist. Exact PID placement or route
readback alone is not evidence that packets took the permitted path.

The scope is attributable local IPv4 traffic in the packet classes
verified on the wire. This is not a claim about traffic from outside
brokers or passed sockets, native IPv6 direct egress, general containment,
or a root app after its initial placement.

## Live switch gate

Switch the current policy of an existing verified group; never move its
tasks. Use an independently verified generation boundary between old and
new flows. Do not assume changing a mark evicts old NAT state or that a
reused socket or a `NEW` conntrack state proves a fresh flow.

Verify every privileged batch selection before updating any. Revalidate
each exact group, verify a blocking state, stage and read back the new
policy, then open it. Stop at the first commit-time failure and report
the outcome of each group. Earlier verified successes are not silently
undone. Restore the failed group's prior assignment only if it can be
verified on the same object; otherwise keep it blocked where possible
and report uncertainty. Do not enable switching unless both directions
prove that stale traffic cannot take a forbidden path. Old connections
may stall, fail, or reconnect; no session migration is promised.

## Verification

Extend one reusable disposable smoke run against the normal CLI and
daemon. Use test-owned topology and independent peer evidence for TCP,
connected and unconnected UDP, native IPv6 denial, mapped IPv4, route
loss and wrong next hop, and daemon exit with a live workload. For switch,
observe old and fresh traffic in both directions. Check that unrelated
traffic is unaffected and cleanup only removes verified owned state.
The host-only, default-off, and earlier offline profiles remain separate
regressions. No workstation activation, global conntrack flush, restart
adoption, recursion, or recovery is part of this milestone.
