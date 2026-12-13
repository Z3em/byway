# Early socket marking investigation — v1

This is an isolated mechanism test, not a production policy or a change
to the [architecture](ARCHITECTURE.md). The guest lab
provides two simulated uplinks, A and B, and a real WireGuard tunnel over A.
The ambient baseline at `1066c92` passed 80 checks on Ubuntu 26.04 LTS,
kernel `7.0.0-14-generic`.

**Reproduction:** The fixture stays on `dev-policy-routing`, not `dev`.
Read `git show 264e2b4:experiments/policy-routing/README.md` for the
disposable guest instructions. Research checkpoints: `1066c92` baseline,
`1ccee06` fixed policy, `592f7f9` live discovery, `10408f8` lifecycle and
`264e2b4` coexistence. The additional one-off diagnostics described below
are observations, not separate modes in that fixture.

## Why test socket creation?

The [binding experiments](DEVICE-BIND.md) demonstrated that a successful
socket option change in a UDP send hook can miss the current datagram and
interfere with later sends. A mark assigned at creation is already present
when the kernel prepares a datagram. Unlike a device constraint, it can be
an input to a different routing decision for each destination.

In upstream Linux 7.0, the [socket-create context](https://github.com/torvalds/linux/blob/v7.0/net/core/filter.c#L8966-L8982)
permits writing the mark. [`sockcm_init`](https://github.com/torvalds/linux/blob/v7.0/include/net/sock.h#L1920-L1928)
copies it into per-message state. The [IPv4](https://github.com/torvalds/linux/blob/v7.0/net/ipv4/udp.c#L1444-L1455)
and [IPv6](https://github.com/torvalds/linux/blob/v7.0/net/ipv6/udp.c#L1661-L1669)
UDP paths feed that state into routing. This explains the timing hypothesis;
it does not establish source selection or delivery.

## Evidence required

- Compare the marked path with an ordinary client while the VPN stays up.
  Require peer-observed ingress, source and replies, not just a socket mark.
- Test the first unconnected send separately for IPv4, IPv6 and mapped IPv4.
  Alternate off-link, LAN and loopback sends on one dual-stack socket.
- Compare marked and unmarked traffic when a family has no direct selector
  and after withdrawal. A mark can still affect foreign rules even if it
  matches no Byway rule. Success here applies only to the fixture's policy.

## Fixed-uplink results

**Early marking passed the first-datagram and mixed-destination tests
that device binding failed.** Two fresh offline Ubuntu overlays passed
126/126 checks each; the standalone 80-check baseline also passed again.
Both policy runs removed their temporary cgroup. The initial mixed probe
incorrectly created an IPv6-only socket; the verified runs explicitly use
a dual-stack socket and check that all seven replies report one source port.

The fixture's cgroup socket-create hook sets `0xb701` on unmarked Internet
sockets. Separate IPv4 and IPv6 rules match the full mark, consult main
without its default, then look up table 707 with a default via B's known
gateway. Neither route specifies a source address. The system local lookup
remains first. Unmatched traffic continues to the fixture's WireGuard policy.

| Observation | Result per run |
|---|---|
| Off-link TCP, connected UDP and first `sendto` for IPv4, IPv6 and mapped IPv4 | 9/9 marked probes reached B with B's source and replies. All nine outside-cgroup probes stayed unmarked on WireGuard. |
| One unconnected dual-stack socket | All seven sends kept the mark and reached the expected destination via B, the connected LAN on A or B, or loopback. |
| Local and firewall controls | 18 loopback/LAN and two scoped link-local exchanges succeeded. Six denied probes reached the peer's drop rule and timed out. |
| No matching selector | Before installation, all nine marked probes used WireGuard. With one family withdrawn, the remaining family used B and the absent family used WireGuard, including mapped IPv4 treatment. |
| Retained descriptors | Unconnected UDP sockets that had sent via B switched to WireGuard when their family's selectors were withdrawn, before removing B's address. They retained the mark. Restoring IPv6 on B restored its direct path within this same test policy. |

### Limits

This is one fixed lab policy, not a generation switch. The loader stayed
up. No reboot recovery, launcher restart, automatic route tracking, RA
expiry, stale-generation isolation or live A → B → A cutover was tested.
The fixture supplies gateways and explicitly removes selectors; it does not
discover availability. `main suppress_prefixlength 0` accepts **all**
non-default main routes, not just connected networks. More-specific VPN
routes, foreign mark readers/writers and local firewall compatibility need
separate evidence. A peer-side denial does not prove host firewall neutrality.
The hook's nonzero-mark guard was inspected, not exercised with another hook.

## Can an ordinary routing rule select B directly from `main`?

No, not with the two rule forms tested. A separate disposable guest check
used the `1066c92` topology with A preferred and WireGuard active. A root
probe set `SO_MARK=0xb701` on otherwise unbound fresh UDP sockets. For
each family, install one rule at priority 32760, send to the off-link
endpoint, check peer ingress and reply, and remove the rule before the
next case. No Byway-specific route table or classifier was used.

| Marked lookup | Actual IPv4 and IPv6 ingress | `ip route get` with explicit `oif b` |
|---|---|---|
| `fwmark 0xb701 oif b lookup main` | WireGuard | B |
| `fwmark 0xb701 lookup main` | A | B |

`oif` [matches an existing output constraint](https://github.com/torvalds/linux/blob/v7.0/net/core/fib_rules.c#L269-L291);
it does not supply one. A constrained query can help discover B's gateway
but is not evidence that an unbound app will use B. Likewise, suppressing
a [lookup result](https://github.com/torvalds/linux/blob/v7.0/net/ipv4/fib_rules.c#L145-L177)
does not search that table again for a lower-ranked default.

This distinction matters on a shared desktop. If the network manager
already maintains a dedicated, compatible per-interface table, a marked
lookup of that table is a different option. This lab does not assume one
exists or change how the network manager populates its tables.

## Can an IPv6 route monitor see every lifetime change?

No. In a separate guest run, remove B's static IPv6 default and subscribe
to `RTMGRP_IPV6_ROUTE` in the client namespace. Send four ICMPv6 router
advertisements from the same `fe80::1` peer on B, with unchanged preference.
After each advertisement, collect notifications for 550 ms and read the
live main-table default for B.

| Advertised lifetime | Reported remaining seconds | IPv6 route notification |
|---|---|---|
| 30 s | 29 | `RTM_NEWROUTE` |
| 120 s | 119 | none |
| 5 s | 4 | none |
| 0 s | no route | `RTM_DELROUTE` |

This agrees with the [Linux 7.0 RA handler](https://github.com/torvalds/linux/blob/v7.0/net/ipv6/ndisc.c#L1395-L1411):
updating the expiry alone need not announce a replacement. A deadline
copied once can expire too early **or too late**. A route-event listener
must not assume its last lifetime is current. Test expiry, withdrawal and
renewal separately; re-read live state rather than treating events as a
complete log. This observation concerns route notifications, not every
possible source of network-manager events.

## Live route discovery and synchronization

**A one-time copy was insufficient.** Two fresh Ubuntu 26.04 overlays
passed 142/142 `routes` checks each. The 126-check fixed policy and
80-check ambient baseline passed again. The same marked and unmarked
non-root workers stayed alive throughout each route trial.

The only uplink input to discovery was `b`. For each family, the lab
read single-gateway defaults on B from `main`, choosing the lowest metric
on that interface. A remained preferred in `main`; WireGuard remained the
ambient off-link path. The copy in table 707 specified no source address.

| Change on B | Observation |
|---|---|
| Replace the IPv4 gateway, no watcher | The marked lookup retained the old gateway even though `main` had changed. Replies still succeeded because the old gateway remained reachable. |
| Replace IPv4 and IPv6 addresses, no watcher | Fresh sockets used the new source addresses without rewriting the copied routes. This did not correct the stale gateway. |
| Start the watcher, then change gateway and addresses again | Initial reconciliation corrected the stale gateway. A rtnetlink-triggered rescan followed the next change. |
| Replace the static IPv6 default with a real RA from `fe80::1` | The watcher discovered the link-local gateway. Direct traffic worked with the original 15-second lifetime, after extension to 120 seconds and after reduction to 6 seconds. |
| Let the RA expire | IPv6 returned to WireGuard; IPv4 and mapped IPv4 stayed on B. Removing B's IPv4 default then returned all three to WireGuard. |
| Restore the IPv4 default and advertise IPv6 again | Fresh marked traffic used B again. Ordinary controls continued through WireGuard and its checked rules and defaults were unchanged. |

`route get` verified gateway selection. Both IPv4 gateways were on the
same peer interface, so peer counters independently establish the path,
not the gateway identity. TCP and first unconnected UDP probes checked
sources and replies. The test changed addresses within the same prefixes,
not an actual Wi-Fi association or DHCP lease.

**Implication:** when Byway owns a separate table on this topology, some
component must keep it synchronized independently of the launcher. The
prototype uses link, address and route notifications plus an idle rescan
after one second. It copies no lifetime and withdraws a route when the
live default disappears. These checks verify convergence, not zero delay
or safety if the watcher stops. An independent service, network-manager
integration and a system-owned per-interface table are not equivalent;
this experiment does not choose between them. Multiple routers, ties,
device reuse and recovery after interruption remain unverified.

## What survives a route-watcher outage?

A disposable variant of `592f7f9` kept classification running but did
not start the route watcher. In both tests, a peer on B advertised a
six-second IPv6 default and a marked non-root worker opened fresh UDP
sockets. Check the original route in `main` separately from the copy:

- **Static copy:** after the RA default disappeared from `main`, fresh
  traffic still reached B with B's source and got replies. Reconciliation
  removed the obsolete copy and the next exchange used WireGuard.
- **Copied expiry:** install the table-707 default with `expires` set to
  the remaining lifetime, then renew the same router for 120 seconds.
  The copy expired independently. Traffic used WireGuard while the
  original route still had 114 seconds left.

The peer stayed reachable to make the stale lookup observable. This was
a synchronization gap, not a crash of the classification loader. Keeping
an app classified on an unchanged uplink and keeping a changing network
current while its route owner is absent are separate guarantees.

## Lifecycle experiment: publication boundary

Test a single mark in a regular BPF hash map. Initialize the key before
attachment, then replace the existing value with `BPF_EXIST`. Linux
[documents atomic hash entry replacement](https://github.com/torvalds/linux/blob/v7.0/Documentation/bpf/map_hash.rst#L56-L68).
The [ordinary hash update path](https://github.com/torvalds/linux/blob/v7.0/kernel/bpf/hashtab.c#L1212-L1261)
prepares a replacement and inserts it before unlinking the previous entry.
This is not a delete followed by an insert. The tested design assumes a
single writer; `BPF_EXIST` is not compare-and-swap.

The map entry is the publication boundary, not a transaction over both
routing tables. Prepare the replacement first. During publication, sample
new socket marks independently from wire probes. After publication,
verify the selected entry and its routing state before reporting active
policy; report any unfinished retirement separately.

### Results on stable dual-stack links

Two fresh Ubuntu 26.04 overlays each passed 201 lifecycle checks. One
non-root worker remained in the same cgroup through A₁ → B₂ → A₃. The
loader pinned the actual cgroup link and one hash map, then exited. No
loader descriptors were passed to the supervisor. Fresh TCP, connected
UDP and first unconnected UDP exchanges used the selected uplink and
source for IPv4, IPv6 and mapped IPv4. Ordinary controls stayed on
WireGuard and the peer's denial rule still blocked its test port.

Each generation used a distinct full-width mark and separate table, even
on the return to A. A serial sampling thread opened over 14 million UDP
sockets per run across the two changes. It saw only the expected old and
new marks, in order, never a return to the previous value. These samples
check classification, not millions of network exchanges. Wire probes ran
separately. After retirement, retained unconnected UDP sockets used
WireGuard with their original marks, including A₁ sockets first used
after A₃ became active.

| Interruption | Observed state before recovery and outcome |
|---|---|
| Before publication | A₁ still served fresh sockets; B₂ was staged but inactive. A new owner verified A₁ before another switch attempt. |
| After publication, before updating the record | B₂ served fresh sockets despite the stale A₁ record. Recovery verified B₂ and removed the six old routing objects. |
| After removing B₂'s IPv4 direct lookup | A₃ served fresh sockets. Five old objects remained. Old IPv4 and mapped UDP used WireGuard, old IPv6 still used B, and old LAN sends stayed local. Recovery finished retirement. Remove direct lookups before their LAN exceptions. |
| Corrupted ownership record copy | The owner refused publication. The supervisor verified the original kernel state remained unchanged. |

The surviving supervisor held the authority for this isolated run. Checks
covered boot and namespace context, cgroup, link/program/map identities
and relationships, routing inventory and active mark. Teardown verified
empty routing slots and the guest harness confirmed no leftover pins or
test cgroups. No production broker was running. This does **not** prove
recovery after supervisor loss, protection from competing privileged
writers, live cutover to a one-family replacement, or route synchronization
during an outage. Single-family withdrawal was tested separately.

## Coexistence: what must be reserved?

### A mark set before Byway runs

An independent disposable variant of `10408f8` attached two real socket
classifiers to one fresh guest cgroup, in order. The first used the same
nonzero guard as the lab program but assigned `0x1234`. The same non-root
worker opened new sockets in each phase; the full-mask B selectors for
`0xb701` remained installed throughout.

| Classifiers active | Socket mark | Off-link path |
|---|---|---|
| Neither | 0 | WireGuard |
| First only | `0x1234` | WireGuard |
| First, then Byway | `0x1234` | WireGuard |
| Byway only | `0xb701` | B |

All nine TCP, connected UDP and first `sendto` cases per phase passed
mark, peer ingress, source and reply checks. This confirms preservation
**when a nonzero mark is already visible to the hook**. It does not imply
Byway can claim direct selection for those sockets, guarantee which hook
runs first on another system, or prevent subsequent changes.

### Packet marks are a separate observation

Linux [compares only masked bits](https://github.com/torvalds/linux/blob/v7.0/net/core/fib_rules.c#L278-L303)
in a routing mark selector. A full-width Byway match does not require
other rules to do the same. In an nftables route-type output chain,
changing a packet mark can cause a second lookup for
[IPv4](https://github.com/torvalds/linux/blob/v7.0/net/netfilter/nft_chain_route.c#L24-L49)
or [IPv6](https://github.com/torvalds/linux/blob/v7.0/net/netfilter/nft_chain_route.c#L71-L99).
`SO_MARK` alone is not proof of the packet mark, path or firewall verdict.

### Coexistence results

Two fresh Ubuntu 26.04 overlays produced 211/211 expected observations
each in `coexist` mode. **This includes reproducing conflicts.** The
fixture used synthetic policies in empty namespaces, not a desktop audit.
Each comparison included TCP and first unconnected UDP sends for native
IPv4, native IPv6 and mapped IPv4.

| Synthetic condition | Observation |
|---|---|
| Destination-specific VPN rule | With the earlier priority, all six marked probes took WireGuard. With the later priority, all six took B. Ordering alone cannot tell us whether overriding the rule is authorized. |
| More-specific VPN route in `main` | All six marked probes took WireGuard. The same main-table lookup also correctly preserved connected LAN traffic. It is not a LAN-only exception. |
| Output packet-mark writer | All twelve packets tested matched the replacement mark counter. Socket marks and observed delivery were unchanged in this filter chain. Route-type output rerouting was not tested. |
| Guest output denial | All twelve probes were denied before peer ingress. A separate counter for mark zero matched only the six ordinary probes. Thus an unchanged predicate can classify traffic differently. The counter never authorized delivery. |
| Masked reader after B's lookup | `0xb700/0xff00` matched the lab mark `0xb701`. With both selectors active the conflict was hidden. Without the IPv6 selector, marked IPv6 used A. After full withdrawal all marked traffic used A, not WireGuard. Ordinary controls stayed on WireGuard. |

The masked reader affected fresh probes **and** the same three retained
UDP sockets. Removing only the synthetic reader restored WireGuard on
those sockets. The final VPN configuration, main routes and routing rules
matched the initial inventory. A unique mark number and working active
path are therefore insufficient: evaluate masked readers, writers and
verdict dependencies for both families **without** the direct selector
as well. Unknown compatibility must not be reported as verified.

### Regression note: IPv6 expiry

One route-mode regression timed out waiting for withdrawal. A separate
diagnostic observed `expires: 0` in a route dump while the copied lookup
still selected B. The timed-out run did not capture its final dump, so
the precise cause is unconfirmed. Discovery now rejects nonpositive
remaining lifetimes, potentially withdrawing slightly early due to
whole-second reporting. Timeouts now include live state. Three consecutive
142-check runs passed after this change; fixed policy, lifecycle and
baseline also passed (126, 201 and 80 checks respectively).
