# Offline IPv6 routing-evidence fixture

This Linux/amd64, build-tagged fixture reads Linux routing facts and passes
them to the offline v1 planner. The collector does not install intents. A
separately opted-in kernel test stages and withdraws an admitted plan in a
second disposable namespace. Neither test configures Byway, attaches a
hook, creates a WireGuard device, or sends test traffic. This is not a
trusted production evidence producer or a runtime activation path.

## Baseline and extended run

The preceding read-only CD suite passed in the offline Ubuntu QEMU guest
(`BYWAY_IPV6_EVIDENCE_END rc=0`). All 22 replay subtests and the five
live-kernel cases passed. The positive case produced one `/128` route
intent via the scoped link-local gateway and one exact-mark local-output
rule intent; a second read confirmed neither candidate entry existed.
The live negative cases covered IPv4 table occupancy introduced after
the initial capture, a compound policy selector, an IPv6 throw route,
and a deprecated address. The replay cases also covered interrupted,
truncated, unknown, and ambiguous expiry evidence.

The extended CD keeps those cases and adds five watch refusal/recovery
cases to the same automatic run. These exercise a real IPv6 address
preference change, default deletion, IPv6 RPDB rule deletion, and default
delete/re-add between dumps, plus **injected** `ENOBUFS` at the watch read
boundary (not an induced kernel overflow). Each rejects with a zero
snapshot and zero intents. The test restores the fixture, checks the
original scoped gateway/device/source with a kernel route lookup (no
packets sent), compares restored routing facts ignoring countdown and
route ordering, and admits only from a new stable watch/capture. The
extended CD passed in the offline Ubuntu QEMU guest with 22/22 replay,
10/10 kernel, and 5/5 watch subtests (included in the kernel count);
the serial frame ended with `BYWAY_IPV6_EVIDENCE_END rc=0`.

## Run

Build from the checkout with Go dependencies cached, Python 3 and `xorriso`:

```sh
sh scripts/ipv6-evidence-guest-iso.sh /absolute/path/byway-evidence.iso
```

Attach the `BYWAY_EVIDENCE` ISO as a read-only CD in a **disposable offline
QEMU/KVM guest** (no virtual NIC). From the guest's normal user account,
assuming the CD is `/dev/sr0` and `/mnt` is an available mount point:

```sh
sudo mount -t iso9660 -o ro,nosuid,nodev,exec /dev/sr0 /mnt
sudo sh /mnt/run.sh
sudo umount /mnt
```

The guest needs `ip`, `unshare`, `timeout`, `findmnt`, `systemd-detect-virt`,
IPv6, and kernel dummy-link support; there are no package installs or
explicit module operations. The entry point requires a read-only ISO mount,
QEMU/KVM, and a non-root sudo caller. It pins the outer namespace on FD 3 and
starts separate bounded runs inside `unshare --net`. Each kernel test
checks its own explicit opt-in, a different namespace and a single down
loopback before fixture setup. Only
temporary fixture links, addresses, routes and rules are written in that
namespace. Once its process exits, those objects go away. A passing run
prints both:

```text
BYWAY_IPV6_EVIDENCE_ASSERTIONS replay=22/22 kernel=10/10 watch=5/5 rollback=5/5
BYWAY_IPV6_EVIDENCE_END rc=0
```

Counts are passing leaf subtests (watch is a subset of kernel), not
individual Go assertion statements; a count mismatch fails the run.
If `/dev/ttyS0` is present the synthetic test log and counts are also framed
by `BYWAY_IPV6_EVIDENCE_BEGIN` and the end tag on serial. Discard the guest
overlay if interrupted.

Replay tests need no namespace privileges. An explicitly authorized
unprivileged Linux host can also run the kernel tests **in a new user and
network namespace**, not in its current routing namespace:

```sh
GOPROXY=off GOTOOLCHAIN=local sh scripts/fixture-go.sh test -mod=readonly -tags byway_ipv6_evidence_fixture -c -o /tmp/opencode/byway-evidence.test .
(
    exec 3</proc/self/ns/net
    BYWAY_EVIDENCE_NAMESPACE=disposable timeout --kill-after=4s 40s unshare -Urn -- \
        /tmp/opencode/byway-evidence.test -test.v -test.timeout=30s -test.run '^TestIPv6Evidence(Replay|Kernel)'
)
(
    exec 3</proc/self/ns/net
    BYWAY_EVIDENCE_ROLLBACK_NAMESPACE=disposable timeout --kill-after=4s 40s unshare -Urn -- \
        /tmp/opencode/byway-evidence.test -test.v -test.timeout=30s -test.run '^TestIPv6EvidenceRollback$'
)
```

## What is and is not evidence

- The collector sends only unicast `RTM_GET*` requests: links (selected link's
  administrative and carrier state), IPv6 addresses (selected link), all
  IPv6 FIB routes, IPv4 route table occupancy, and both families' rules.
  Known link metadata envelopes (including protocol settings and driver
  link information) are not interpreted as topology, sysctl or security
  evidence. Other links and addresses are outside the projection; their FIB
  entries still participate in the all-tables IPv6 route check.
- Each dump must terminate successfully within a budget. Structural
  truncation, packet receive errors, interruption, filtered/lossy transport,
  inconsistent envelopes, and unknown or duplicate relevant attributes
  cause parser/collector refusal with a zero snapshot. Rule normalization
  covers table lookups with no selector, a mark selector, or an inverted exact
  mark selector; disabled suppressors and the origin/permanent metadata do
  not affect matching. The only active suppression shape supported is
  prefix length zero (the planner additionally requires main). IPv6 route
  origin, metric, medium preference and the precise kernel local
  `ff00::/8` multicast artifact are classified explicitly: metrics never
  choose between competing routes; the multicast prefix cannot match an
  admitted destination or gateway. Source-specific routes, ECMP, nexthop
  objects, throw routes and other unmodeled extensions are refused.
- The observation time is the **first** dump request start. Finite deadlines
  are anchored at the corresponding request start, subtracting a full
  reported unit (address seconds; IPv6 cacheinfo's 10 ms ticks on amd64).
  Linux's `rt6_fill_node`/`rtnl_put_cacheinfo` encoding of zero route ticks
  is ambiguous: an expiring route can round to zero, the same value as for
  a permanent route. Zero is treated as due; a permanent default or proof
  may therefore get an ordinary planner refusal. The positive fixture has
  finite lifetimes for both its default and explicit link-scope proof.
  No timestamps are regenerated during replay.
- Each capture opens a new nonblocking rtnetlink multicast watch before the
  first dump: links, IPv6 addresses, and IPv4/IPv6 routes and rules. After
  the last dump and decode, only an empty watch read (`EAGAIN`) allows
  the parser result through. A single queued datagram vetoes the capture
  even for unrelated objects in those groups. Malformed/truncated or
  unexpected datagrams, receive errors (including `ENOBUFS`), and
  subscription errors also veto it. Notification payloads do not supply
  routing facts. The attempt closes its watch without draining later
  messages or reusing an earlier snapshot.
- The new kernel cases issue each mutation after a named dump completed,
  await watch readability with a bounded poll without consuming the
  event, and resume the remaining dumps. They only demonstrate rejection
  and recovery under those synchronized test conditions. **No atomic
  coherence claim:** dump replies and multicast are on different
  sockets; an empty watch read is not an ordering barrier. An event may
  arrive after that check, including in the observation-to-use window.
  Silence also does not prove complete coverage of all state changes,
  such as time-based lifetime changes. There is no production
  notification/loss recovery or topology incarnation discovery. The
  post-plan check for absent candidate entries is not a coherence
  protocol; no candidate entries are installed by the collector/watch run.
- Linux reads leave standalone topology, namespace/link incarnation tokens,
  exact-profile placement, M1 absence, clean ownership, reservations and
  mark-path proof unknown. In the positive lab setup the test alone supplies
  synthetic identity tokens, the one dummy link's standalone status, profile
  placement/no legacy M1, clean test ownership, zero M1 mask, external
  reservation `0xca6c`, and known empty mark effects/no mark writers. These
  are fixture-owned assertions, not a Linux inventory. Planner-refusal cases
  vary the same synthetic snapshot or topology; they do not supply a fallback
  for unknown facts from some other environment.
- Kernel cases corroborate the scoped gateway, finite route/address
  lifetimes, local and host-policy mark rules in both families, a real
  IPv4 extended-table collision, deprecated address, compound `iif` +
  `uidrange` selector and IPv6 throw route. Wire replay exercises unknown,
  duplicate and malformed attributes, interrupted/truncated/filtered
  responses, unsupported rule control flow and route forms, tentative
  addresses, route expiry and changed/stale evidence. Parser refusals are
  distinct from ordinary planner refusals; neither yields a plan.

## Exact staging and rollback

All five rollback cases passed in the offline Ubuntu QEMU guest. The
same serial run passed the 22 replay and ten read-only kernel checks,
including five watch cases, and ended with `BYWAY_IPV6_EVIDENCE_END rc=0`.

The separate write test consumes a freshly admitted plan. It sends exclusive
rtnetlink creates, route first: a unicast IPv6 `/128` with the admitted
scoped gateway, `onlink`, device and preferred source, then a lookup rule
with the exact destination, all 32 mark bits, `iif lo`, planned priority,
and table. Each create needs positive ACK and whole-record readback; the
test compares the header and complete attribute map, including a small,
explicit set of kernel dump metadata encodings. It does not use the
admission decoder's normalized route/rule projection for ownership. It
checks reservation collisions across both families and checks again before
rollback; a missing, different, or duplicate expected object is not owned.

No-packet kernel lookups check the marked local hit and the unmarked,
different-destination, combined-mark and non-loopback ingress misses.
The host-policy fixture for the combined mark has no successful lookup in
the inverted-mark rule's table; this is not a claim about production merge
behavior. Rollback removes the rule, verifies it is gone and the route still
exists, checks the formerly marked hit now falls back, then removes the
route. The read-only snapshot comparison allows lifetime countdown.

The other cases stage a real route and inject a stop before sending the
rule; refuse a foreign IPv4 table occupant or foreign IPv6 priority
while preserving the seeded object; and simulate a lost rule ACK by
withholding an actual positive ACK from the ownership logic. In the last
case the matching kernel rule and route remain untouched until namespace
teardown. This is not a real interrupted ACK event. Ownership depends on
the positive ACK, full readback and this fixture's controlled single-writer
epoch, not on tuple equality, protocol origin, or an atomic compare/delete
primitive. No ownership recovery or protection against general writer
races is implied.
