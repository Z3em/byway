# Offline IPv6 routing-evidence fixture

This Linux/amd64, build-tagged fixture reads Linux routing facts and passes
them to the offline v1 planner. It does not configure Byway, attach a hook,
install the returned intents, create a WireGuard device, probe a destination
or send test traffic. It is not a trusted production evidence producer.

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

Build from the checkout with Go dependencies cached and `xorriso` present:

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
starts a bounded run inside `unshare --net`. The kernel test checks for a
different namespace and a single down loopback before fixture setup. Only
temporary fixture links, addresses, routes and rules are written in that
namespace. Once its process exits, those objects go away. A passing run
prints both:

```text
BYWAY_IPV6_EVIDENCE_ASSERTIONS replay=22/22 kernel=10/10 watch=5/5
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
GOPROXY=off GOTOOLCHAIN=local go test -mod=readonly -tags byway_ipv6_evidence_fixture -c -o /tmp/opencode/byway-evidence.test .
(
    exec 3</proc/self/ns/net
    BYWAY_EVIDENCE_NAMESPACE=disposable timeout --kill-after=4s 40s unshare -Urn -- \
        /tmp/opencode/byway-evidence.test -test.v -test.timeout=30s -test.run '^TestIPv6Evidence'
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
  protocol; no candidate entries are installed.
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
