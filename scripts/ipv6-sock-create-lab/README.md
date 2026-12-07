# Offline IPv6 socket-create fixture

**Decision.** Test an opt-in cgroup-v2 socket-create eBPF hook with a single
off-link IPv6 destination. This is a fixed fixture, not a Byway feature or an
instruction to apply policy to the guest's normal network. It changes no M1/M2
production code, installs nothing, and contacts no real endpoint.

**Rationale and alternatives.** The socket mark must exist before the first
lookup to get the intended source without translation. The earlier routing
lab tested cooperative `SO_MARK`, late OUTPUT marking with a preferred
source, explicit source binding, and NAT66. The first worked; late marking
with a preferred source alone did not. Explicit binding isn't transparent,
NAT66 is a lab comparator only, and connect-only hooks miss unconnected UDP.

**Guarded follow-up.** The original guest run used unconditional OR and
exposed a collision with the exact VPN exception in both IP families. This
revision sets `0x10000` only on a zero `AF_INET6` mark and leaves every
nonzero mark untouched. The lifecycle/coexistence CD requires an offline guest
run. It does not change the guest's VPN rules, disable mapped sockets, or solve conflicts
with later mark writers.

## Build and handoff

For an offline QEMU guest, build the read-only CD using Go, Python 3 and `xorriso`.
The build disables module downloads; seed the build machine's module cache
with the existing `go.mod`/`go.sum` dependencies first if needed.

```sh
sh scripts/ipv6-guest-iso.sh /path/to/ipv6-lifecycle.iso
# If the guest has no wg, explicitly supply a trusted, guest-compatible binary:
sh scripts/ipv6-guest-iso.sh /path/to/ipv6-lifecycle.iso /usr/bin/wg
```

The optional binary (static or compatible with the guest's loader/libc)
is copied to the CD, never fetched or installed system-wide. Supply only an
executable you trust to run as root. The wrapper stages it in its root-owned
fixture directory, mode `0700`. Without that input the fixture uses guest
`wg`. It checks `wg --version`, `ip`, `nft`, and creates/deletes a preflight
kernel WireGuard link **inside the isolated client namespace**. Stop on
preflight failure; do not install packages or change the guest's normal VPN.

Attach the ISO read-only to the disposable guest. Open **BYWAY_WG** in
Files, open its actual mount directory in a terminal, and run
`sudo sh ./run.sh`. `findmnt -t iso9660` shows the path if needed. The
wrapper copies the fixture to a temporary directory, bounds execution, and
optionally emits only the fixture log to the guest serial console, framed by
`BYWAY_IPV6_LIFECYCLE_BEGIN` and `BYWAY_IPV6_LIFECYCLE_END rc=…`.

For manual copying instead:

From the repository root, use Go and Python 3 to build the static Linux/amd64 binaries without
fetching modules, then copy only the six runtime files to the disposable guest:

```sh
fixture=scripts/ipv6-sock-create-lab
bundle=$(mktemp -d /tmp/opencode/byway-ipv6-bundle.XXXXXX)
GO111MODULE=off GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -o "$bundle/loader" "$fixture/loader.go"
GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  sh scripts/fixture-go.sh test -mod=readonly -tags byway_ipv6_lifecycle_fixture -trimpath -c -o "$bundle/m1-fixture" .
cp "$fixture/run.sh" "$fixture/probe.py" "$fixture/wireguard.sh" "$fixture/expiry.py" "$bundle/"
chmod 755 "$bundle"
```

In the authorized disposable Ubuntu 26.04 QEMU/KVM overlay, use an existing
root shell. Place the files in a root-owned directory traversable by UID 65534,
under a traversable parent (e.g. `/tmp`), with the scripts readable and
binaries executable. No network connection is required. Existing guest tools:
Bash, Python 3, iproute2, procps `sysctl`, util-linux (`unshare`, `nsenter`,
`setpriv`), coreutils, and `systemd-detect-virt`. The guest kernel needs IPv6,
veth, policy routing, cgroup v2 with write access, and privileged cgroup eBPF
program and link support, plus M1's IPv4 nftables/conntrack, socket cgroupv2
and socket-owned nft table support, plus kernel WireGuard, `wg` and `nft`.
Do not install dependencies or relax security
settings if checks fail; capture stderr and stop.

```sh
BYWAY_IPV6_LAB=disposable-qemu bash /tmp/byway-ipv6-bundle/run.sh
```

**Boundaries.** Opt-in and QEMU/KVM checks are guardrails, not proof that the
overlay is disposable. The shell opens the outer network-namespace handle,
then verifies a distinct client namespace before setup; the loader also checks
this handle. The synthetic direct/VPN paths, IPv4 sysctls and routes exist
only in client/peer namespaces. Cgroup operations stay within the new
fixture-owned subtree, including process placement and cleanup; no automatic
enrollment. The probe process moves before privilege drop and opens fresh
sockets as UID 65534 with no capabilities. The sibling host-policy and
unmanaged probes run as the same UID. The unmanaged probe has no app or
host placement and inherits the unhooked fixture control group, which also
contains the loader, its test shell and the peer processes. Each loader
invocation owns one unpinned link FD and never detaches a link by cgroup or
program type. The runner waits for close before beginning the next phase.

**Acceptance.** The runner fails on any assertion or command failure.

- TCP, connected UDP and unconnected UDP to `2001:db8:99::1` report the
  direct peer ingress and direct source for marked sockets and the VPN peer
  ingress/source for both controls. No NAT or application mark writes.
- A second off-link IPv6 address, a connected VPN address, and scoped
  link-local address all retain their expected route and peer ingress/source.
  One unconnected UDP socket alternates between the selected and other
  off-link destinations.
- Without M1 in the baseline, native IPv4 TCP/UDP (including `sendto`) use
  the host path with mark zero. Mapped IPv4 probes use that same path with
  an observable socket mark (`0x10000`), since creation only sees `AF_INET6`.
- Both families have an exact inverted `not fwmark 0xca6c/0xffffffff` rule.
  Off-allowlist route lookups check zero, the fixture bit, an unrelated
  mark, the exact exception, and the combination. The candidate itself
  matches only the IPv6 `/128` and `0x10000/0x10000`, not an IPv4 selector
  or a default route. A merged mark still matches that `/128` rule.
- In isolated test variants, an optional synthetic prefix writes a real
  socket mark before the identical guarded instructions read it. These
  variants have no suffix and assert the live `SO_MARK` before first
  lookup, not a shadow value. Other variants start unmarked, run the same
  guard and then replace or OR the real mark in a synthetic suffix. The
  prefix and suffix are instructions in the same fixture program, not
  separate hooks or proof of attachment order on a host. Each variant
  checks TCP, connected UDP and `sendto` with matching peer ingress **and
  source**; the original routing lab's source filter is unchanged.

  | Variant | `AF_INET6` mark | Selected IPv6 `/128` | Other off-link IPv6 / mapped IPv4 |
  | --- | --- | --- | --- |
  | Seed exact exception before guard | `0xca6c` | Direct by host default | Direct by host default |
  | Seed unrelated mark before guard | `0x20` | VPN | VPN |
  | Replace after guard | `0xca6c` | Direct by host default | Direct by host default |
  | Merge after guard | `0x1ca6c` | Direct by candidate rule | VPN (exception missed) |

- While the guard is attached, withdraw the candidate rule and route,
  remove the direct global IPv6 address (keep the main default), and check
  fresh fallback. Restore the address and reinstall the candidate to check
  recovery. Repeat with the direct IPv6 main default removed instead (keep
  the direct address). Finally withdraw/reinstall the candidate alone with
  both prerequisites present. This ordering tests explicit fixture-driven
  eligibility transitions, not automatic detection or kernel invalidation.
  At each stage, fresh app, explicit host-policy and unmanaged probes must
  agree with their expected path/source, including the other off-link,
  connected and scoped link-local destinations.
- A separate app process keeps one native IPv6 TCP, connected UDP and
  unconnected UDP socket across these transitions. `LIFECYCLE held` results
  report the local tuple and the peer's datagram ingress/source, TCP
  **original accept** interface/source on a successful exchange, or an
  error. TCP echo success is not a new ingress measurement or evidence of
  migration. Held outcomes after opening do not substitute for or alter
  the mandatory `LIFECYCLE fresh` assertions.
- Across the lifecycle, real WireGuard and automatic expiry phases, the tagged Go test binary invokes the real
  M1 routing and nft publication/SNAT transaction in the same client
  namespace, using the production socket-cgroup match at the fixture app
  group's depth (2). No daemon enrollment, config watcher or legacy mode
  runs. The same app tests use direct IPv4 for native/mapped TCP and both
  UDP modes, with the direct peer source; the host sibling, unmanaged
  probes, and app IPv4 passthrough destination keep VPN path/source.
  Require nonzero M1 marking and SNAT counters for both protocols. This
  IPv4-only policy does not NAT IPv6.
- After the synthetic matrix, the same M1 publication remains active while
  a separate loader invocation attaches the identical guarded socket-create
  program. Replace the synthetic VPN defaults with real kernel WireGuard in
  both inner families. `WG PROBE` runs TCP, connected UDP and `sendto` in each
  app/host-policy/unmanaged role. The app allowlist hit reports `directp`;
  the marked miss and both controls report `wgpeer`, with their corresponding
  direct or tunnel source. Native and mapped app IPv4 use M1 direct to
  `192.0.2.99`, but tunnel to the M1 passthrough `192.0.2.100`; both control
  roles tunnel to both destinations. `SO_MARK` is asserted independently.
- `WG MARKS` snapshots named nft counters for the exact synthetic outer UDP
  tuples: POSTROUTING on the client observes the exact `0xca6c` skb mark
  and saves it to conntrack. PREROUTING observes the reply direction with that
  ct mark and a zero skb mark before restoring the exact mark. All matching
  packets must agree with the corresponding exact-mark counts, and both
  directions must be nonzero. These are tuple-scoped wg-quick-style
  save/restore rules, not a run of `wg-quick` or a claim about its whole ruleset.
- `WG RECONNECT` deletes the client tunnel and makes the off-allowlist route
  unreachable. Recreate it with a new interface index, ephemeral client
  key and UDP source port, switching from an off-link IPv4 underlay endpoint
  to an off-link IPv6 endpoint. `WG SESSION` and `WG HANDSHAKE` must show
  zero then nonzero latest-handshake timestamps on **both** peers in each
  phase. `WG HELD` requires a connected marked IPv6 UDP socket to exchange
  a different token in each phase, without reopening or changing its local
  tuple. This exercises reuse after route cache invalidation, not UDP delivery
  during downtime or TCP migration. Keys stay in fixture process memory and
  pipes, and no key material appears in the log.
- `WG PASS` follows baseline route restoration. After that loader closes its
  link, the separately labeled `EXPIRY BEGIN` phase attaches the same guard.
  The driver releases the old candidate policy before starting an observer;
  only the observer writes that policy from then on. It polls snapshots at
  100 ms intervals after each reconciliation. It requires the synthetic
  direct address and a usable direct main-table default before publishing
  the marked `/128` rule and route. The driver arms a 4-second kernel address
  `valid_lft`, waits for address-only loss, and restores the address. It then
  arms a 4-second main-default `expires` timer, waits for route-only loss,
  and restores the default. Neither loss is driven by an explicit delete.
  The exact host exception mark and an off-allowlist lookup distinguish
  a usable main default from an expired entry still visible in a route dump.
- After each observer acknowledgement (including initial publication), run
  the same fresh TCP, connected UDP and `sendto` app/host-policy/unmanaged
  matrix as in the manual lifecycle, including M1 and connected/link-local
  controls. The app allowlist hit must alternate direct → host → direct →
  host → direct. M1 counter deltas are required for this phase independently.
  The observer reports snapshot-to-policy time and a conservative interval
  from the start of the last old-state sample to policy application; the
  latter must be at most 2 seconds. It does not measure the exact instant
  of kernel invalidation. On completion or phase failure, the driver stops
  and joins the observer, which removes and verifies its candidate state.
- Require `EXPIRY observer cleaned`, `EXPIRY PASS`, `WG PASS`, and the final
  `BYWAY_IPV6_LIFECYCLE_END rc=0` serial frame. The final checks drain probe
  groups, close the owned BPF link, unpublish M1, and verify zero marks and
  synthetic host routing in the same app group with fresh sockets.

**Risks and limits.** This only exercises a synthetic, known RPDB. The
mark is socket-wide, including mapped IPv4 and out-of-scope traffic. Other
mark users, inverted selectors, preexisting BPF hooks, source exceptions,
and security policy can invalidate the result. Treat incompatible mark
composition as a production opt-out, not a request to rewrite VPN policy.
The WireGuard phase does not test OpenConnect, AmneziaWG, endpoint discovery,
forwarding, real VPN admission, or a real mark collision; the OR negative
remains an injected baseline test.
The guard cannot prevent later merge writers or certify arbitrary hook order.
Privileged load or attachment
failures are surfaced (including verifier output on load failure). There is
no assertion about traffic before the observer acknowledges policy. The
expiry phase uses real kernel timers, not an actual RA, and its split
snapshots do not establish atomicity or production race semantics. It is
not a production controller design. The held observations are limited to
the earlier manual phase and do not promise established flow migration. No assurance of
physical egress, general VPN neutrality, or VPN-only fallback.

**Rollback.** On normal completion, the loader closes its unpinned link
after the probes drain, and fresh probes verify fallback. On shell exit,
if the owned fixture subtree is populated, cleanup writes only its
`cgroup.kill` and polls `cgroup.events` up to 40 times at 50 ms intervals.
It checks `populated=0` again for each group before `rmdir`. The peer and
client namespaces carry their own policy; no policy cleanup is needed in
the guest's normal namespace.

If interrupted or cleanup cannot be verified, **discard the offline overlay
before retrying**. Do not broaden cleanup or detach foreign hooks. An
unpinned link is released only when its FD closes, and detaching does not
clear marks on existing sockets. Cleanup traps do not run on `SIGKILL`;
do not assume that killing the runner also killed the loader or its probes.
