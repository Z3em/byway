# Offline IPv6 socket-create fixture

**Decision.** Test an opt-in cgroup-v2 socket-create eBPF hook with a single
off-link IPv6 destination. This is a fixed fixture, not a Byway feature or an
instruction to apply policy to the guest's normal network. It changes no M1/M2
code, installs nothing, and contacts no real endpoint.

**Rationale and alternatives.** The socket mark must exist before the first
lookup to get the intended source without translation. The earlier routing
lab tested cooperative `SO_MARK`, late OUTPUT marking with a preferred
source, explicit source binding, and NAT66. The first worked; late marking
with a preferred source alone did not. Explicit binding isn't transparent,
NAT66 is a lab comparator only, and connect-only hooks miss unconnected UDP.

**Guarded follow-up.** The original guest run used unconditional OR and
exposed a collision with the exact VPN exception in both IP families. This
revision sets `0x10000` only on a zero `AF_INET6` mark and leaves every
nonzero mark untouched. The revised fixture still needs an offline guest
run. It does not change VPN rules, disable mapped sockets, or solve conflicts
with later mark writers.

## Build and handoff

For an offline QEMU guest, build the read-only CD using Go and `xorriso`:

```sh
sh scripts/ipv6-guest-iso.sh /path/to/ipv6-guard.iso
```

Attach the ISO read-only to the disposable guest. Open **IPV6_GUARD** in
Files, open its actual mount directory in a terminal, and run
`sudo sh ./run.sh`. `findmnt -t iso9660` shows the path if needed. The
wrapper copies the fixture to a temporary directory, bounds execution, and
optionally emits only the fixture log to the guest serial console.

For manual copying instead:

From the repository root, build a static Linux/amd64 loader without fetching
modules, then copy only the three runtime files to the disposable guest:

```sh
fixture=scripts/ipv6-sock-create-lab
bundle=$(mktemp -d /tmp/opencode/byway-ipv6-bundle.XXXXXX)
GO111MODULE=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -o "$bundle/loader" "$fixture/loader.go"
cp "$fixture/run.sh" "$fixture/probe.py" "$bundle/"
chmod 755 "$bundle"
```

In the authorized disposable Ubuntu 26.04 QEMU/KVM overlay, use an existing
root shell. Place the three files in a directory traversable by UID 65534,
under a traversable parent (e.g. `/tmp`), with the scripts readable and
loader executable. No network connection is required. Existing guest tools:
Bash, Python 3, iproute2, procps `sysctl`, util-linux (`unshare`, `nsenter`,
`setpriv`), coreutils, and `systemd-detect-virt`. The guest kernel needs IPv6,
veth, policy routing, cgroup v2 with write access, and privileged cgroup eBPF
program and link support. Do not install dependencies or relax security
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
- Native IPv4 TCP/UDP (including `sendto`) use the host path with mark zero.
  Mapped IPv4 probes use that same path with an observable socket mark
  (`0x10000`), since creation only sees `AF_INET6`.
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

- Remove the candidate rule, route and direct IPv6 address while attached.
  Fresh marked and unmarked probes then follow host policy. Verify fixture groups are
  drained, close the owned link, re-enter the same app cgroup with fresh
  sockets, and verify zero marks and host routing.

**Risks and limits.** This only exercises a synthetic, known RPDB. The
mark is socket-wide, including mapped IPv4 and out-of-scope traffic. Other
mark users, inverted selectors, preexisting BPF hooks, source exceptions,
and security policy can invalidate the result. Treat incompatible mark
composition as a production opt-out, not a request to rewrite VPN policy.
The guard cannot prevent later merge writers or certify arbitrary hook order.
Privileged load or attachment
failures are surfaced (including verifier output on load failure). There is
no monitoring of real route/address expiry, RA polling, rearming, or test
of migration for established flows; withdrawal is manual. No assurance of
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
