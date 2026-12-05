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

## Build and handoff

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
only in client/peer namespaces. The sole writes to the guest cgroup hierarchy
are to new fixture-owned groups and their `cgroup.procs`; no automatic
enrollment. The probe process moves before privilege drop and opens fresh
sockets as UID 65534 with no capabilities. The sibling host-policy and
unmanaged probes run as the same UID. The unmanaged probe has no app or
host placement and inherits the unhooked fixture control group, which also
contains the loader, its test shell and the peer processes. The loader owns one unpinned
link FD and never detaches a link by cgroup or program type.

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
  Route lookups check zero, the fixture bit, the exact exception, and their
  combination. The combination is **not** neutral: it misses the exception
  and goes via VPN. The candidate itself matches only the IPv6 `/128` and
  `0x10000/0x10000`, not an IPv4 selector or a default route.
- Remove the candidate rule, route and direct IPv6 address while attached.
  Fresh marked probes then follow host policy. Verify fixture groups are
  drained, close the owned link, re-enter the same app cgroup with fresh
  sockets, and verify zero marks and host routing.

**Risks and limits.** This only exercises a synthetic, known RPDB. The
mark is socket-wide, including mapped IPv4 and out-of-scope traffic. Other
mark users, inverted selectors, preexisting BPF hooks, source exceptions,
and security policy can invalidate the result. Privileged load or attachment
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
