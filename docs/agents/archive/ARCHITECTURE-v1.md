# Byway architecture — v1

**Archived draft from `07e4f5b`.** See the [current architecture](../ARCHITECTURE.md).
The [handoff](../HANDOFF.md) records the historical evidence
and starting assumptions. The inherited code and README describe a different
implementation.

Byway overrides the system's default network interface selection for specific
Linux desktop apps without changing the default for other apps. A full-tunnel
VPN is the primary test case, not a prerequisite.

## Responsibilities and authority

The design separates **permission to launch an app** from **permission to
change its network policy**. These are logical roles, not a commitment to a
particular number of daemons.

| Role | Owns | Must not do |
|---|---|---|
| User CLI | App name, literal arguments, foreground interaction or explicit detach | Choose an arbitrary privileged executable, network interface or routing rule |
| Launch broker | Caller authentication, configured app lookup, child placement and release | Change policy on a user's request or tear it down on exit |
| Administrator-controlled policy owner | Interface selection, readiness checks, policy changes, verification and cleanup of owned state | Adopt objects by name or modify foreign network policy |
| Kernel | Classify new eligible sockets and apply routing policy independently of the launcher | Depend on a per-connection response from the launcher |
| System network services | Association, DHCP, IPv6 router advertisements, addresses, gateways and DNS | Require duplicate network configuration in Byway |

The administrator maps an authorized user and app name to a trusted program
and a policy. `host` means the existing system policy, including any VPN.
`direct` references a profile whose only network setting is the physical
interface name. Changing that selection affects **all running apps using
that policy**, not just the next launch.

## Launch contract

1. The user runs `byway APP [ARG ...]` without sudo. The broker authenticates
   the caller and resolves the configured entry. Arguments are data, not a
   shell command or a replacement for the configured program.
2. For `direct`, verify the active policy and determine the effective address
   families. `host` needs no direct policy and must not enter the direct group.
3. Keep the new child from executing the app until placement is verified.
   Report the effective policy before release, separately from application
   output. Execute as the authorized non-root user.
4. Preserve foreground stdin, stdout, stderr and exit status. Detach only
   when explicitly requested. A failed launch is an error, never a request
   to retry under `host`.

The unit of enrollment is the explicitly launched child and descendants
that remain in its group. Byway does not scan for processes or adopt an
existing instance. A browser handing work to another instance, a separate
resolver, and sockets inherited or received from elsewhere retain their
own networking behavior. This is not an application sandbox.

## Effective direct policy

Evaluate IPv4 and IPv6 independently for the selected interface. A usable
family needs a valid route and usable source selection, not merely an
interface in the up state. An IPv6 link-local gateway is valid; a link-local
source alone does not establish Internet reachability. Allow temporary IPv6
addresses. IPv4-mapped traffic must follow IPv4 policy even on an IPv6 socket.

| Verified state | New direct launch or replacement |
|---|---|
| Both families usable | Report both direct |
| One usable, other positively unavailable | Report one direct and the other ambient only if ambient treatment is unchanged |
| Neither usable | Refuse |
| Unknown, conflicting, or unable to establish ambient compatibility | Refuse |

The override targets eligible off-link traffic. Local, connected LAN and
scoped link-local destinations keep their ordinary treatment. Refuse ambiguous
overlaps. Leave existing firewall verdicts authoritative, including denials.
Do not flush rules or connection state, require an exclusive uplink or spare
address, or add Byway NAT or `notrack`.

**Admission is strict; routing is best effort.** A verified policy is not
proof that a packet reached the wire. If the path later disappears, traffic
may fail or follow ambient policy. This is not leak prevention.

## Lifecycle

### Same interface, different network

The interface name expresses the administrator's intent, not a particular
SSID or gateway. Follow current valid routes and source addresses without
reconfiguration. Re-evaluate family availability as addresses and routes
change or expire. Never keep using a copied default after its original
route expires. Existing connections may break when their source disappears.

### Launcher stop and restart

Stopping the launcher ends its ability to admit apps, not the policy.
Surviving managed apps must be able to open fresh direct sockets during
the outage and after restart on the same valid policy. Restart does not
reattach foreground streams or recover exit status. If the active state
cannot be verified, refuse new direct admissions rather than rebuilding
over unknown objects.

### Administrator changes the interface

Keep the launcher and apps running. The boundary is **socket creation**,
not the next packet, HTTP request or browser tab.

1. **Prepare** the complete replacement while the current policy remains
   selected. Verify its effective families and compatibility.
2. **Publish** one selection for new sockets. A concurrent socket may see
   the old or the new selection, never a partially installed combination.
3. **Retire** the old direct selectors without adding reject rules. Old
   sockets need not survive. Residual traffic may take the ambient route,
   even over the new physical link, but must not match the new Byway
   selector solely because it retains the old mark.
4. **Verify and report** the actual active selection and cleanup result.

| Observation | Report |
|---|---|
| Preparation failed; old selection verified | Switch failed; old interface remains active |
| Replacement verified; retirement complete | Success, new interface and effective families |
| Replacement verified; retirement incomplete | New policy active for fresh sockets; cleanup incomplete |
| Active selection cannot be verified | State uncertain; do not claim success or rollback |

Publication is the single cutover point. It does not make all kernel
operations atomic. In particular, a cleanup failure is not evidence that
the old policy is active again.

## Candidate implementation — requires evidence

The [device binding investigation](../DEVICE-BIND.md) ruled out the tested
binding strategies as complete backends. Blanket binding broke loopback;
destination-aware binding missed the first unconnected UDP datagram and
affected later local sends. Test the mark-based candidate below next,
including the first `sendto` and alternating remote and local destinations
on one socket. It is not yet a backend decision.

```text
configured direct child → policy cgroup → socket-create hook
                                                ↑       │
admin policy owner → active generation ─────────┘       ↓
                                                marked socket
                                                        ↓
                                            IPv4 or IPv6 lookup
```

Test a cgroup v2 socket-create eBPF hook that outlives the broker. Classify
early enough for the initial route **and source address** selection. Late
packet marking alone previously changed egress without fixing the source.
Preserve existing nonzero marks. Socket creation may precede knowledge of
the destination, so the hook alone cannot decide local exceptions or
distinguish every mapped connection.

The candidate gives each policy generation a fresh administrator-reserved
mark, prepares both families' routing decisions, then publishes one active
generation to the classifier. Do not reuse issued marks within a boot in
this experiment. An empty cgroup does not prove that old sockets or delayed
packets are gone.

**A missed Byway lookup does not prove ambient behavior.** Foreign routing
rules, mark writers or firewall rules may treat a marked packet differently.
Compare against ordinary traffic for missing families, local destinations
and retired marks. If compatibility cannot be established, reject the
candidate for that environment rather than weakening the foreign policy.

### Decisions still open

| Question | Evidence or decision needed |
|---|---|
| Can the kernel track the selected uplink without a resident owner? | Demonstrate renewal, roaming and route expiry with the launcher down; otherwise evaluate a small independent route monitor. |
| How is one generation published? | Specify the kernel primitive, concurrent launch verification and recovery across interruption before or after publication. |
| How are privileged resources protected? | Define broker authentication, privilege separation, cgroup and hook ownership, and the administrator-only update path. |
| How are marks and routing resources reserved and recovered? | Define reservation, exhaustion, boot identity, ownership evidence and safe cleanup after partial changes. A matching name is insufficient. |

## Acceptance before desktop trials

Use focused unit tests for authorization, literal arguments, child release,
foreground behavior, readiness decisions and failure reporting. Use **one
reusable isolated wire test of the normal binary** for the networking claims:

- Provide two uplinks and a distinct ambient tunnel. Observe actual source,
  egress and replies for native IPv4, native IPv6 and mapped IPv4 over TCP
  and UDP. Route queries alone are insufficient.
- Compare ordinary and `host` traffic, local destinations, one-family
  operation and foreign drops against the baseline. Keep the VPN up.
- Keep one app alive. Open fresh sockets before, during and after a launcher
  restart. Change the same interface's network and expire an IPv6 route;
  check that stale gateways disappear and valid service resumes.
- With the launcher running, switch A → B → A. Exercise concurrent socket
  creation, retained old marks, failed preparation, incomplete retirement
  and uncertain ownership. Compare reported state with observed behavior.

These are planned checks, not results. The experiment, migration and desktop
activation are separate approvals. Do not adopt or flush historical state.
