# Explicit dual-stack placement — v3 design draft (offline only)

Supersedes [v2](dualstack-explicit-v2.md) on the explicit-placement track.
The [historical v2 guest phases](dualstack-guest-fixture.md) still require
both families ready. No runtime mode is activated or approved.
For the newer launch and named-policy direction, see
[explicit policy launch v4](explicit-policy-launch-v4.md). The v3 routing
contract and offline evidence below remain distinct from that launch design.

## Admission and recovery

The fixed launcher verifies protected direct placement with the same PID
through credential drop and before the first socket. The direct group is
the IPv4 M1 socket-cgroup selector and IPv6 socket-create attachment target.
The separate host sibling follows the full pre-existing policy; “host”
does not mean forced `main`, or necessarily a VPN.

| Family state | Meaning |
|---|---|
| Direct-ready | Fresh positive topology and verified owned publication |
| Trusted-disabled | Complete observation shows an ordinary missing prerequisite and verifies withdrawal of the family's direct policy |
| Unverified/fault | Missing or ambiguous evidence, collision, ownership or operation uncertainty |

With protected placement and trustworthy shared authority, admit any pair
of ready/disabled states, even disabled/disabled. The PID belongs to the
real direct group, not an unplaced task or a task in the host sibling. A
missing preferred source or default is not an error by itself; neither that
absence nor successful placement proves the disabled policy is withdrawn.
Do not keep a disabled family's marking active unnecessarily.

Recheck and re-enable on ordinary restoration only within a continuously
trusted scope, with fresh topology, identity and age checks, exclusive
creation and verified readback; never use a cached installation plan. Do
not move the existing PID. A gap, lost shared trust, bad placement, foreign
collision, ambiguous ACK/readback or teardown closes admission. Stop
stimulus, contain known owned effects (potentially both families), preserve
foreign state and make no fallback claim. Clean topology alone cannot
reopen a faulted scope.

## Offline demonstration

On the same read-only CD, append fixed partial-entry and roaming phases
to the historical v2 UDP regression. Remove the synthetic IPv4 uplink
default or the synthetic IPv6 uplink source, independently of the
unchanged synthetic host path. In the fixed isolated namespace the driver
is the sole topology writer. It takes fresh bounded observations at each
transition, not a production route-event feed. It uses actual M1 for IPv4
and the v2 guarded exact route/rule and unpinned BPF holder for IPv6.
New native IPv4, mapped IPv4 and native IPv6 sockets exercise each state.

Detach does not remove `B` from an existing socket, and reattachment does
not set `B` retroactively. A reinstated exact rule may match a residual
`B` before hook publication. The fixture pauses sender commands during
policy operations; it does not claim atomic enforcement over arbitrary
running applications. M1 acts at IPv4 packet time and can affect older
mapped sockets with or without `B`. A cached path or an observed socket
mark is not evidence that an established socket migrated. Retained sockets
in this increment are checked for marks only, not for egress after a change.

Close admission and drain fixture jobs before final policy cleanup.
Use M1 stop's unpublish-before-delete order: a failed unpublish can leave
owned routing and does not prove fallback. For IPv6, request holder detach
independently of verified exact rule withdrawal; verify rule absence
before route deletion. Do not retry or delete ambiguous state. Remove only
empty owned groups; on uncertainty discard the offline overlay.

No production collector, RA/event controller, launch authorization,
payload changes, TCP, NAT66, public VPN experiments, persistent guest
changes, Steam/Proton, or changes to M1, legacy or the v1 IPv6 planner.
The prior v2 mark-layout and coexistence warnings still apply. A
production proposal would need separate evidence and authorization.
