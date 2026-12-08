# Explicit policy launch — v6 proposed production lifecycle

**Status: proposed for design review only.** This draft authorizes neither
implementation nor activation. [v5](explicit-policy-launch-v5.md) remains the
verified offline baseline: the [guest fixture](explicit-launch-guest-fixture.md)
records a seven-phase pass of the final artifact, not workstation proof.

## Default off and authority

With explicit launch disabled or absent, do not bind an admission socket,
start a launcher worker, or allocate any launch-owned resources. Ordinary
launch, ambient descendant inheritance, legacy enrollment and the existing
[M1 lifecycle](m1-v1.md) are unchanged. No legacy watcher wiring. M1 retains
ownership of its own state; do not share, adopt, or migrate conflicting
active policy. A production startup that cannot establish exclusive ownership
and compatible policy must refuse activation without disturbing existing
state.

An administrator configures a protected, startup-only grant binding one
nonroot UID and one opaque target ID to one fixed native image, one fixed
unprivileged exec context, and one policy (`host` or `direct`). No runtime
editing or caller-supplied policy, PID, path, argv, environment, cwd, or
descriptors. The daemon must verify and execute the same pinned image object
and establish that its contents cannot change over the grant's lifetime.
An open descriptor protects object identity, not contents. The fixed context
includes permanent UID/GID and group drop, no retained capabilities or new
privileges, fixed argv/environment/cwd/stdio, and no privileged descriptors
in the payload.

Use a protected filesystem Unix socket with one bounded, versioned request
per connection. Use kernel peer credentials to authorize the account and
kernel-backed exact handles for peer liveness and child operations. Reject
invalid, oversized or truncated requests and ancillary data; close any
received descriptors. If exact identity or liveness cannot be checked, deny
without numeric-PID fallback. This authenticates an account, not an
application, the person at the keyboard, or the writer on a delegated
connection. It does not prevent delegation or relay.

## Prerequisite: continuous pending-child protection

**Keep the listener unwired.** Before any integration proposal, review and
prove offline that the daemon's exact pending child, gate, image and execution
context cannot be made caller-controlled at any point through credential
transition and until release or refusal, without setting or relying on a
particular machine-wide `fs.suid_dumpable` value. The fixture used
`fs.suid_dumpable=0` in a disposable guest. Holding the same descriptor or
checking a protection setting before and after the drop does not rule out an
exposure between those checks. Account interference that causes failure must
not produce an unauthorized release. A portable mechanism and its supported
kernel envelope remain open; this draft selects neither. SELinux is not a
deployment dependency or a supported-profile requirement for this design.

## Backend and launch lifecycle

One backend controller owns observation, publication, readback, invalidation,
stop, and the final permit decision. A separate bounded listener may handle
connections in parallel, but slow clients, request pressure, pending
children, and reply writes cannot delay observation or invalidation. The
listener cannot publish policy or authorize release independently. These are
proposed ownership requirements, not changes to the
[v3 backend contract](dualstack-explicit-v3.md) or M1.

The daemon alone spawns and tracks the exact child behind a private,
fail-closed pre-exec gate. Verify its placement and fixed dropped context
before release; never move the requester, its parent, or a supplied task.
`direct` requires fresh, verified readiness for **both** families; unknown,
stale, invalidated, or single-family readiness refuses release. `host`
requires verified placement outside the direct policy's effects and follows
existing system routing, not necessarily a VPN or table `main`. A nested
`host` launch leaves its `direct` parent unchanged.

Bound admission-to-release by a monotonic deadline and bound the child's gate
wait independently. At the final permit decision, check exact peer liveness,
request cancellation, stop, deadline, placement, and applicable policy state.
Observed disconnect, peer exit, readiness loss, stop or expiry before commit
means refusal and exact-child reap; gate closure without a permit (including
daemon death) cannot release the child. No refused request executes or falls
back to ordinary launch. A late permit cannot bypass expiry. Release is the
commit boundary, not evidence of exec or egress. This boundary cannot be made
atomic with external routing changes or peer exit; cancellation observed
after commit does not undo release. A lost reply is indeterminate: do not
blindly retry.

## Review and evidence gates

The offline prerequisite above precedes even disabled integration. After
separate implementation approval, a disabled-only integration is an option,
not authority to wire or enable a listener. Neither reusing active conflicting
policy nor attaching launch to the legacy watcher is an acceptable shortcut.

Require independent readback and deterministic offline evidence before
requesting any live authorization:

- Prove default-off noninterference: no socket or launch resources, no
  policy changes, and unchanged ordinary launch, legacy behavior, and M1.
- Verify startup-only grant and image immutability, exact handles, fixed
  unprivileged context, continuous protection through the credential
  transition, and exact placement before the first eligible socket.
- Verify no exec and no fallback for unauthorized accounts/IDs, malformed
  requests, unavailable exact handles, image or context verification failure,
  unsafe placement, and stale or missing readiness. Show that listener
  saturation does not delay observation or invalidation.
- Exercise both sides of the permit boundary under timeout, disconnect,
  peer exit, invalidation, stop, and daemon death. Separate refusal, release,
  actual exec, and independently observed egress; test lost replies as
  indeterminate and expiry despite a late permit.
- Verify same-target ordinary launch, both policy choices, descendant
  inheritance, and nested `direct` to `host` with the parent unchanged.
  Independently check first TCP and UDP egress for native IPv4, mapped IPv4
  and native IPv6. Read back owned-only cleanup and foreign-state
  preservation after orderly stop and runtime fault; test ambiguous
  ownership without adoption or deletion.

### Separately authorized canary (outline only)

No workstation inspection or run is approved here. After offline proof and
separate review, request approval for one short-lived campaign using one
fixed native probe and one approved policy grant, compared with an ordinary
launch of the same image and exec context under the same approved baseline.
The ordinary account makes the request without sudo; no sudo grant or
machine-wide setting change is part of the canary. A comparison for a
different grant is not implied by that approval.

The approval must name the host, operator and approving authority; time
window, maximum duration, and invocation limit; nonroot UID, target ID,
image identity/digest and immutability evidence; fixed execution context and
policy choice; approved starting policy, expected ordinary and canary paths,
and exact resources/reservations and temporary operations allowed; authorized
observer, endpoints and evidence retained; and stop/rollback owner and
procedure. Missing fields mean no run. Independently correlate pre-socket
placement and credentials with peer-observed first eligible TCP SYN and
first UDP ingress, on separate fresh sockets for native IPv4, mapped IPv4
(IPv4 on wire), and native IPv6. Do not infer egress from release, exec,
route lookup, or success alone.

Abort on baseline drift, missing or stale observation/readback, unexpected
path or scope, conflicting or ambiguous ownership, credential or protection
failure, unexplained denial or indeterminate release, or expiration of any
approved limit. Close admission and use only the approved containment and
rollback; do not retry an uncertain release or improvise cleanup.

## Stop, fault, and exclusions

Orderly rollback closes admission, refuses and reaps exact pending children,
and, where verified safe, lets released work drain while policy is intact.
Remove only verified owned, empty resources; stop and escalate on ambiguous
ownership. Never move live PIDs as rollback. Fault containment is separate
from orderly drain: invalidate permits and close admission; do not assume
damaged or unverified policy still protects released workloads. Any action
beyond verified owned cleanup requires separate authority.

No arbitrary apps or workstation rollout, sudo changes, tunnel or firewall
management, or after-exec kill switch. The egress claim is limited to fresh
eligible sockets, not inherited or passed sockets, relays, or established
flows. Diagnostics should distinguish decision, release, exec and egress;
do not record full argv, environment, secrets, or default packet traces.
