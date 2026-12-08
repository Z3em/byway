# Explicit policy launch — v7 fixed Wayland shortcut probe

**Status: one fixed offline desktop probe passed.** See the
[guest fixture evidence and limits](desktop-launch-guest-fixture.md).
[v5](explicit-policy-launch-v5.md)
remains the verified offline guest baseline
([fixture evidence](explicit-launch-guest-fixture.md));
[v6](explicit-policy-launch-v6.md) remains an unwired, stricter proposal.
The sequencing below materially changes v5 and is approved for the first
offline desktop prototype. Neither this draft nor the v5 pass authorizes
production listener wiring, installation, grant modifications, production
activation, or workstation operations.

## Recommended design and trust boundary

Use a daemon-owned exact child to launch one fixed native Wayland shortcut
probe. A protected, startup-only administrator grant binds one trusted nonroot
account and one opaque preset ID to one fixed native image, one fixed desktop
profile, and one existing `direct` preset. Verify image contents are immutable
for the grant lifetime and execute the same pinned object; pinning the object
alone does not protect its contents. The grant authorizes the account to
use the route. The fixed probe is the only supported launch target in this
prototype; that restriction is not a security boundary against the account.

The shortcut has a literal desktop `Exec` for the fixed request, with no
caller-expanded arguments or D-Bus activation. There is no caller sudo and
no caller-supplied command, image path, argv, PID, environment, cwd, or
descriptors. The profile fixes argv, environment, cwd, stdio and the Wayland
endpoint. No session discovery, caller environment ingestion, or display
connection on the privilege side. Use the fixed allowlisted desktop context
only after permanent credential drop. This is not a general desktop-session
launcher or a path for existing applications.

Use a protected Unix `SOCK_SEQPACKET` listener and authorize the connecting
account using kernel peer credentials. Accept one bounded, versioned
request per connection. Keep an exact kernel peer handle and require the
original opener to be live through the final permit; refuse if that handle
is unavailable, with no numeric-PID or UID-only fallback for liveness.
Reject malformed, oversized or truncated records and ancillary descriptors
(close any received).

An unused connection is a short-lived, one-use permission for the
opener's fixed launch and can be deliberately handed off. There is no
per-message sender check. This does not identify which application acted
or prove user presence. Handoff does not change the authorized account,
target, or policy, and cannot supply any new launch parameters.

## Approved offline launch order

1. The daemon alone spawns and tracks the exact child. The protected stub
   remains under daemon control behind a private, fail-closed gate through
   verified placement and the final permit. Never place the requester, its
   parent, or a supplied task. The backend owns the permit decision; admission
   and reply handling must not delay observation or invalidation.
2. Verify exact-child placement and fresh readiness of both families under
   the existing `direct` preset. At the final permit, also check original
   peer liveness, cancellation/disconnect, stop and the monotonic deadline.
   Independently bound the stub's gate wait. If any prerequisite fails
   before commit, refuse and reap the exact pending child. A closed gate with
   no permit, including on daemon death, cannot release it; a late permit
   cannot bypass expiry.
3. Issuing the final permit commits release, **not exec**. After commit,
   close the private gate and all privileged/control handles, permanently
   drop to the configured nonroot UID/GID and unprivileged groups with no
   retained capabilities or route to regain privilege, then use only the
   fixed allowlisted desktop context and exec the pinned probe. A failure
   after commit stops the child without fallback; refusal likewise never
   falls back to ordinary launch. A lost reply is indeterminate: do not
   blindly retry. Cancellation observed after commit does not undo release,
   and commit is not atomic with external routing changes or peer exit.

This order keeps the pending gate and placement decision protected without
depending on isolation of a deprivileged same-UID stub. It preserves
cooperative routing before the probe's first eligible socket, not
same-account isolation after drop. There is no SELinux dependency or
host-wide sysctl change or assumption. Retaining the v5 order would leave
portable continuous protection across the credential transition unresolved
(the stricter [v6 prerequisite](explicit-policy-launch-v6.md#prerequisite-continuous-pending-child-protection)).
A launcher-owned child does not let the daemon authenticate the exact fresh
child; an arbitrary PID or command broker is out of scope.

## Routing scope and acceptance

Default off means no admission socket, launcher worker, or launch-owned
resources. Ordinary launch, ambient descendant inheritance, legacy
enrollment and [M1](m1-v1.md) are unchanged. Use one existing `direct` preset
against a known contrasting ordinary baseline without changing the
[dual-stack backend policy](dualstack-explicit-v3.md). Existing IPC,
single-instance handoff, inherited or passed sockets, relays and established
flows remain ambient, not protected.

Require evidence in a fresh offline guest:

- Show default-off noninterference and a visible probe surface in the named
  compositor from the literal shortcut. Compare with an ordinary launch of
  the same probe and desktop profile under the same baseline.
- Correlate verified exact-child placement and final permit with actual exec
  of the pinned image in the dropped context. Verify no privilege retained
  at handoff. Treat permit, exec, visible surface and network evidence as
  distinct observations.
- With both families ready, independently witness at the egress peer the
  first TCP and UDP traffic from fresh sockets for native IPv4, mapped IPv4
  (IPv4 on wire), and native IPv6. Verify the expected `direct` path and
  contrasting ordinary path; route lookup or application success is not
  egress evidence.
- Exercise malformed or unauthorized admission, unavailable exact peer identity,
  unsafe placement, unready or invalidated policy, disconnect, peer exit,
  stop/death, deadlines and late permit. Verify refusal and exact pending
  reap before commit, postcommit failure without fallback, and indeterminate
  lost replies. Verify owned-only cleanup and foreign-state preservation.

## Stop and rollback

Close admission and invalidate permits; refuse and reap exact pending
children. Drain released work only while the applicable policy remains
verified; on fault do not assume it still protects released work. Clean up
only verified owned, empty resources; do not adopt or delete ambiguous
state. Never move live PIDs for rollback. Discard an interrupted or ambiguous
guest overlay rather than retrying or cleaning it by hand. No production
activation, installation, grant changes, existing-app trials, or host probes
are in scope.
