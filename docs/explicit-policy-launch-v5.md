# Explicit policy launch — v5 guest prototype contract

Status: guest-only prototype implemented and verified in a single
seven-phase run of the final artifact. This supersedes
[v4](explicit-policy-launch-v4.md) for the launcher boundary. The
[v3 backend contract](dualstack-explicit-v3.md) is unchanged.

## What the caller can request

Ordinary launch still performs no matching or placement through this
interface. An ordinary descendant inherits ambient policy; existing
best-effort enrollment is unchanged. For opt-in launch, the unprivileged CLI
requests one of two fixed native test targets. Protected configuration
authorizes the connecting account and maps the target ID to `direct` or
`host`. The caller cannot supply a policy, PID, path, argv, environment,
working directory, or descriptors. No sudo is required for the request.

Use a protected filesystem Unix socket with one bounded, versioned request
per connection. Authorize the connecting UID from kernel peer credentials;
track the original peer with a kernel-backed handle. Reject malformed or
truncated requests and ancillary data; close any descriptors received on
rejection. Unsupported identity or liveness checks fail closed. This
authenticates an account, not the CLI binary, the code that wrote to a
delegated connection, or user presence.

## Who owns the launch

The daemon owns the spawn, the exact child handle, and a private pre-exec
gate. Verify a protected, immutable native image and execute that same
pinned object. Use fixed argv, environment, cwd, and stdio. The trusted
stub must not become caller-controlled while pending, including across
credential drop. Verify exact-child placement, drop permanently to the
authorized UID and fixture-configured unprivileged groups, and close
privileged descriptors before payload exec. Never move a caller-supplied
task or the requesting parent.

Use a daemon-set monotonic deadline from admission to release and bound the
child's wait independently. Before commit, an observed disconnect, peer
exit, unready policy, stop, or deadline expiry refuses the request and
reaps the exact pending child. A closed gate without permission (including
daemon death) cannot release it. Define and test the commit race: a late
permit cannot bypass expiry; cancellation after commit does not undo
release; a lost reply is not proof of refusal; release is not proof of
exec. Unmatched and unauthorized requests never fall back to ordinary exec.

`direct` requires verified readiness for both families in this prototype.
This does not change v3's separate trusted-disabled behavior. `host` uses
verified placement outside the direct policy's effects and follows the
pre-existing system routing, not necessarily a VPN or table `main`. A
matched `host` child of a `direct` parent does not change its parent's
placement.

## Evidence required

1. Smoke-test the actual CLI and daemon: an approved request from the
   ordinary guest account succeeds without sudo, and a denied request never
   executes the probe.
2. Run the [six-phase suite](dualstack-guest-fixture.md) and a launcher phase
   from read-only media in a fresh offline AQEMU overlay. Keep historical
   regression evidence distinct from the new launcher evidence. On the
   host, validate the serial transcript without relying on a final marker
   alone.
3. Check ordinary launch of the same target, plain descendant inheritance,
   and nested `direct` → `host` with the parent unchanged. Independently
   correlate exact-child membership and dropped credentials before socket
   creation with the peer-observed first TCP and UDP egress for native IPv4,
   mapped IPv4, and native IPv6.
4. Verify no exec or fallback on unknown or unauthorized targets, invalid
   input, unavailable placement or readiness, timeout, disconnect, peer
   exit, and daemon stop/death while pending. Test the release boundary
   deterministically. Exercise runtime fault and orderly stop; independently
   read back owned-state cleanup and preservation of foreign state.

Use opt-in monotonic launch timings and on-demand explanations of target
selection, placement, refusal, and per-family readiness. Keep release,
observed exec, and peer egress separate. Do not log full argv, environment,
or secrets or trace packets by default.

## Rollback and exclusions

Close admission, refuse and reap pending children, and preserve policy for
released workloads until they drain. Remove only empty, owned resources;
never move live tasks as rollback. Discard an interrupted or ambiguous
overlay rather than retrying or cleaning it by hand.

A pass permits production design review, not activation. No production
daemon integration, workstation changes, sudo grants, arbitrary targets,
general desktop-session support, tunnel management, firewall policy, or
post-exec kill switch. The claim covers fresh eligible sockets, not passed
or inherited sockets, IPC relays, or established flows.
