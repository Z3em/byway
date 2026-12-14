# Personal CLI MVP

**Status:** the `host` launch slice passed its disposable-guest smoke
test. The normal binary also passed the
[configured IPv4 `direct` launch smoke](personal-direct-v2.md).
The [shared-IP build](personal-direct-v5.md) also passed the disposable
wire smoke. The [best-effort MVP build](personal-direct-v6.md) is separate
from that verified checkpoint. Desktop direct and live reassignment remain
unverified.
The [v11 offline shortcut](offline-daemon-shortcut-v11.md)
remains separate evidence for the fixed IPv4/TCP download.

The goal is a tool usable on one supported desktop, not a public release.
`host` and opt-in configured IPv4 `direct` launch use the same normal
CLI and daemon. Live reassignment follows. Protected mode is startup-only,
off when `[protected]` is absent, and mutually exclusive with legacy/M1.

The launch contract below records v1's detached behavior. See the
[foreground v2 contract](personal-cli-foreground-v2.md) for the next
normal-build launch behavior. Routing and authorization requirements
remain in force.

## CLI contract

| Invocation | Intended behavior |
|---|---|
| `byway browser` | Launch a configured app with its default policy as the configured, authenticated desktop account. No sudo prompt. |
| `byway --policy host my-app` | Select `host` for this launch, with no app entry required. Sudo may authorize the exact request, but the app runs as the original desktop user. |
| `sudo byway --policy host my-app` | Warn before launch, verify initial placement, and launch the app as root. A root app can change its routing afterward. |
| `byway --switch host app1 app2 12345` | Authorize changes to already-managed groups only. Does not launch, move, or elevate any app. Not part of the first implementation slice. |

`--policy` and `--switch` cannot be combined. `host` means the ambient
host policy without a Byway `direct` override, not necessarily a VPN.
Strict `direct` profiles refuse without a verified route and do not
authorize ambient fallback. The best-effort shared-IP MVP relaxes the
packet-path guarantee only, as described in
[v6](personal-direct-v6.md). A launch with missing authorization or
unverified placement must not fall back to ordinary execution.

Start with [`example.personal.toml`](../example.personal.toml) for a
host-only launch check. Use an administrator-owned copy, outside the
user-writable checkout, and set `account` to your desktop login.

Example administrator-owned config:

```toml
[protected]
account = "alice"

[protected.apps.browser]
argv = ["/usr/bin/firefox"]
policy = "host"
```

The single configured account authorizes fixed no-sudo launch entries,
not arbitrary executable arguments. Implicit sudo approval for an ad hoc
request must not be usable as an explicit root launch.

## Host launch authority

The daemon separates user requests from its root-only socket. A non-root
ad hoc request is recorded with its original connection, exact opener
handle, immutable arguments and execution identity, and a deadline.
The CLI can invoke a fixed sudo approval entry point that receives only
a short-lived, single-use ticket. Approval cannot change the app,
arguments, or target credentials. The original opener and connection
must remain live through release. An already-root CLI invocation uses a
distinct root-launch operation; it never relies on a sudo environment
variable to identify a desktop user.

Start the exact daemon child in a verified owned cgroup and hold it
until placement and authority are rechecked. For a non-root launch,
permanently drop credentials before executable lookup and exec. Do not
inherit the caller's privileged environment, working directory, or
descriptors. The daemon verifies initial placement, not arbitrary
application contents or egress. Report permit, exec failure, and app
exit separately; never retry an indeterminate release outside Byway.
The `host` slice installs no direct policy or route changes.

## Host smoke evidence

The actual CLI and daemon passed `scripts/personal-cli-smoke.sh` in a
disposable no-NIC guest using binary SHA-256
`07b149ffd5361b06f7e4d30edf284fdd5d22acd5bf0737ee8dc5d51449c8feb6`.
The guest's `sudo` is managed through a root-owned alternatives chain;
the exercised implementation verifies that chain before invoking the
approval-only command.

The guest payload verified configured and implicit-approval launches at
UID/GID 1000 and an explicit root launch at UID/GID 0. The smoke checked
the root warning, fixed argument boundaries, working directory, no
inherited test environment or descriptor, and a distinct daemon-owned
cgroup for each launch. Expected refusals included unsupported policy,
configured argv replacement, invalid ticket invocation, failed exec, and
an untrusted explicit root executable. After stop the endpoint and
managed cgroup root were absent.

The successful serial frame ended `BYWAY_PERSONAL_SMOKE_END rc=0` and
`PERSONAL_DRIVER_RC=0`. Temporary evidence:
`/tmp/opencode/byway-personal-run.m67r8h7c/serial.log` (the successful
frame follows `PERSONAL_RETRY_CLEAN`). This run verifies launch
authorization and initial placement, not packet egress, live switching,
or workstation readiness. The binary was staged only in the disposable
guest; no service or sudo policy was installed.

## Live switching and verification

Names and PIDs are lookup hints for exact groups owned by the current
daemon. Verify all batch targets before changing any; reject duplicates
and ambiguity. Revalidate each group before applying its update, and
report partial outcomes rather than claiming atomicity. New sockets
should follow the verified assignment. Old sockets may stall, fail, or
reconnect; verify that they do not send over a forbidden route before
relying on a protected switch.

Prefer one reusable smoke script against the actual CLI and daemon over
new one-off guest media. Keep the existing fixtures as separate
regressions. Installation and workstation activation require separate
approval. GUI, recursive switching, adoption of unmanaged processes,
`--user`, and a bypass of routing verification are out of scope.
