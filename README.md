# Byway

Byway is an unprivileged Linux launcher for administrator-configured
applications. The only supported policy is `host`: the application uses the
caller's ambient networking, including any VPN, routing or firewall already in
effect. Byway changes no networking settings. `direct` and legacy configurations
are rejected, not translated or silently downgraded.

## Build and configure

Build the ordinary executable with `go build .` (Go 1.23 or later).
Linux must support `no_new_privs` and `close_range` with `CLOSE_RANGE_CLOEXEC`
(Linux 5.11 or later; a backport can also suffice). Byway has no installer
or daemon. Run app launches as the intended non-root user, without sudo
or any set-ID or file capabilities on Byway itself.

An administrator supplies `/etc/byway/config.toml`:

```toml
version = 1

[apps.grep]
path = "/usr/bin/grep"
policy = "host"
uids = [1000]
```

Replace the example UID with the intended user's numeric non-root UID.
The config must be readable, regular, and at most 64 KiB. It and the executable
must use canonical absolute paths without symlinks. Every path component must
be root-owned and not group- or other-writable. Use the actual path (for
example `/usr/bin/grep`, not `/bin/grep` on a merged-`/usr` system). Targets
must be readable native ELF executables, not scripts, set-ID files or files
with capabilities. Ordinary dynamically linked executables are supported.
Keep configuration and trusted system paths stable during launch; the check
assumes administrator-controlled filesystems and mount layout.

## Run

```text
byway [--detach] [--status-fd N] APP [ARG ...]
```

Options are recognized only before `APP`. The launcher passes remaining
arguments literally, without a shell. Before attempting exec, it writes one
`host` policy line to the controlling terminal (`/dev/tty`), or to an explicit
inherited writable descriptor `N` (at least 3). Headless callers must provide
that descriptor and a receiver able to accept the report. An unavailable or
failed status channel prevents launch. For example, in a shell with `status.log`
as the chosen status destination:

```sh
printf 'hello world\n' | byway --status-fd 3 grep hello 3>status.log
```

Foreground Byway replaces itself with the executable, preserving the current
directory, environment, standard streams and application exit/signal behavior.
`--detach` starts the app in a new session with all three streams connected
to `/dev/null`; Byway returns after successful exec, not when the app exits.
Only launch failures produce launcher diagnostics on stderr and exit 125.
A policy line indicates the selected policy, not successful exec.

The caller's real, effective and saved IDs must match (all non-root), with no
effective, permitted, inheritable or ambient capabilities. Supplementary
groups stay intact. The app and its descendants inherit `no_new_privs`, which
blocks exec-based privilege gains and may affect tools that expect them.
Descriptors above 2, including the status descriptor, do not pass through exec.
This is not a sandbox, an access-control boundary against the user, or a
privilege-granting broker. Byway does not restrict what an app can do with the
caller's existing permissions or prevent users launching programs themselves.

## Read-only policy planning (M2)

`byway --plan POLICY` is a separate administrator-only operation (all three
UIDs must be zero). It reads trusted `/etc/byway/policies.toml` (see
[`example-policies.toml`](example-policies.toml)), never the app allowlist.
The same file ownership, path and size rules apply. This is diagnostic only:
no reservations, networking changes, ownership adoption, or direct launches.
Use it only in the intended Linux network namespace.

Stdout is one JSON object on a completed plan, including refusals. Exit `0`
means `decision: "propose"` (not an admission), `1` means `"refuse"`, and `125`
means usage, privilege, policy-file/name or reporting error (stderr). Schema:

- `version: 1`, `policy`, `interface` (the configured name), `ifindex`
  (the observed Linux index, or `0` if the interface identity is unverified),
  `decision`, `authority: "planner-only"`,
  `ownership: "unproven"`, `compatibility: "bounded" | "assumed" | "unknown" |
  "conflict"`; `resources` contains `mark`, `table`, `priorities` and
  `state: "vacant" | "collision" | "unknown"` for the **declared** slots only.
- `families` contains IPv4 (`"ipv4"`) then IPv6 (`"ipv6"`). Each reports
  `readiness: "ready" | "absent" | "unknown"`, `effective: "direct" |
  "ambient" | "none"` (on refusal both are `"none"`), optional `gateway`,
  plus `actions` with `kind` and optional `prefix`. Kinds are `direct-default`,
  `preserve-local`, `preserve-scoped`, `preserve-connected`,
  `preserve-specific`, `override-specific`, and `override-split`.
  Actions describe candidates, not applied state. An absent or unknown family
  reports only preservation actions, where the available inventory permits.
- `issues` contains objects with `id`, `kind` (`readiness`, `resource`,
  `conflict`, `unknown`, `preserved`), `reason`, optional `family`, and for
  eligible compatibility unknowns a `fingerprint` and `accepted` boolean.
  Review each unknown before entering its exact ID and fingerprint in
  `[policies.NAME.accept]`. Acceptance does not cover readiness or collisions,
  does not prove compatibility, and does not carry across a change in
  normalized policy/evidence, boot, namespace or observed interface identity.

The policy declares a nonzero 32-bit mark, a non-reserved numeric routing
table and three consecutive priorities greater than zero and below the stock
main lookup. Vacancy in both families is a snapshot observation, not a
reservation. The uplink must have an observed up Ethernet-like link, usable
global-scope source evidence and a single best on-link gateway from supported
single-hop main-table defaults. An IPv6 link-local gateway is supported; a
link-local source alone is not enough. Missing family evidence is not the
same as positive absence. Equal best metrics with different gateways,
unsupported uplink route forms, and inconclusive readiness refuse without
opt-in. There is no reachability or packet probe.

Exact canonical CIDRs in `overrides` are per-policy and only match
inventory prefixes of the same length and address. They do not authorize
changing foreign rules. Local, connected and scoped destinations stay
protected. A `[[policies.NAME.split]]` declaration names exactly one
complementary `/1` pair per family, its observed device and numeric table
(`254` is `main`). The pair must be uniquely present with the same forwarding
context; unrelated or ambiguous `/1` routes are never inferred to be a
default. Preservation takes precedence for local, scoped and connected
destinations inside a split pair's broad coverage.

The Linux adapter runs `ip` and `nft` JSON dumps with a clean environment, byte
limits and deadlines; no commands come from the policy. It checks only
`/usr/bin/ip`, `/usr/sbin/ip`, `/usr/sbin/nft` and `/usr/bin/nft`, validates the
native executable and its trusted path without following symlinks, and
identifies any unavailable helper in the report. Two matching normalized samples bound the evidence;
they are not an atomic kernel snapshot or a guarantee against intervening
changes, including an indistinguishable link replacement. Plans can go
stale immediately. Routing mark predicates are compared against zero even
when a future selector would hide a rule. The nftables model recognizes
simple invariant output denials and a small set of mark interactions; it
does not interpret arbitrary rulesets. Live socket writers, other packet
hooks and legacy firewall mechanisms remain explicit compatibility unknowns.
As a result a live proposal needs acceptance even on a simple guest.
Missing native nftables inventory refuses without an acceptance fingerprint.

Fingerprints are versioned SHA-256 values over the named policy without its
acceptance table, the normalized observation, and the specific issue ID.
Positive ticking lifetimes and traffic counters do not churn fingerprints;
changes to observable identities, predicates, config and route state do.
Changes outside coverage are not detectable, and a fingerprint is not
proof that an unobserved mechanism has not changed. Review the report and
its evidence limits rather than automatically copying its fingerprints.
