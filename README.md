# Byway

Byway is an unprivileged Linux launcher for administrator-configured
applications. `host` uses the caller's ambient networking and does not
change network settings. `direct` selects an uplink for new sockets of
managed apps without changing the default for other apps.

**Release candidate: disposable Linux amd64 guests only.** `direct` needs
an independently running owner and broker. Use a fresh guest overlay.
Desktop activation and migration are not supported.
Predecessor-branch configurations are rejected. Supported version 1
routing policies retain their original missing-family behavior.

## Build and configure

Build reviewed source with Go 1.23 or later: `go build -o byway .`.
For an offline guest, a matching Linux amd64 builder can instead use
`CGO_ENABLED=0 go build -o byway .`. Transfer the binary on trusted
read-only media. For a fresh guest with no existing Byway installation,
as root in that guest:

```sh
install -o root -g root -m 0755 /mnt/byway /usr/local/bin/byway
install -d -o root -g root -m 0755 /etc/byway
```

Install the reviewed `config.toml` root-owned with mode `0644`; use `0600`
for the administrator-only `policies.toml` and `guest.toml` when needed.
The [automated guest checks](tests/guest/README.md) instead require a clean
overlay **without** these files and run the binary directly from the media.

Linux must support `no_new_privs` and `close_range` with `CLOSE_RANGE_CLOEXEC`
(Linux 5.11 or later for `host`; a backport can also suffice).
Run app launches as the intended non-root user, without sudo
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
arguments literally, without a shell. For `host`, before attempting exec, it writes one
`host` policy line to the controlling terminal (`/dev/tty`), or to an explicit
inherited writable descriptor `N` (at least 3). Headless callers must provide
that descriptor and a receiver able to accept the report. An unavailable or
failed status channel prevents launch. For example, in a shell with `status.log`
as the chosen status destination:

```sh
printf 'hello world\n' | byway --status-fd 3 grep hello 3>status.log
```

Foreground `host` replaces Byway with the executable, preserving the current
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

For named direct selections, the **`policies.toml` version** controls
what happens when an uplink lacks a usable family. This is separate from
the application, guest and acceptance versions.

| `policies.toml` | IPv4 only | IPv6 only | Dual stack |
|---|---|---|---|
| `version = 1` (legacy) | IPv6 ambient | IPv4 ambient | both direct |
| `version = 2` | IPv6 blocked | IPv4 blocked | both direct |

The available family remains direct. IPv4-mapped destinations follow IPv4.
With version 2 a missing family fails default-routed connections locally;
an application may then try another address, but Byway does not force it
to do so. The owner automatically follows changes on the selected interface.
This does not change host routing, remove AAAA records, disable IPv6
system-wide, or block intentional more-specific routes. Loopback, connected
LANs and scoped traffic retain their usual handling. The block covers
eligible sockets with the **active** mark, not a separate resolver,
existing browser process, foreign mark or retired selection.

A version 2 direct application can consequently lose access to nameservers
that are reachable only through a blocked VPN default rather than a
preserved connected or more-specific route. Byway does not change host
resolver configuration or suppress DNS answers. Ordinary host applications
keep their existing resolver and VPN path; managed applications need a
resolver reachable over the direct uplink, such as an administrator-approved
application-level DNS-over-HTTPS setting in a separate desktop profile.
Using an HTTPS resolver address literal avoids bootstrapping its hostname
through the same unreachable nameservers. This is a consequence of routing
the application's DNS sockets directly, not a DNS leak or a guarantee about
independent resolvers.

Do not edit an active configuration. Retire the existing owner first,
keep its issuance history, use fresh marks and review fresh plans and
fingerprints for every selection. Releases before 0.8.0 do not support
policy version 2.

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
  "ambient" | "blocked" | "none"` (on refusal both are `"none"`), optional `gateway`,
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

Default (v1) fingerprints are SHA-256 values over the named policy without
its acceptance table, the full normalized observation, and the specific issue ID.
Positive ticking lifetimes and traffic counters do not churn fingerprints;
changes to observable identities, predicates, config and route state do.
Changes outside coverage are not detectable, and a fingerprint is not
proof that an unobserved mechanism has not changed. Review the report and
its evidence limits rather than automatically copying its fingerprints.

## Direct policy (disposable Linux guest only)

In `/etc/byway/config.toml` add an app with `policy = "direct"`,
`profile = "guest"`, `uids = [65534]`, and a trusted native ELF `path`.
Use an ordinary root-owned Byway binary (e.g. `/usr/local/bin/byway`); both
service and control commands must run the same installed executable. The guest
caller and child must match the administrator's `uid` and `gid` and have
no supplementary groups by default. Direct children start in `/` and by
default receive only `PATH=/usr/bin:/bin` and `LANG=C`. See the separate
[session opt-ins](#desktop-session-profile).

Create a separate root-owned, non-writable-by-users `/etc/byway/guest.toml`:

```toml
version = 1
reserved = true
uid = 65534
gid = 65534
interface = "b"
mark = 0xb701
table = 707
priorities = [32760, 32761, 32762]
accept_scope = 2
[accept]
# Fill in the applicable issue IDs and newly reviewed fingerprints.
```

Reserve these numbers administratively in both families, including against
other mark users. For live uplink changes, opt in with `accept_scope = 2`
in **both** the guest profile and `[policies.guest]` in the planner file.
Use `--plan guest` to obtain fresh fingerprints and copy only individually
reviewed entries. The supported `v2-…` fingerprints apply to `socket-writers`,
`other-packet-hooks`, and the supported IPv4/IPv6 foreign-routing issues.
They bind the boot, network namespace, declared policy, and remaining
routing, mark, firewall and destination evidence. They exclude the selected
uplink's independently checked live link identity, supported main defaults,
addresses, address-derived kernel routes and the device's stock IPv6
local-table multicast entry. Other unknowns still bind the
full inventory. Without this opt-in, v1 fingerprints retain their original
scope: changed inventories can withdraw direct routing and block admission.
Neither scope accepts a wildcard or inventories previously unobserved hooks.

The third priority is reserved but unused. Overrides and split defaults
are not supported by the owner. Mount cgroup v2 at `/sys/fs/cgroup` and bpffs
at `/sys/fs/bpf`. The owner requires an amd64 guest with `clone3` cgroup placement, pidfds,
`SO_PEERPIDFD` (Linux 6.5+), and cgroup socket-create BPF links. Use the same
user, mount, PID, cgroup and network namespaces for both services and the
caller, with the initial cgroup namespace. Additional legacy cgroup v1
hierarchies are tolerated: the child's `/proc/PID/cgroup` must still contain
exactly one well-formed unified `0::/byway-guest` entry. The administrator commands
need root privileges in the guest, including for peer process inspection.
Use trusted native `ip` and `nft` for M2 evidence. The owner accepts stock
routing rules, a bounded WireGuard/AmneziaWG default pair and the
[auxiliary arrangement](docs/agents/ARCHITECTURE.md#auxiliary-routing-proof)
described below, not general VPN routing, split defaults or arbitrary policy rules. Version 2 policies also
recognize the documented auxiliary-only variant when both tables are empty
and ordering is safe. Unsupported layouts are reported as non-waivable
planning conflicts before owner startup. The guest kernel must
support LWT output BPF and its boot-time clock helper. With legacy policies
the owner stages marked `main`-without-default and direct selectors only for
ready families. With policy version 2 it keeps both families' selectors
and unreachable defaults in place while replacing preferred leased routes.

As root in the target network namespace, run `byway --owner guest` in a
supervised foreground terminal and wait for `byway: owner guest ready`.
Keep this owner alive; it supervises its worker. In a separate
administrator-controlled terminal run `byway --broker`
and wait for `byway: broker ready`. The owner records issuance in
`/run/byway`, which must not be deleted or reset within the guest boot.
A retired mark cannot be reused. A later guest trial in the same boot
needs a fresh reservation and verified retirement of all previous trials.
The app-launch CLI syntax is unchanged. Before release, the status stream prints
`byway: policy direct profile guest ` followed by a JSON policy report
with effective families and accepted assumptions. This is verified
admission state, not a delivery guarantee or exec success. Use `--status-fd N`
for headless calls. Foreground streams are passed directly and CLI returns
the app exit code (128 plus signal on signal exit); `--detach` uses
`/dev/null` and returns after the exec handshake. Loss of the CLI or broker
before release cancels pending admission; after release it does not kill
the app. This is not a sandbox or terminal job-control proxy; it assumes the authorized
same-UID user is nonhostile.

Stop the broker and wait for all direct apps to exit before sending the
owner SIGTERM for verified teardown. Wait for
`byway: owner guest retired (issuance retained)` and successful owner exit.
Stopping or restarting the broker
does not touch networking. A non-quiescent or uncertain owner shutdown
does not authorize cleanup or adoption; discard the guest overlay, not
the ledger. No cold adoption, desktop trial, or forced `host` fallback is
supported.

### Manual upgrade, rollback, and removal

There is no installer or automatic upgrade. For a fresh guest trial, build
and install the reviewed binary manually at a root-owned, non-writable path.
Keep prior files outside the guest if needed; do not overwrite a live binary.
Stop the broker, quiesce direct applications, then stop the owner and verify
the retirement message and successful exit before replacing files. Start the
new owner and broker as above and confirm readiness and `byway --status guest`
before launching apps. A readiness line or process listing alone does not
prove the active kernel policy.

If verification fails, stop new launches. Restore prior files only after
verified shutdown, then repeat startup and status checks. Restoring code is
not kernel rollback. If shutdown, ownership, or status is uncertain, do not
remove `/run/byway`, pins, routes, rules, or records; discard the guest
overlay. For removal, require verified quiescence and owner retirement first,
then remove manually installed files. This does not authorize cleanup of
uncertain kernel state.

Foreground `direct` launch returns the application's exit status (128 plus
signal on signal exit); launch failures return 125. A status or switch failure may
still report a verified selection or incomplete cleanup. Interpret the JSON
`verified`, `selection`, `cleanup`, `outcome`, and `error` fields; exit status
alone does not establish whether publication occurred. Refusals are
fail-closed: do not guess, force `host`, or clean unverified objects.

### Switching the guest policy

The fixed version 1 profile above does not allow switching. For a separate
disposable guest trial, use a version 2 profile and agreed reservations:

```toml
version = 2
reserved = true
uid = 65534
gid = 65534
initial = "a1"
selections = ["a1", "b1", "a2"]
```

Define each selection independently in root-owned `/etc/byway/policies.toml`.
Each needs a unique nonzero mark, an interface, `accept_scope = 2`, and its
own concrete acceptance entries reviewed with `byway --plan NAME` before
starting the owner. Never copy a fingerprint between names, even on the
same interface. The 2–64 selections must use exactly two disjoint slots (table
and all three priorities); for instance, `a1` and `a2` can share a slot,
with `b1` in the other. The owner checks both slots and does not permit
policy overrides, split defaults, or changes to the resolved profile while
it runs. Another uplink's rules and routes remain foreign evidence to the
named plan; a material change can invalidate that plan's acceptance.

From the same guest namespaces, root can run:

```sh
byway --status guest
byway --switch guest b1
byway --switch guest a2
```

These commands use authenticated peers on the protected owner socket. They
report a JSON object with `selection`, `verified`, `cleanup`, `outcome`,
`report` (when verified), and an `error` on failure. Exit 0 means verified
without a reported error, 1 means an error or unverified state, and 125
means the command itself failed (for example authorization or usage).
If the reply is lost, check `--status guest` before acting. A nonzero switch
exit can still report a verified selection: a refusal can preserve the
old policy, or publication can succeed with `cleanup: "incomplete"`.
The owner retries verified cleanup before that slot can be reused.
An issued mark cannot be reused, including when staging failed. Do not
remove the issuance record to get around exhaustion or incomplete cleanup.

The owner stages the replacement with closed route leases and journals both
inventories before replacing the classifier's mark. Running applications
keep their existing process and create newly marked sockets after publication.
Existing sockets keep their original mark, even if they first send later;
they may stop working or follow ambient routing after retirement, but do
not migrate to the new direct path. When the worker dies at publication
and the supervisor survives, recovery uses the prepared checkpoint and
live readback to keep the old selection or finish the new one without
publishing again. `cleanup: "uncertain"` is not authorization to remove
residue; discard the overlay if ownership cannot be verified.

### Desktop session profile

For trials with an ordinary user, use `version = 3` in `guest.toml` with
the same named selections as version 2. Set `uid` and `gid` to the intended
non-root user's numeric IDs, and authorize that UID in `config.toml`.
These two optional settings are independent:

```toml
supplementary_groups = "preserve"
environment = "desktop"
```

`preserve` copies the connecting session's actual supplementary groups,
not the broker's groups or an account-database lookup. Group 0, more than
256 entries, missing evidence or a mismatch cause refusal. Omitting it
requires an empty supplementary group list.

`desktop` supplies selected variables only at the target's exec:
`HOME`, `USER`, `LOGNAME`, `XAUTHORITY`, local `DISPLAY` (e.g. `:0`),
`WAYLAND_DISPLAY` (`wayland-N`), `XDG_RUNTIME_DIR` (`/run/user/UID`),
`DBUS_SESSION_BUS_ADDRESS` (`unix:path=/run/user/UID/bus`), `LANG` and
standard `LC_*` locale categories. Other variables are not forwarded;
`PATH` stays fixed. Unsupported values for selected variables cause
refusal (4 KiB per value, 16 KiB total encoded). This is not a login
session or a way to move an already running GUI application. Omit this
option for command-line probes that do not need a desktop session.

**Known D-Bus desktop limitation:** validation currently accepts only the
canonical `unix:path=/run/user/UID/bus` value. Sessions advertising a longer
`DBUS_SESSION_BUS_ADDRESS` string are refused; silently weakening that check
is not supported. Removing `DBUS_SESSION_BUS_ADDRESS` for a bounded trial
can be a temporary workaround, but a GUI application may then auto-launch
its own session D-Bus. Daemons and portal helpers started through that bus
inherit the application's Byway cgroup, can daemonize and reparent to PID 1,
and outlive the primary application. While they remain, the cgroup is not
empty and verified shutdown or retirement cannot complete. Inspect
`/sys/fs/cgroup/byway-guest/cgroup.procs` and close only those managed
helpers before stopping; never terminate the owner or remove mounts and
runtime records manually. This workaround is not a resolution of D-Bus
environment compatibility.

The routing checks recognize the kernel link kinds `wireguard` and
`amneziawg` under the same narrow conditions. This does **not** establish
compatibility with every `wg-quick` or `awg-quick` setup. Extra rules can
still block startup. Firewall behavior outside the planner's model needs
individual review; opaque interactions retain full-inventory fingerprints,
so a network change may require renewed review. Never remove foreign rules
to make a proposed selection pass.

Both reserved priority ranges must come **before** the VPN's main-table
suppression rule in both families. For example, the shared-LAN test uses
80–82 and 90–92 before suppression at 108 and 218. These are examples,
not automatic reservations. The owner can also accommodate a following
IPv4 masked `iif lo` lookup/unreachable pair and a plain auxiliary lookup
in each family. The extra tables must be empty and the masked rules must
match neither zero nor any selection mark. The checks apply even when
physical IPv6 is unavailable.

Docker-style bridge traffic keeps its connected routes. Adding a bridge
can invalidate a reviewed inventory even if nftables text is unchanged.
Expect new direct launches to refuse and direct leases to expire. Restoring
the reviewed state permits revalidation; a persistent change requires a
new review. Legacy iptables behavior is an administrator assumption, not
something `--plan` verifies. Do not copy approvals from the test fixture.

### Optional runit supervision

See the [disabled service templates](contrib/runit/README.md). These are
for isolated testing, not automatic startup or desktop activation.

## What happens if the network changes or the policy owner stops?

The owner reconciles changes on the configured uplink without the broker.
With version 1 routing policies, a positively unavailable family can use
ambient routing after its selector is removed. With version 2, the active
selection retains its default blocks. Neither family ready or uncertain
readiness means no new direct admissions. IPv6 router advertisements
without a verifiable lifetime are not used for direct routing.

Each packet using a Byway direct default must pass a kernel deadline check.
The owner targets revalidation every 250 ms and also reacts to kernel
notifications. If the gateway changes just after a check, **the old gateway
may still be authorized for up to one second** from the earliest supporting
observation, even if the owner stops. The deadline uses suspend-inclusive
boot time and is capped conservatively at any observed upstream expiry.

- At expiry, or if the deadline entry is missing, the kernel drops packets using that direct route.
  It won't automatically retry them through the VPN or `host`. Applications
  may see send errors or timeouts, and connections may break.
- Packets already past the check can still leave the machine or arrive
  later, for example after waiting for a neighbor's address.
- One second limits **authorization**, not delivery or recovery time.
  `byway --owner guest` supervises and restarts its worker after a crash.
  It does not publish leases itself. The replacement verifies the durable
  issuance against the parent's surviving checkpoint and verifies live
  kernel identities before reconciling fresh routes. If the supervisor
  is lost, the worker stops and the leases expire; starting a new supervisor
  cannot adopt residue. Interrupted mutations, lost notifications, or
  missing, corrupt or replayed state may require discarding the guest.

Route readback provides the LWT program's correlation name, **not** its
kernel ID. Verification relies on exclusive installation with the held
program FD, strict route readback, verified BPF pins and their relationships,
and continuous kernel notifications under the administrator's exclusive
reservation. It does not protect against a hostile privileged administrator
capable of rewriting the installation or its evidence.
