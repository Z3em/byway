# Byway — Development handover

## Start here: current state and next actions

This is the main handoff. This summary and the explicit scope decisions
below supersede older discovery proposals. Test history is retained so it
is clear which conclusions come from the workstation, which come from a
fixture, and which are still design work.

**Current work:** The [personal CLI host launch](../personal-cli-mvp.md)
passed the reusable smoke script in a disposable guest. The normal
daemon verified initial placement for a configured no-sudo launch,
an implicit sudo approval that left the app unprivileged, and an
explicit root launch. The [strict shared-IP `direct` build](../personal-direct-v5.md)
passed the offline wire smoke but refuses the desktop firewall.
The [best-effort shared-IP MVP build](../personal-direct-v6.md) is separate
from that verified checkpoint. Live reassignment remains unimplemented.

For the desktop findings and the decision about whether to continue
here or start a clean fork, see the
[personal MVP architecture review](personal-mvp-architecture-review-v1.md).

**Last verified routed checkpoint:** The [v11 offline daemon shortcut](../offline-daemon-shortcut-v11.md)
passed one ordinary and one protected download through the normal Byway
daemon profile. The host validator and both GNOME Wayland dialogs
passed. Exact curl-to-peer evidence distinguished `hostpolp` from
`directp`, including the verified source translation, and independent
readback confirmed owned-only cleanup. The full v11 live refusal/fault
matrix and workstation deployment remain unverified and out of this
checkpoint.

**Verified no-permit checkpoint:** The [v10 no-listener launch preflight](../offline-daemon-admission-v10.md)
passed. The normal daemon pinned the offline bundle, placed the exact
gated child, verified both families, and closed the gate without a
permit. Independent cleanup passed, and no workflow executed. The
separate tagged witness also proved connect-time opener exit across a
live handoff and a real watch veto of an already placed pending child
before readback. This is not a combined listener-to-permit result; the
v10 normal daemon's shortcut listener remains unwired.

**Verified backend checkpoint:** The [v9 offline daemon backend witness](../offline-daemon-launch-v9.md)
passed in a fresh guest using the normal `byway` binary. Independent
readback confirmed both families ready and owned-only cleanup after
orderly stop and an IPv6 topology fault, with admission absent
throughout. There is no v9 launch, dialog, or packet egress result.

**Previous routed fixture:** The separate [v8 offline download fixture](../download-guest-fixture.md)
builds reproducibly and passed in a fresh GNOME Wayland guest. QEMU
captured ordinary and protected `curl` → Zenity completion dialogs.
The serial validator correlated the same fixed IPv4/TCP download with
the ordinary socket and `hostpolp` ingress, then with the protected
socket and `directp` ingress through a verified source translation.
The protected run separately witnessed permit and dropped pinned exec.
Independent cleanup removed owned state and preserved foreign state.
This is not a production listener, generic app, or post-permit
containment result.

**Previous routed checkpoint:** The [v7 offline desktop probe](../desktop-launch-guest-fixture.md)
passed with both windows independently observed in QEMU and all twelve
first TCP/UDP paths validated. The pinned probe executed as the ordinary
guest user; isolated cleanup preserved foreign state. The separate v7
pending-controller-death run also passed: no permit, probe exec, or
fallback, and owned resources removed. Beyond the fixed v8 download,
generic installed-app support remains unverified. Keep the production listener
unwired and retain the stricter [v6 proposal](../explicit-policy-launch-v6.md)
for comparison. The final
[v5 guest-only launcher artifact](../explicit-launch-guest-fixture.md)
passed all seven phases together in one fresh offline overlay. Both host
serial validators passed: the runtime phase had six stable attempts and
three transition/unproved attempts, and the launcher phase had 36
peer-observed first TCP/UDP paths. Independent orderly-stop and real
runtime-fault readbacks showed owned state removed and foreign state
unchanged. No workstation activation or sudoers installation is approved.
The history below explains how the backend reached this checkpoint; it is
not the order in which to resume implementation.

On 2026-12-06, the branch references and local document links were
rechecked. Go tests passed in the M2 checkout and an IPv6 branch archive;
the isolated M1 network suite and IPv6 source-selection lab also passed.
The earlier privileged guest tests and workstation canaries were not
repeated during this documentation review.

| Track | Local reference | Verified state |
| --- | --- | --- |
| Upstream baseline / `master` | `265a45f` | M0 complete; `master` unchanged. The original implementation is not the opt-in M1 mode. |
| M1 IPv4 | `65ca00e`, `archive/m1-ipv4`, [M1 guide](../m1-v1.md) | Opt-in IPv4 bypass passed live HTTPS and both UDP modes. Live IPv6 verified **host policy**, not direct IPv6. DNS passthrough worked with AWG active. Clean stop passed on the workstation; isolated restart after a forced crash required exact manual cleanup, accepted for M1. |
| M2 explicit launch | `f6f6d08` fixture, `e649b8e` initial spec (`archive/m2-steam-launch`), [current M2 spec](../m2-v1.md) | Real-cgroup, first-socket launch proof passed in the guest. The desktop-user sudo helper and CLI, live Steam and Proton, and graphical session fidelity are not implemented or validated. |
| Native IPv6 | `f5991ee` guest lifecycle and WireGuard fixture, `archive/ipv6-native-bypass` earlier guard, [IPv6 guide](../ipv6-v1.md) | Guard, explicit IPv6 withdrawal/recovery, actual M1 IPv4 coexistence, and real kernel WireGuard over both outer families passed in the guest. No production IPv6 feature or direct workstation IPv6 canary. |

**Verified backend and launcher checkpoints:**

1. **The IPv6 admission planner is committed (`436a374`).** See the
   [production design draft](../ipv6-production-v1.md). It is offline-only;
   the daemon, configuration, and placement are unchanged. The guest
   automatic-expiry fixture (`af4553b`) passed alongside M1 IPv4, host-policy
   controls, and the WireGuard regression. The bounded read-only
   [routing-evidence suite](../ipv6-evidence-fixture.md) also passed in the
   guest (`b0635c7`), with no candidate rule or route installed. The watched
   capture extension also passed (`7388143`): four synchronized routing
   changes and injected notification loss vetoed admission until a fresh
   capture. A watch veto is not an atomic snapshot. Exact route/rule
   staging, readback, rollback, and refusal to delete ambiguous objects
   then passed in the guest (`e0607bd`). The offline lifecycle contract
   (`6a49516`) joined the real planner to scripted staging, launch admission,
   and withdrawal; it did not write network state. The archived
   [dual-stack explicit v2 draft](../dualstack-explicit-v2.md) treats both
   families equally. Its guest fixture passed (`a980943`): real M1 IPv4
   policy and the IPv6 hook share one explicit placement, with both
   withdrawal orders and 72 peer-verified UDP datagrams. The M1 watcher
   is unchanged. This fixture does not test TCP, launcher authorization,
   production ownership, or live VPN mark-writer evidence.
2. **The dual-stack v3 roaming fixture passed in the guest.**
   The [v3 draft](../dualstack-explicit-v3.md) admits a launch when each
   family is either direct-ready or trusted-disabled, and re-enables a
   family only on ordinary recovery inside a continuously trusted scope.
   The offline fixture keeps the 72-datagram v2 regression and appends 36
   datagrams for partial and absent readiness plus in-place recovery; the
   sender PID is unchanged and retained sockets are checked for marks only.
   Host tests, tagged race and vet, the unprivileged mechanical smoke, the
   post-prepare seam (`scripts/dualstack/roaming-seam.sh`, 20 iterations)
    and the CD build pass. On 2026-12-07 a fresh offline QEMU overlay ran
    the rebuilt CD past `DUALSTACK event=roam_prepared`. All three roaming
    entries and the recovery stages passed, including the same-PID and
    retained-mark checks. The serial log recorded 108 unique peer-verified
    UDP datagrams and `BYWAY_DUALSTACK_END rc=0`.
    Both earlier attempts had stopped just after `roam_prepared`.
   **Do not investigate that abort.** The fixture's own `BPF_PROG_QUERY`
   call declared a 40-byte `union bpf_attr`; the kernel expects the full
   152-byte union, and the size mismatch disturbed the test process's own
   stack. `dsRoamHookCount` now passes a zeroed full-size union and reads
   `prog_cnt` at offset 24. That is the complete change: do not reopen Go
   runtime internals, the earlier trace, or the kernel ABI question. If a
   rerun still stops, record `roam_prepared` and the first diagnostic after
   it, discard the overlay, and stop.
    The separate offline TCP phase also passed on 2026-12-07 using a
    disposable copy of the AQEMU profile with no network adapter. The
    candidate CD passed the independent 108-datagram UDP regression first.
    The TCP serial frame recorded 72 accepted connections, zero duplicate
    SYNs, and `BYWAY_DUALSTACK_END rc=0`. The TCP assertions cover initial
    SYN ingress/source, fresh handshakes across v3 readiness and recovery,
    and separate socket-mark, IPv4 packet-mark, and SNAT checks.
    The automated UDP/TCP/observer-loss suite then passed in a fresh
    disposable overlay. While both families were published, the wrapper
    terminated the actual observer and independently verified containment
    before the controller or namespace exited. The pidfd event latched
    admission; the parked child was drained, both families' owned effects
    were absent, topology was unchanged, and the same gate refused to
    reopen. The host validator verified all three phases and the suite
    completion marker. This proves one bounded loss checkpoint, not
    continuous monitoring or behavior under concurrent traffic.
    The four-phase suite also passed with orderly stop. It distinguished
    a deliberate wrapper request from observer loss, verified the admission
    latch and both families' withdrawal with the observer and controller
    still alive, and reaped the observer with status zero after the
    independent verdict. No suite phase required an extra guest command.
    This does not establish production service stop under load. Production
    integration and workstation activation remain outside this increment.
    The separate IPv6 notification phase passed after the four-phase
    checkpoint (`2b6a2c1`). Real address notifications triggered fresh
    checks on deprecation and restoration. The peer verified IPv6
    direct → synthetic host → direct, with the same child and unchanged
    direct IPv4. Deliberately truncating one real receive latched the gate;
    independent readback verified both families' owned effects absent,
    foreign state unchanged, and no rearm after clean topology returned.
    This proves the bounded address-event and induced `MSG_TRUNC` cases,
    not spontaneous queue overflow or production monitoring.
    A bounded foreground runtime prototype then passed after the verified
    five-phase checkpoint (`75cd4da`). One process owned observation,
    reconciliation, and connection permits for the same fixed child.
    The wrapper injected address changes and independently verified
    policy without driving transitions or connection attempts. The guest
    recorded nine peer-completed TCP attempts: six stable and three
    transition or unproved. At orderly stop the wrapper verified both
    families' policy absent, empty direct placement, unchanged foreign
    policy and topology, and no rearm before teardown. The first run
    failed peer snapshot comparison while link-local DAD was still
    settling; the successful retry waited for DAD without filtering
    snapshot fields. The new loop's fault dispatch was tested by seams,
    not by inducing a guest fault in that loop. An admission check is
    not a packet barrier, and this is not a production runtime.
3. **M2 is the historical launcher checkpoint.** The fixed terminal sudo probe passed
   as a normal guest user (`ff9cd94`): same-PID placement and credential
   drop before socket creation, refusal on missing placement, and cleanup.
   The [fixed egress fixture](../m2-egress-fixture.md) then passed
   (`b084040`): first IPv6 UDP direct or host by explicit placement, both
   native IPv4 controls on host policy, no observed missing-target packet,
   and clean teardown. Steam/Proton installation in the VM was explicitly
   declined; graphical and general-launcher behavior remain unverified.
4. **Mark coexistence research is complete; production validation is not.**
   The [research findings](byway-ipv6-mark-coexistence-handover.md) support
   continuing the guarded IPv6 prototype. In the inspected WireGuard and
   AmneziaWG kernel sources, the outer transport uses its own configured
   mark; ordinary full-field conntrack copies do not combine marks. Keep the
   injected OR case as a negative regression. Review configurable mark
   allocation and admission checks for both families, including mapped
   IPv4, before production opt-in. The real WireGuard guest regression
   passed, but the installed AWG revision was not verified. The findings
   reference the former IPv6 branch; continue on `develop`.

**Current scope decisions:** Ordinary launches trigger no new Byway
assignment and retain ambient policy; the legacy M1 watcher is unchanged.
Protected pre-exec placement is opt-in for workloads that need the
first-connection guarantee. Existing best-effort behavior is not upgraded
silently, and a requested protected launch is never downgraded.
An opt-in matched launch needs no caller sudo: the daemon verifies the
target, selects the policy from administrator-protected config, places
only the launch task in the selected cgroup, and releases it to exec as
the caller. The caller cannot supply a policy override. A separate
explicit assignment is sudo-gated. Pending means the payload has not
started; failure refuses the launch, not a fallback. A Byway-launched
parent can use the same matcher for an approved child without changing
its own policy; ordinary children inherit.

Use named policies, with only `host` and `direct` implemented initially.
`host` means existing system routing, not necessarily a VPN. Multiple
externally managed tunnels, policy-specific firewalling, and strict
post-exec behavior are future work. General launch identity/authorization,
performance, and diagnostics remain to be verified. Some startup overhead
is acceptable; include opt-in launch timings and on-demand explanations
and policy status, not tracing in the normal packet path. See the v4 brief.

**Repository and permissions:** `develop` in the main checkout is the
single active development branch. It includes both M2 and IPv6 history,
fixtures, and public-safe design notes (integration commit `e182064`).
`master` remains the unchanged
baseline. Previous milestone branch tips are kept as `archive/*` tags,
not parallel development branches. Use at most one temporary experimental
branch if necessary; none is active. This handover is tracked.
Prior permissions covered specific temporary canaries and offline guest
fixtures, not a persistent service, sudoers/launcher installation on the
workstation, a push, or VPN changes.
The prior QEMU process exited during this review; do not assume an old
temporary bundle, overlay, or console is reusable.

## 1. Assignment and repository

Evolve Byway from a single-interface VPN bypass daemon into a lightweight, protocol-agnostic Linux application routing manager. Deliver the immediate workstation use case first; expand the architecture incrementally after verifying the existing implementation.

| Item | Value |
| --- | --- |
| Development fork | https://github.com/Z3em/byway |
| Upstream | https://github.com/dannyota/byway |
| Fork default branch | `master` (verified via GitHub) |
| Expected local checkout | `~/git/byway` (verify) |
| Existing implementation | Go; cgroups v2, nftables, Netlink, policy routing |
| Initial assignment | **M0 only — discovery and investigation** |

The original fork README described transparent executable-based bypass, a
process connector, hot configuration reload, reconciliation, and a single
configured interface. See [§10](#10-progress-and-resume-point) for the
implementation and runtime evidence rather than treating those claims as
guarantees.

M0 was read-only and completed before the separately authorized tests and
implementation below. The roadmap does not authorize all its milestones at
once.

## 2. Target environment and current evidence

- Workstation: Void Linux, runit, Niri/Wayland, x86_64; graphical applications run as the regular desktop user. X11/Xwayland compatibility is also desirable.
- Hardware: Ryzen 9 9950X3D, RTX 5080. Preserve GPU acceleration, audio and normal Steam/Proton functionality; do not introduce a userspace traffic relay.
- Existing network arrangement: an externally managed full-tunnel AmneziaWG VPN is the default route for ordinary applications. The bypass uplink may also carry encrypted VPN transport; assume shared-uplink mode until verified.
- Future arrangements may include multiple independently managed VPNs (e.g. Bohemian and Hollander), physical uplinks, and other virtual interfaces. Do not assume their actual local interface names or that both tunnels are already active.

The following are historical discovery leads, not the current verification
status. See §10 and §12 for the later code and runtime evidence.

| Observation | Status |
| --- | --- |
| Unified cgroup v2 is mounted | Reported from workstation |
| AWG full-tunnel IPv4 rule priority is 219 | Reported from workstation; recheck current rules and selectors |
| Byway hardcodes IPv4 rule priority 32765 | Reported from public source; verify fork |
| Byway only installs an IPv4 bypass rule | Reported from public source; inspect all IPv6-related behavior |
| Steam descendants can inherit its bypass cgroup | Expected kernel behavior; validate actual process trees |
| Local checkout and daemon runtime were not tested | Known limitation |

Lower numeric policy-rule priorities execute first. If the AWG rule matches Byway-marked traffic and resolves a route, the later Byway rule will not take effect. A higher-precedence Byway rule (e.g. priority 100, **illustrative only**) may solve the conflict, but the actual selectors, mark/mask overlap, other rules and routing tables must be checked first. Do not blindly change AWG or reserve a priority globally.

## 3. Requirements and scope

| Requirement | Target |
| --- | --- |
| Persistent routing profiles with explicit launch selection | Immediate; automatic enrollment parked |
| One alternate interface alongside the system default | Immediate |
| Steam client bypass, explicitly wrapped games use host policy | M2; routes through VPN only while the host selects it |
| Correct IPv4 and IPv6 behavior | M1 verifies IPv4 bypass and IPv6 host policy; direct IPv6 is the next routing track |
| Normal graphical-session functionality; unprivileged apps | Required throughout |
| Existing interface lifecycle remains externally managed | Required throughout |
| Reliable restart, reconnection, cleanup and logging | Daily-driver release |
| Independent application and interface profiles | Expanded architecture |
| Explicit launch-time profile selection | Required where deterministic classification is needed |
| Live assignment changes, without application restart | Expanded architecture |
| Optional per-application-profile kill switch | Expanded architecture; define semantics early |
| DNS behavior | Must be understood and documented early; per-profile enforcement desirable |
| CLI/configuration management | Required; GUI frontend not required |
| Traffic counters and desktop status integrations | Optional |

Non-goals: VPN client/lifecycle management, storing VPN credentials, protocol-specific routing logic, a graphical management interface, seamless migration of established connections, userspace traffic relaying, or building a general security sandbox. Network namespaces are acceptable for isolated tests, but not the preferred production application model because they complicate live reassignment and desktop integration. Do not introduce systemd or NetworkManager as mandatory dependencies.

## 4. Primary use cases

### UC1 — Explicit application bypass alongside a full tunnel

With the system VPN active, explicitly selected applications route through the physical uplink; unmanaged applications continue using the host's normal policy. Desktop entries and Niri bindings can invoke the explicit launcher. The bypass must coexist with the same physical interface carrying the encrypted tunnel transport. Do not assume the interface has a second gateway or a dedicated NIC.

### UC2 — Steam client direct; games through the VPN

Treat this as a first-class acceptance requirement, not an optional exception.

```text
Steam client / updater / downloads       -> Direct
  Steam client helpers (e.g. webhelper)   -> Direct
  Explicitly wrapped native game tree     -> Host policy (VPN while active)
  Explicitly wrapped Proton / Wine tree   -> Host policy (VPN while active)
```

This is a logical policy, not a claim about the actual process hierarchy. Inspect Steam's launch path, including runtime/pressure-vessel, Proton, Wine, and external services where relevant. A Steam App ID, ancestry, or a shared runtime name alone is not verified application identity. An unwrapped game inherits its parent's cgroup and can therefore stay direct; it is not silently enrolled into host policy.

Cgroup membership is inherited across fork and retained across exec; it is not automatically reset when a different executable starts. Moving a running process does not reclassify sockets it already created. A reactive monitor may miss the first socket. The active design proves the launch boundary instead of trying to repair that race.

Historical automatic-classification ideas (parked; not in the current plan):

- **Inherit:** descendants retain the application profile (suitable for browsers).
- **Match-only:** independently match executables and return unmatched descendants to system-default policy; evaluate whether this can be implemented reliably without races.
- **Override:** descendants inherit unless a more specific rule or explicit launch assignment selects another profile (candidate for Steam).

If automatic enrollment is ever revisited, it must preserve explicit assignment and avoid global exceptions for common helpers such as `wine`, shells or runtimes. This is not a condition for current explicit profile work.

A Steam launch option such as `byway run --profile default -- %command%` is the current design direction. This syntax is illustrative, not implemented. Enter the correct cgroup before the game/runtime creates sockets and preserve its descendants' membership. A launch boundary can avoid maintaining per-game executable lists.

A shared Steam service can perform requests on behalf of a game; those requests still originate from the service and follow its profile. Process-based classification cannot distinguish traffic by semantic purpose within a single process. Document this boundary instead of promising complete per-game isolation of Steam-owned traffic.

### UC3 — Application families and desktop integration

Firefox, Chromium, Electron and similar multiprocess applications should be managed as logical groups. A browser's network process and helpers should use the browser's route. Preserve Wayland/X11/Xwayland, D-Bus, desktop portals, PipeWire/WirePlumber, GPU access, local files and ordinary user permissions. Do not run graphical applications as root.

Single-instance activation is a special case: launching a second command may hand work to an already-running process outside the requested profile. Document when separate browser profiles/instances or an application restart for initial adoption is necessary. A process started by an external service is not necessarily a descendant of the launcher; investigate actual behavior rather than claiming universal inheritance.

### UC4 — Independent interface and application profiles

An **interface profile** represents a named routing destination. It may refer to a physical device, a tunnel interface, an externally managed routing table or system-default routing. It does not own VPN keys, endpoints or connection lifecycle. Determine the minimum information required to resolve the correct routes, including point-to-point interfaces without a conventional next-hop gateway, source addresses, IPv4/IPv6 support and DHCP changes.

An **application profile** represents a named logical process group, explicit launch authorization, subprocess behavior and a current interface assignment. Multiple application profiles may share an interface. The application identity must remain stable when its route changes.

`system-default` means the routing policy the host would otherwise apply, not necessarily direct access or the `main` routing table. Unmanaged applications are unaffected. Distinguish an explicitly assigned system-default profile from an unclassified process so inherited bypass can be overridden.

### UC5 — Live reassignment

Change the routing of an already managed application without closing its windows or restarting its processes. The behavior of connecting/disconnecting a conventional WireGuard tunnel is sufficient:

- Change routing policy immediately on a successful assignment.
- New connections use the selected route. Existing connections may stall, fail or reconnect; applications handle recovery.
- Do not require TCP session migration, graceful draining or forced socket destruction. Investigate source-address and conntrack/NAT effects, and add narrowly scoped cleanup only if necessary to meet routing/enforcement requirements.
- Do not preserve an old interface as an implicit fallback for existing connections when a strict policy forbids it. Verify actual packet egress, not just public IP of newly created connections.

Adopting arbitrary previously unmanaged running applications with existing sockets is distinct from changing the route of an already managed profile. Adoption is outside the current explicit-launch plan. Do not claim that cgroup migration retroactively changes existing socket identity.

### UC6 — Optional kill switch and interface availability

Proposed per-application-profile availability policies:

| Policy | Assigned route usable | Assigned route unavailable |
| --- | --- | --- |
| Fallback | Use assigned route | Use system-default policy |
| Kill switch | Use assigned route | Block disallowed egress |

The switch is optional and may differ by application profile even when several share an interface. A strict profile must not leak via another interface on route removal, unsupported address family, interface recreation, failed update or reassignment. Merely marking traffic and looking up an empty routing table is insufficient; enforce allowed egress independently and account for Linux RPDB fallthrough. Consider terminal unreachable routes and/or explicit output filtering; choose implementation after discovery.

Restore the assigned route when it becomes usable again. Initially, define availability by interface and usable routing state, per address family; a tunnel may remain administratively up with no functioning peer. Active health probing is optional and should not be required for the initial version. Document the distinction between route availability and actual reachability.

Define LAN, loopback and DNS allowances explicitly. For shared DNS/proxy services, application socket rules alone may not enforce the upstream path. Also define daemon crash, controlled stop, explicit disable and boot-before-start behavior. Proposed contract: strict policy must not silently become permissive on failure, and removing protection should require an explicit operation. If automatic classification has an initial race, do not claim a strict first-packet guarantee for that mode; offer deterministic pre-exec assignment and state the coverage boundary.

## 5. Original architecture sketch (historical)

This preserves the original exploration, not a selected implementation.
For current choices see the M1 and M2 specifications and §12. In
particular, the diagram's generic privileged IPC and process
classification are not the planned M2 launcher or enrollment mechanism.

Retain Go and Byway's existing Netlink/nftables architecture unless M0 reveals a reason to change it. Prefer stable application cgroups and a mutable mapping from application identity to routing policy. Avoid migrating already managed processes between cgroups just to select a different interface.

```text
Regular desktop user
  byway CLI / launcher --------- config (persistent desired state)
           |                             |
           +----- authenticated local IPC+
                         |
                 privileged daemon (runit)
                 - process classification
                 - application / interface mapping
                 - route and firewall reconciliation
                 - diagnostics and recovery
                         |
           cgroups v2 -> packet classification / marking
                         |
                    policy routing
               /          |          \
       system default    direct      VPN A / VPN B / other
```

Use a dedicated owned resource namespace for cgroups, nftables objects, table IDs and marks. Preserve unrelated mark bits, existing firewall rules and route policies. Detect conflicts before applying changes; use ownership-aware cleanup and reconciliation. Do not flush global firewall/routing state. Explore safe update ordering across nftables transactions and Netlink changes, including failure and rollback; they are not a single atomic transaction.

For deterministic launching, the regular-user process must join the intended cgroup before exec/socket creation. Evaluate a restricted daemon IPC handshake or delegated cgroup access. Authenticate local clients using appropriate peer credentials, constrain authorization, and prevent arbitrary root execution, PID-reuse races or unsafe cross-user operations. The tool is a routing manager, not a hostile-code containment system; document the threat model.

Illustrative CLI (not a committed API):

```sh
byway run --profile direct -- steam
byway run --profile default -- some-game
byway assign browsers bohemian
byway assign browsers hollander
byway status
byway validate
```

Illustrative future TOML (not currently supported):

```toml
[interfaces.direct]
device = "enp6s0"

[interfaces.bohemian]
device = "awg0"

[interfaces.hollander]
device = "awg1"

[applications.steam]
interface = "direct"
kill_switch = false
# Classification and game-override syntax to be designed in M0/M2.

[applications.browsers]
interface = "bohemian"
kill_switch = true
```

Prefer backward compatibility with the current `interface`, `reconcile`, `apps` configuration where practical; otherwise supply explicit migration documentation. No need to finalize a new schema before discovery.

## 6. Milestones and acceptance gates

### M0 — Read-only discovery and architecture assessment

**Original discovery assignment (completed; see §10 for results).**

1. Verify local checkout, branch, revision, remotes, dirty state, fork/upstream divergence, license, dependency versions and existing tests. Do not reset or overwrite local work.
2. Map configuration loading/reloading, process event handling, process matching, cgroup lifecycle, nftables construction, route/rule installation, reconciliation, startup/shutdown and crash recovery. Cite actual files, functions and line numbers. Distinguish README claims from implementation.
3. Inspect current workstation networking and firewall state, both address families, relevant mark values, resolver setup and cgroups. Explain the AWG rule conflict with actual selectors and ordering. Identify other rule/table collisions and interface assumptions.
4. Investigate Steam/Proton and browser classification, including first-socket race, exec/fork, helpers, process exit, PID reuse, reparenting, short-lived processes, lost proc events and existing processes at startup. Inspect representative process trees if already running. If a launch or privileged experiment is necessary, describe it for a separately authorized test.
5. Identify which code paths need changes for single-interface bypass and which architectural changes should be deferred. Compare alternatives only where they materially affect correctness (e.g. stable cgroups, launch-time classification, eBPF). Avoid a premature rewrite.
6. Produce the report, proposed implementation sequence, test design, failure model, open decisions and explicit go/no-go gates.

Suggested read-only baseline commands; adapt to available tools. Do not install packages or expose credentials during discovery.

```sh
cd ~/git/byway
git status --short --branch
git remote -v
git rev-parse HEAD
git log -5 --oneline
git ls-files

uname -r
stat -fc %T /sys/fs/cgroup
findmnt -t cgroup2
ip -br link
ip -br addr
ip -4 rule show
ip -6 rule show
ip -4 route show table all
ip -6 route show table all
# Read-only; obtain permission if privileged inspection is necessary.
sudo nft list ruleset
readlink -f /etc/resolv.conf
cat /etc/resolv.conf
ps -eo pid,ppid,user,comm,args --forest
```

Redact private endpoints, addresses where sensitive, remote URLs containing credentials, command-line secrets and other personal data before sharing diagnostics. Do not dump VPN configurations, private keys or full process environments. Use targeted inspection of relevant processes and environment indicators. Never change host rules or run the unverified daemon on the live workstation in M0.

**Gate:** findings with evidence, ranked risks, proposed minimal M1 patch, a feasible Steam strategy or documented blocker, and a reproducible testing plan. Stop and report; no production code changes.

### M1 — Reliable single-interface bypass

The accepted opt-in M1 baseline handles IPv4 TCP/UDP bypass, mark/rule
ownership, connected-route preservation and defined fallback. Native IPv6
continues on host policy; direct IPv6 is prioritized separately in §12.
See §10 for runtime evidence, which is not a daily-driver guarantee.

**Accepted M1 gate:** a selected probe uses IPv4 direct egress, unmanaged
traffic retains the active VPN baseline, IPv6 follows host policy, and
documented cleanup passes. Live LAN packet delivery and unattended crash
recovery were explicitly deferred. Host-policy fallback is not leak
protection.

### M2 — Explicit application launch and Steam

Implement a deterministic pre-exec launcher and preserve its profile across descendants. Launch Steam explicitly into direct and use a supported Steam launch option to put selected games on host policy. Verify native and Proton launches, Steam downloads, and Steam WebHelper. No automatic watcher or executable-based enrollment is planned for M2; ordinary launches inherit their parent's cgroup.

**Gate:** Steam-owned client traffic uses direct egress; explicitly wrapped game-owned traffic uses host policy (VPN while active) from the first connection under the documented supported launch mode. Graphical apps remain ordinary unprivileged session processes. Unwrapped Steam children can inherit direct; automatic game or browser classification is not an M2 gate.

### M3 — Daily-driver Void Linux deployment

Add runit integration, XBPS packaging/template, sensible config and state paths, permissions, logs and recovery instructions. Validate service startup before/after networking, restart, clean stop, crash recovery, reboot and upgrade. Verify external network changes do not cause duplicate or stale resources. Document how to disable or remove Byway safely without disturbing AWG. Maintain init-system-neutral core.

**Gate:** unattended workstation operation with a known rollback procedure, no manual route babysitting and documented failure behavior.

### M4 — Independent application and interface profiles

Extend config and internal state to support multiple named interface profiles and stable application profiles. Support simultaneous use of direct, system-default and multiple externally managed VPN interfaces. Implement explicit profile assignment, validation, status and restricted local management IPC/CLI. Handle interface appearance/disappearance and route changes. Define authorization and inheritance for explicit launches and provide compatibility or migration for legacy config. Automatic enrollment is not part of this plan.

**Gate:** several applications simultaneously use different configured interfaces with correct source address and IPv4/IPv6 behavior; unmanaged applications are unaffected. No VPN protocol-specific dependency is required.

### M5 — Live routing reassignment and kill switches

Implement live assignment changes without restarting already managed applications. Support per-profile optional kill switch or explicit system-default fallback. Validate updates, failure paths and restoration when interfaces return, including old connection packets, conntrack/NAT state, output filtering, address-family gaps, daemon restart and transition ordering. No seamless connection migration requirement. Define and document DNS/LAN exceptions and shared-service limitations; implement stronger per-profile DNS enforcement if feasible or clearly report it as unsupported.

**Gate:** running applications switch routes with ordinary VPN-like connection disruption; newly established connections use the new path; strict profiles do not send disallowed traffic on other interfaces under tested transitions; fallback profiles behave as configured. Strict coverage begins at the documented classification boundary.

### M6 — Optional refinement

Traffic counters, profile/socket diagnostics, JSON status, shell completions, Niri/Fuzzel/Waybar integration, optional reachability probes and performance improvements. GUI frontend and tunnel lifecycle management remain outside the agreed scope unless explicitly requested later.

## 7. Test plan and engineering standards

Use unit tests for configuration, rule precedence, identity, mark allocation, desired-state reconciliation and error handling. Use disposable network namespaces or a VM with veth pairs and controlled endpoints for privileged integration tests. Isolate firewall/routing changes from the workstation. Cgroups are not automatically isolated by network namespaces; use a dedicated test subtree or VM. Then perform authorized workstation tests with a rollback plan. Test public egress using controlled endpoints where possible; confirm actual interfaces with packet capture and counters, not merely a successful HTTP request. Record kernel and tool versions, test configuration, expected/observed results, and reproducible commands.

| Test | Expected outcome | Gate |
| --- | --- | --- |
| Unmanaged IPv4/IPv6, TCP/UDP | Existing system policy unchanged | M1 |
| Managed application, same physical VPN uplink | Direct packets; encrypted tunnel transport unaffected | M1 |
| Mark collision or occupied rule/table ID | Detect/reject or safely allocate; no unrelated changes | M1 |
| DNS, shared local resolver and IPv6 availability | Predictable documented route/block behavior | M1/M5 |
| Interface down/up, DHCP, AWG restart | Correct restoration, no duplicate/stale owned rules | M1 |
| Reload invalid config / partial apply failure | Preserve valid state or safe failure; clear diagnostic | M1 |
| Browser and helper processes | Same intended profile under explicit launch; single-instance activation checked separately | Later desktop validation |
| Steam downloads and webhelper | Direct | M2 |
| Explicitly launched native and Proton games, including helpers | Host policy; VPN only while selected by the host | M2 |
| First socket, fork/exec and desktop handoff | Placement and privilege drop before game code; normal session state preserved | M2 |
| Direct IPv6 address/route loss and recovery | Managed, unmanaged and explicit host-policy controls stay correct; existing sockets tested separately | Native IPv6 |
| Initial adoption of an existing connected application | Not in the explicit-launch plan; no retroactive guarantee | Parked |
| Wayland/Xwayland, audio, GPU, portals | Normal user-session operation | M2 |
| Service stop, kill, reboot, upgrade | Documented behavior, recoverable owned state | M3/M5 |
| Two VPNs plus direct, concurrent app groups | Independent routes and correct source addresses | M4 |
| Live profile switch with established TCP/UDP | Process survives; new connections use new path | M5 |
| Kill switch enabled, target absent or route removed | No disallowed egress (both families) | M5 |
| Kill switch enabled, repeated switching or partial update | No transient disallowed egress | M5 |
| Fallback enabled, interface unavailable/returns | Default routing then automatic restoration | M5 |
| Strict profile daemon crash/stop | Explicitly documented fail-closed coverage and safe disable procedure | M5 |

Keep changes small, auditable and upstreamable where sensible. Preserve license and attribution. Do not change upstream, push branches, install persistent services or touch live network state without the applicable authorization. Report tests that were not run as such. Avoid unnecessary dependency churn and abstractions. Prefer direct kernel networking over a proxy datapath. Record actual performance before introducing optimization complexity.

## 8. Original M0 reporting checklist (historical)

Return a standalone M0 report containing:

1. Exact local revision, branch, remotes and source architecture map.
2. Findings table with evidence, severity, impact, confidence and proposed remediation. Explicitly confirm or refute the prior agent's observations.
3. Sanitized workstation baseline and explanation of how Byway and AWG interact.
4. Steam/Proton classification analysis, including deterministic fallback and any unsolved race or shared-service boundary.
5. Recommended minimal M1 changes, file-level work breakdown and tests; note implications for M2–M5.
6. Proposed kill-switch semantics, fail-open/fail-closed boundaries and open DNS/LAN questions.
7. Any blockers, assumptions, tests not performed, and decisions requiring maintainer review.

The original instruction was to stop after discovery until M1 was reviewed;
the completed M1 work and subsequent evidence are in §10.

## 9. Decision status and references

Agreed direction: protocol independence, externally managed interfaces,
explicit launch integration for ordinary unprivileged graphical apps (no
GUI frontend requirement), Steam client/game route separation, independent
application/interface profiles, live reassignment with ordinary VPN-like
connection disruption, and optional kill switches.

Settled for the current scope: Go and the M1 Netlink/nftables backend;
IPv4 SNAT scoped to Byway-managed traffic; host-policy fallback and DNS
passthrough as documented; manual recovery acceptable for opt-in M1;
explicit-only M2; and default-on, Byway-scoped sudo authentication as a
stopgap. The IPv6 hook is a lab candidate, not an enabled feature.
Profile identity and authorization, broader IPv6 availability and
compatibility, stricter DNS and kill-switch policy, and daily-driver
packaging remain open or deferred. Proposed configuration and CLI names
are illustrative.

The prior observations in §2 are historical leads. The M0 findings, subsequent temporary live test, and remaining uncertainties are recorded in §10.

References for the investigating agent:

- Fork README: https://github.com/Z3em/byway/blob/master/README.md
- Upstream: https://github.com/dannyota/byway
- Linux cgroup v2 documentation: https://docs.kernel.org/admin-guide/cgroup-v2.html
- `ip-rule(8)`: https://man7.org/linux/man-pages/man8/ip-rule.8.html
- nftables manual: https://netfilter.org/projects/nftables/manpage.html

## 10. Progress and resume point

### M0 — completed

- Local `master`, the fork, and upstream were verified at `265a45f72b0d855f5c1052cd8329c30ddc26b928`. The project is MIT-licensed. `go test -mod=readonly ./...` compiled successfully with Go 1.27.4 and reported no test files; it did not exercise the daemon.
- The host reported kernel `7.3.6_1` and unified cgroups v2. AWG on `obf-boh` is the intended full-tunnel policy. The maintainer confirmed that `enp7s0` carries AWG's encrypted transport and is the candidate direct uplink. Both physical uplinks showed only link-local IPv6, despite advertised IPv6 defaults. The resolver file lists private IPv4 and IPv6 destinations.
- For both families, priority `218` looks up more-specific routes in `main` and suppresses its default. Priority `219` matches packets not marked `0xca6c` and looks up table `51820`, which defaults through AWG. Byway's exact IPv4 mark `0x100` matches that inverted selector, so ordinary internet destinations take the tunnel before reaching Byway's priority `32765`. [Route policy](../../route.go#L104) is IPv4-only. The supplied nftables excerpts show AWG saving and restoring UDP marks, not a TCP mark rewrite.
- The source audit found weak ownership checks on nftables adoption and route reconciliation, fatal exits that can skip cleanup, and interface reload that can discard working state before validating a replacement. Relevant paths: [nftables](../../nft.go#L35), [startup and reload](../../daemon.go#L30), [fatal exit](../../main.go#L27), and [route reconciliation](../../reconcile.go#L73).
- Read-only inspection found Steam, Steam Runtime, and WebHelper processes, but no verified native or Proton game launch. Exec-based migration is reactive; it cannot guarantee classification before the first socket. For M2, the proposed fallback is a regular-user pre-exec game launcher that enters an unmarked cgroup outside the bypass-matched subtree. Steam-owned requests still follow Steam's profile. This is not implemented or validated.

### Initial priority-only IPv4 smoke test — unbound HTTPS timed out

The maintainer built from an archived checkout in a temporary directory, changing only priority `32765` to `217`, with `enp7s0` and the existing `curl` executable in the trial config. The checkout source and refs were unchanged, and no service was installed. Priority `217` was sufficient for a public-destination experiment, not a production choice: it precedes the connected-route lookup at `218`. Before starting, the IPv4 rule list showed no `217` entry, table `100` did not exist, and no Byway nftables table or cgroup was present. Ordinary IPv4 HTTPS established the VPN egress baseline.

| Check | Observed result |
| --- | --- |
| Initial two-request IPv4 HTTPS probe | `/proc/PID/cgroup` showed `0::/byway` alongside the elogind entry; both requests timed out. |
| Marked IPv4 route lookup for the pinned HTTPS endpoint | Mark `0x100` selected table `100` and `enp7s0`, with the Ethernet source suggested by the lookup. This is not evidence of the actual TCP socket source or packet egress. |
| DNS-pinned probe using `curl --resolve` | First request returned the known VPN IP. Cgroup membership was observed before the second attempt; that attempt timed out. The timeout therefore also occurs without DNS resolution of the endpoint. |
| Cleanup after the initial trial | No IPv4/IPv6 rule diff was reported; the table listing showed only the two AWG tables, the Byway cgroup was absent, and ordinary HTTPS again returned the VPN baseline. Cleanup after the later pinned run was not separately reported. |

### Socket-source diagnostic — AWG source observed

After verifying cleanup, the repeated DNS-pinned run used the equivalent of this watcher ahead of the second connection attempt. The command filters by destination; identify the probe by its PID in the process column:

```sh
sudo watch -n 0.5 "ss -4ntp state syn-sent dst $probe_ip"
```

In the repeated DNS-pinned trial, mark `0x100` selected table `100` via `enp7s0`. The first request returned HTTP 200. While the probe process was in `/byway`, `ss` identified its second connection in `SYN-SENT` with a local IPv4 address assigned to AWG. That request timed out (`curl` exit 28). After stopping Byway, the trial objects were absent, IPv4/IPv6 rules matched the pretrial state, and pinned HTTPS recovered.

The AWG socket source supports the hypothesis that TCP selected its local address before Byway's nftables output hook applied the mark. `ss` does not show actual egress or post-NAT source.

### Ethernet source-bind follow-up — pinned HTTPS succeeded

The maintainer repeated the pinned IPv4 trial with the first connection unbound and the second explicitly bound to the Ethernet IPv4 **address**, not the device. Both returned HTTP 200. The probe process was observed in `/byway` after the first transfer, and curl reported the Ethernet socket source for the second transfer. Cleanup checks passed: trial objects were absent, IPv4/IPv6 rules were unchanged, and ordinary pinned HTTPS worked after cleanup.

The paired outcomes strongly implicate socket source selection in the unbound timeout and show that address binding can restore HTTPS in this setup. No NAT was added, no AWG configuration was changed, and no packet capture was performed.

### Endpoint-observed egress comparison

The maintainer repeated the Ethernet-bound trial against the same pinned IP-reporting endpoint. With Byway active, the process was observed in `/byway` after the first transfer, and the second transfer used the Ethernet socket source, returned HTTP 200, and reported a public IPv4 different from the ordinary VPN baseline. After Byway stopped, cleanup checks passed and ordinary HTTPS returned the same public IPv4 as before the trial. The same Ethernet-address-bound request **without Byway** timed out (curl exit 28), so that condition yielded no public IPv4 to compare. Public IPv4 values are intentionally omitted here.

In this setup, the combination of Byway's trial policy and an Ethernet socket source produced a working IPv4 HTTPS path distinct from the ordinary VPN baseline; neither change by itself restored the classified probe. The public IP comparison does not directly observe the physical packet path. These results justify evaluating transparent source handling, not selecting a production mechanism.

### Scoped IPv4 SNAT trial — passed

The temporary trial reused priority `217` and the same pinned HTTPS endpoint. Its dedicated IPv4 postrouting rule matched exact mark `0x100`, outgoing `enp7s0`, the pinned IPv4 destination, and TCP destination port 443, and translated the source to the Ethernet IPv4 address. It did not change AWG or add blanket masquerading. Only the dedicated curl copy was classified; each probe was held before opening its connection until the expected cgroup membership was verified.

| Check | Observed result |
| --- | --- |
| Managed Ethernet-bound positive control, before SNAT | HTTP 200; endpoint-reported public IPv4 differed from VPN baseline. |
| Managed unbound request, with SNAT | HTTP 200; same public IPv4 as the bound control. SNAT counter advanced from 0 to 1. |
| Unmanaged request, with Byway and SNAT active | HTTP 200; same public IPv4 as VPN baseline. SNAT counter stayed at 1. |
| Cleanup | Trial NAT and Byway objects absent; IPv4/IPv6 rules unchanged; ordinary public IPv4 matched the pretrial baseline. |

This establishes scoped IPv4 SNAT as viable for this TCP HTTPS test, not that it is required or best for production. Evaluate it against applying routing policy before the socket's initial route lookup. No UDP, IPv6, DNS, interface churn, or crash-recovery behavior was verified by this trial. Steam and Firefox were not tested.

**Historical decision gate:** Compare source handling before the initial
lookup with scoped source NAT. M1 selected scoped IPv4 SNAT; the later
IPv6 lab compared early marking and NAT66 separately. The pinned unbound
HTTPS probe is the IPv4 regression check; the source-bound probe is only
a positive control.

### M1 v1 implementation — isolated checks before the live canaries

[M1 v1](../m1-v1.md) opts in to scoped IPv4 SNAT with an early, explicitly configured Byway RPDB rule and reserved mark bits. It preserves local and connected routes and supports explicit passthrough destinations. It accepts a compatible later full-width inverted IPv4 mark selector without rewriting it. Native IPv6 and unavailable IPv4 bypass follow host policy, which is not necessarily the VPN. A shared resolver's upstream traffic follows the resolver's own policy; app-owned DNS follows ordinary socket policy unless a destination is explicitly excluded. Legacy configurations do not opt in automatically.

The isolated fixture exercised the VPN rule shape, TCP and connected/unconnected UDP, connected routes, resolver-path traffic, IPv6 host policy, foreign state preservation, and recovery after topology changes. When a foreign route appeared in the reserved table, it verified that degradation removed the owned rule and route, preserved the foreign route, and left no trial residue after a cleanup retry. It used synthetic socket marks for end-to-end traffic and checked that the kernel accepted the cgroup expression separately; it did not move host tasks or validate actual enrollment or DNS resolution.

The maintainer accepted host-policy fallback and the described DNS policy.
The reviewed M1 baseline is retained at `archive/m1-ipv4`.

### M1 v1 live IPv4 HTTPS canary — passed

The maintainer ran `scripts/m1-https-canary.sh` against the same pinned IP-reporting HTTPS endpoint as the SNAT trial. The actual M1 daemon used priority `217`, table `1717`, and mark/mask `0x100/0x100`. The probe was held before opening each connection until the expected live cgroup membership was verified.

- Managed Ethernet-bound control: HTTP 200, with a different public IPv4 than the VPN baseline.
- Managed unbound probe: HTTP 200, with the same public IPv4 as the bound control.
- Unmanaged probe while M1 was active: HTTP 200, with the same public IPv4 as the VPN baseline.
- After normal termination, M1 objects were absent, IPv4/IPv6 rules matched pretrial state, and ordinary HTTPS reported the same public IPv4 as before the trial.

The endpoint was DNS-pinned, so no resolver behavior was tested.

### M1 v1 live IPv4 UDP canary — passed

The maintainer ran `scripts/m1-canary.sh --udp` against a temporary token-gated UDP listener on a controlled VPS. With the same M1 priority, table and mark/mask as the HTTPS canary, socket creation was gated on verified live cgroup membership. For both connected UDP and unconnected `sendto` UDP, the bound Ethernet control got a reply and had a different peer-observed public IPv4 than the VPN baseline. The unbound managed probe got a reply with the same public IPv4 as the bound control, and the unmanaged probe got a reply with the same public IPv4 as the VPN baseline. On normal stop, M1 objects were absent, IPv4/IPv6 rules were unchanged, and both ordinary UDP baselines matched their pretrial values. No DNS resolution was needed.

### M1 v1 live IPv6 and configured resolver canary — passed

The maintainer ran `scripts/m1-canary.sh --policy` with AWG active. The configured IPv4 resolver is VPN-only; the test config included that resolver as an explicit `/32` passthrough without editing the system resolver configuration. The ordinary route to it, the native IPv6 route, and the on-link gateway lookup all stayed unchanged. The enrolled native IPv6 HTTPS request returned HTTP 200 and matched the ordinary IPv6 public IP. An enrolled IPv4 DNS query received an answer from the configured resolver, without increasing the M1 IPv4 output counters. After normal stop, M1 objects were absent, IPv4/IPv6 rules were unchanged, the IPv6 public IP matched the pretrial baseline, and the ordinary DNS query still succeeded.

The gateway check was route-lookup-only; it did not send traffic to a LAN peer. DNS passthrough preserved the active AWG route; it does not enforce VPN-only DNS if AWG goes down. Use controlled probes, not Steam or Firefox. No persistent deployment or AWG changes were made.

### M1 v1 isolated forced-crash and restart — passed with manual cleanup

A separate process owned the real M1 IPv4 rule, route, and socket-owned nftables table in the disposable network namespace. The test confirmed bypass using fresh TCP and UDP flows, sent `SIGKILL`, and observed that the nftables table disappeared. Its route and rule remained; fresh formerly managed and unmanaged probes both followed the fixture's VPN baseline. A fresh process refused the reserved residue and left it untouched. Exact operator-style removal of the positively identified objects restored the original policy, after which restart restored bypass and clean stop restored the baseline again.

This confirms the documented safe failure path, not unattended crash recovery. The fixture used synthetic enrollment, did not populate cgroups, did not flush conntrack, and did not disrupt the live workstation. Crash handling of populated cgroups and live LAN packet delivery remain unverified.

### M1 scope decision

The maintainer accepted [manual crash recovery](../m1-v1.md#rollback) for opt-in M1 and deferred the workstation LAN packet test because there are no LAN-sensitive workloads. Keep both unattended recovery and live LAN packet validation open for later review. The reviewed opt-in changes were committed locally as `65ca00e` on the former `m1/ipv4-bypass` branch, now `archive/m1-ipv4`; `master` was unchanged. Workstation-specific canary settings are passed at runtime and this handover was not included. These decisions do not authorize deployment or imply daily-driver readiness.

## 11. M2 checkpoint — isolated launch-boundary prototype

The AQEMU VM labeled `Ubuntu_24` was booted in an offline QEMU instance using a disposable overlay. Its guest reported Ubuntu 26.04 LTS and unified cgroup v2. The read-only `BYWAY_M2` CD contained the temporary fixture built from `65ca00e` plus prototype tests.

The maintainer ran the fixture inside the VM and reported `PASS`. With real cgroups and M1 socket matching in an isolated two-path topology, a fixed self-move followed by privilege drop and same-PID exec placed the child in host policy before its first TCP, connected UDP, and unconnected UDP sockets. A descendant used the same policy on every path; the parent remained direct before and after each launch. An unavailable destination refused the launch before executing the payload.

The prototype had no active automatic enrollment writers and installed no privileged helper. It did not test a desktop user's privilege entry, live Steam, Proton, or reconciliation coexistence. The workstation's AWG and the original VM disk were not changed.

The fixture and offline ISO builder are in `develop`, starting at
`f6f6d08`; `e649b8e` records the initial launcher design and is tagged
`archive/m2-steam-launch`. The
[current M2 v1 spec](../m2-v1.md) includes the later scope decisions.
This fixture used a root-started synthetic parent and launched the payload
as the normal guest user. Its result is not proof of normal desktop-user
sudo authorization, actual Steam integration, or preservation of the
Wayland, GPU, audio, environment or terminal setup.

### Desktop authentication: accepted stopgap, not implemented

Historical M2 proposal below. The [v4 design](../explicit-policy-launch-v4.md)
supersedes it for matched opt-in launches: no caller sudo for protected
matching; only a separate explicit assignment is sudo-gated.

- Start with ordinary sudo authentication, scoped to approved accounts and
  two root-owned fixed, no-argument self-move entry points (`direct` and
  `default`). The helper checks target readiness, writes `0` to move only
  itself, permanently drops privilege, then handles the user launch
  payload. It must not move caller-supplied PIDs or run app code as root.
  The normal user's argv, environment, cwd, groups and stdio must survive
  the handoff; real helper/desktop fidelity is still a test gate.
- Require authentication by default so an eligible process cannot freely
  launch its children under a different routing policy without sudo
  authorization. Normal sudo timestamp behavior applies. A grant is to an
  approved account, not specifically to Steam or only to a local seat.
- Provide one administrator-controlled passwordless switch **for Byway's
  launcher operations only**. Some GUI launches have no visible terminal
  for a password prompt. This is the interim solution, not a change to
  general sudo and not permission to skip launch safety checks. If the
  requested handoff is not authorized or isn't ready, fail before exec
  rather than silently launch on the inherited path.
- No per-game authentication exceptions, per-session grants, graphical
  prompting, or workstation helper/sudoers install in the current plan.
  Test the actual sudo transport in the guest, especially GUI/non-TTY
  behavior, argv/env/stdin/cwd preservation, repeated authorization from a
  descendant of Steam, denial and malformed requests, and stop/admission
  races. The synthetic payload's `no_new_privs` and empty capability
  bounding set proved its unprivileged state; do not blindly inherit
  those settings in production if they would prevent a later permitted
  sudo invocation.

### Open architecture: profile authorization is separate

The password switch answers **whether to prompt**, not **which application
may select which routing profile**. Keep parent-independent authorization
of explicit application/profile pairs open: for example, Game A may
request `policy-a` or `default`; Game B may request `policy-b` or `default`.
Decide how to verify the actual executable and command, including game
identity through a shared Proton/Wine runtime, and how descendants inherit
the assignment. A root-owned decision table could express allowed pairs,
but a policy engine alone does not establish trusted launch identity or
intercept ordinary execs. Neither a schema nor per-application auth is
selected. Automatic application of profiles to unwrapped launches is
parked, not a dependency.

### Reproduce and finish M2

Build `scripts/m2-guest-iso.sh` on `develop` and attach its ISO read-only
to a disposable offline QEMU guest. No real VPN or guest Internet is needed:
the fixture builds two virtual paths inside the guest. The known AQEMU
entry's disk can be backed by an overlay rather than edited directly. The
clipboard was unavailable; use the CD entry point instead. Open the media
in Files, use `findmnt -t iso9660` if needed (the guest used `/run/media`),
and run `sudo sh ./run.sh` from the mounted CD in the guest, not on the host.
This describes the tested fixture, not authorization for a new helper install.

After the desktop-user handoff works, add a controlled probe as a non-Steam
game and use the exact planned `%command%` boundary. Then test one real
native and one Proton title. Check Steam and its helpers remain direct,
and compare peer-observed egress or scoped flow observations where the
title opens a socket. The title need not display a public IP; an offline
title only proves launch and membership. Shared Steam/resolver traffic,
externally activated processes, passed sockets, and unsupported runtime
namespaces are outside the first-socket guarantee.

## 12. Prioritized routing follow-up — native IPv6 bypass

The maintainer elevated actual native IPv6 bypass to the next core routing
milestone, ahead of broader multi-interface/profile expansion. Current M1
support means **IPv6 stays on host policy**; matching the VPN baseline in the
live IPv6 canary did not demonstrate direct IPv6.

Refreshed read-only workstation baseline: the candidate Ethernet uplink has
one link-local IPv6 address and no publicly routable IPv6 address, even though
it has a main-table IPv6 default. Ordinary IPv6 routing for a public
destination still selects AWG. This workstation state cannot demonstrate
native direct Internet reachability; start with a controlled dual-stack
fixture or another uplink with a usable prefix and upstream connectivity.

Review IPv6 source selection and routing before choosing an implementation;
do not assume the IPv4 source-NAT design should carry over. Verify managed
IPv6 TCP and UDP direct egress, unchanged unmanaged and host-default
traffic, preserved link-local and connected traffic, and recovery when the
uplink loses or regains usable IPv6. Keep the existing host-policy fallback
when direct IPv6 is unavailable unless a separate policy is approved. Leave
the explicit M2 launch-boundary proof as a separate task.

The initial isolated IPv6 source-selection lab passed at `b03f2ac` on the
former `ipv6/native-bypass` branch. Its complete history is now in
`develop`; `archive/ipv6-native-bypass` names the previous tip.
Pre-lookup socket marking reached the direct peer with the correct source
for TCP, connected UDP and unconnected UDP. Late marking selected the direct
route but packets timed out at the peer's wrong-source filter despite the
preferred source on the route. Explicit binding and scoped NAT66 passed as
comparators. A default-only early lookup could steal connected traffic;
the lab verified preserved connected/link-local lookups and unchanged
unmanaged traffic. These were synthetic marks, not actual cgroup socket
hooks or a simultaneous dual-stack canary. Next, prototype a socket-create
cgroup hook with explicit placement in the offline guest. Treat NAT66 as a
comparison, not a planned fallback, and check marked IPv4-mapped traffic
before choosing a production design.

The offline Ubuntu guest prototype then passed (`c8ea9db`). The kernel
accepted the real socket-create cgroup hook. Unprivileged IPv6 TCP and both
UDP modes used the direct source/path only for the selected destination;
host-policy and unmanaged controls, connected/link-local traffic, and the
ordinary native/mapped IPv4 paths matched their baselines. Fresh sockets
fell back after manual withdrawal and lost the fixture mark after detach.
Normal cleanup returned success. The separate lookup probe showed that
combining the fixture bit with the exact VPN exception mark changed the
route in both families; mapped IPv4 carried the fixture bit. Mark
compatibility, actual route/address lifecycle, and existing sockets remain
production design gates. No workstation networking or production Byway
policy was changed.

The guarded-hook follow-up passed in the guest (`03ff65f`). It marks only
previously unmarked `AF_INET6` sockets. Synthetic writes in the same BPF
program verified that the guard leaves a preexisting exact VPN exception
and an unrelated nonzero mark intact. Full replacement after the guard
restored the exemption, but OR-merging after the guard still changed the
off-allowlist IPv6 and mapped IPv4 routes. Ordinary controls, manual
withdrawal while marked, and detach all passed. This establishes where the
guard helps, not general neutrality: production must reject or leave
disabled configurations whose mark handling cannot be verified.

The maintainer ran a read-only mark audit on the workstation. Both families
kept the exact inverted VPN exception; zero and the candidate bit alone
matched the same way. The visible nftables UDP rules saved and restored the
whole mark between the packet and conntrack; no bitwise merge writer was
reported. The iptables frontends reported no mark actions, and the scoped
tc/BPF queries found no filters or recognizable attachment IDs. A full
copy can propagate an existing combined mark but cannot create that
combination by itself. This is snapshot evidence, not proof about arbitrary
writers; tc shared blocks and BPF program behavior were not audited. The
next controlled test can reproduce these save/restore rules and verify
VPN transport and both families' return paths. Native direct IPv6 still
requires an uplink with a usable IPv6 source.

The synthetic collision remains a production compatibility boundary, not a
blocker for isolated IPv6 development. See the
[original research brief](ipv6-mark-investigation-handoff.md) and
[completed findings](byway-ipv6-mark-coexistence-handover.md). For the next
prototype, test direct-address and route loss/regain (including independently
expiring RA defaults and addresses), preserve connected/link-local traffic,
and exercise actual M1 IPv4 alongside native and mapped IPv6 sockets.
The guest's existing IPv4 controls were synthetic, not an actual combined
M1+IPv6 deployment. Check old and fresh sockets separately: detaching the
hook cannot clear marks already on sockets. Otherwise maintain host-policy
fallback, without silently substituting NAT66 or changing the VPN's rules.

The IPv6 fixture and ISO builder were verified at `03ff65f`; see the
[current IPv6 guide](../ipv6-v1.md) and use
`scripts/ipv6-guest-iso.sh` from `develop`.
Use the read-only ISO and guest `sudo` path described in §11; the guarded
CD uses `IPV6_GUARD` and emits tagged fixture output to serial. Normal exit
and link close were verified; forced interruption cleanup is not proved in
the guest. If a run is interrupted or cleanup cannot be verified, discard
the disposable overlay before retrying instead of detaching foreign hooks
or broadening cleanup.

## 13. Parked idea — automatic enrollment

The maintainer removed automatic enrollment from the active roadmap. Use
explicit pre-exec placement and normal cgroup inheritance for new work.
Keep per-application profile authorization open for explicit launches; it
does not depend on monitoring. The existing M1 watcher is unchanged. An
automatic mechanism for ordinary launches may be reconsidered much later,
with a new design review covering first-socket timing, safe process
identification, and preserving explicit assignments.
