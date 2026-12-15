# Byway implementation plan — v6

**Desktop activation is separate.** [Architecture v8](ARCHITECTURE.md)
defines the target. This extends [plan v5](archive/IMPLEMENTATION-v5.md)
with the bounded auxiliary-only compatibility variant. The [handoff](HANDOFF.md)
and [routing investigation](POLICY-ROUTING.md) describe earlier evidence,
not tests of the successor.

## M8 — Automatic missing-family blocking (guest only)

**Implementation:** `policies.toml` version 2 opts all named selections
into automatic blocking. Version 1 retains ambient fallback. The owner
keeps metric-2 unreachable defaults under the metric-1 leased paths and
records `guarded-updating` while changing forwarding. Initial installation
may be partial before admission; subsequent refresh checkpoints cannot
forget previously installed guards. A guarded generation with no leases
can be recovered but cannot authorize a launch.

**Evidence:** The standalone kernel probe exercised five successive
readiness states. The [normal-binary fixture](../../tests/guest/blocked.py)
checked the actual launch report, local errors and peer counters, not just
route dumps. It exercised an ordinary dual-stack tunnel alongside managed
traffic, a shared IPv4 gateway, a more-specific IPv6 tunnel route, broker
downtime and supervised recovery. An identical replacement of an owned
guard did not restore authority. These are isolated synthetic networks,
not Firefox or workstation tests. Pre-M8 rollback reference: `8f5bf0d`.

Both standard and CGO-disabled Linux amd64 builds passed 132 guest
checks each, including suspend, plus five separate destructive overlays
per build (lost guard, missing/corrupt record, lost supervisor, replaced
switch record). One earlier static run stopped in the legacy deadline
fixture before injection: a successful IPv4 echo did not prove both
leases existed. The fixture now checks both direct peer sources and two
generations before stopping the worker. Both complete suites passed
afterward. Unit, race, vet, build and module verification passed.

### Acceptance gates

1. Prove full-mark selectors, scoped throws and a persistent unreachable
   default alongside preferred forwarding defaults in a disposable guest.
   Compare with a functioning ordinary dual-stack tunnel. A kernel probe
   is not a test of the Byway binary.
2. Version configuration, report `blocked` distinctly from `ambient` and
   `none`, bind review and recovery evidence to policy semantics and
   reject mixed semantics across slots. Preserve previous policy behavior.
3. Implement exact guard encoding and readback, notification matching,
   ownership subtraction, retained guards with zero leases, and recovery
   of interrupted updates. Separate active forwarding replacement from
   full mark retirement. Never remove an active guard for a refresh.
4. Gate release on normal-binary peer observations for both one-family
   cases, dual stack and neither ready. Cover TCP, first and repeated UDP,
   mapped IPv4, scoped and specific destinations, foreign denials, ordinary
   traffic, address loss/restoration, RA expiry, recreated devices, paused
   and restarted workers, switching and interrupted mutations. Require
   zero missing-family default delivery on both tunnel and physical peers
   for active marks, positive ready-family controls and verified retirement.

Do not replace an active installation. Retire under its original owner
before migration or rollback, retain issuance history and use fresh marks.
Never downgrade over uncertain state.

## M8.1 — Bounded auxiliary-only routing compatibility (guest only)

**Target:** A version 2 direct policy may be compatible with no masked
IPv4 lookup/unreachable pair, one empty plain auxiliary lookup per
family, and the family-specific order in Architecture v8. This is a
second strict shape, not a waiver for arbitrary empty tables or ordering.
The existing complete masked-pair arrangement remains unchanged.

**Implementation boundary:** The shared planner/owner proof decides shape;
owner-compatible planning reports a failed strict shape or ordering as a
non-waivable conflict. Legacy planning and fingerprints remain stable.
Review evidence for the auxiliary-only shape is domain-separated from
older approvals. Renewal and publication still recheck emptiness, table
identity and ordering.

**Evidence and limits:** A synthetic fixture reproduced the previous
owner refusal with zero issuance. The
[auxiliary fixture](../../tests/guest/auxiliary.py) passed in both
CGO-disabled and standard full guest suites (139 PASS per build). It
checks fresh review binding in both directions, partial and unequal
rules, unsafe ordering, populated tables, owner refusal before issuance,
normal-binary traffic and IPv6 blocking, live drift withdrawal and
restoration, switching and verified retirement. Go unit, race, vet,
build and module checks passed. This is not proof of a particular VPN
setup or authority to remove retained controller mounts. Lost controller
ownership remains unresolved until separately authorized recovery.

A bounded desktop trial confirmed direct IPv4 operation with IPv6 blocked
and verified retirement, and exposed two limitations documented in the
[README](../../README.md): VPN-only system nameservers can become
unreachable to version 2 direct applications, and the temporary D-Bus
environment workaround can leave autolaunched session daemons and portal
helpers in the managed cgroup after the primary application exits. The
latter must exit before verified shutdown can complete. Neither finding
changes the routing contract or resolves D-Bus environment validation.

## Source and test boundaries

Build one normal `byway` binary from the module root. The inherited
scanner and routing daemon were removed in M1. Do not restore process
scanning, post-exec enrollment or object adoption. Never interpret old
configuration as launch authorization.

`main.go` delegates to `internal/launcher`. Keep dependencies one-way:

- `internal/config` owns trusted file and executable checks and the
  application, policy and guest reservation schemas.
- `internal/routing` uses config types for live inventory, planning,
  route selection, netlink operations and owned-object comparisons.
- `internal/launcher` coordinates the CLI, broker, pre-exec gate, IPC,
  policy owner, issuance record and cgroup classifier. It decides when
  to mutate routing or release a child. Keep the planner read-only.

Keep one maintained guest suite outside production code. Reuse the topology and
assertions from `dev-policy-routing` at `264e2b4`, not its substitute
classifier, test supervisor or collection of experiment modes. No
test-only daemon entry points or generated logs in Git.

## M1 — Explicit `host` launch

**Result:** The unprivileged CLI checks kernel credentials and the fixed
administrator configuration, then replaces itself or starts a detached
session. No privileged broker or service is needed for ambient execution.
This allowlist constrains Byway, not the user's independent ability to
execute programs. Future privileged placement must independently verify
the caller, configuration and exact child; do not trust CLI assertions.

Offline Go tests, race tests, vet and build passed. The [normal-binary
guest checks](../../tests/guest/README.md) passed on Ubuntu 26.04 LTS,
kernel `7.0.0-14-generic`, including the shipped example, foreground and
detached exec errors, status ordering and no observed change to the
compared network inventories. No workstation installation or `direct`
trial was performed. The pre-replacement Git baseline is `00841c6`.

Deliver the first usable command without changing networking. Before
writing privileged code, review caller authentication, trusted program
and configuration resolution, credential handling, descriptor inheritance
and child release. Define error and foreground-disconnect behavior. Keep
the launch interface separate from administrator operations.

- Validate a minimal administrator-owned app configuration. Resolve an
  app name, not a caller-supplied executable. Reject unknown users, apps,
  unsafe configuration and unsupported formats.
- Implement `byway APP [ARG ...]`, literal arguments, foreground stdin,
  stdout, stderr and exit status, and explicit detach. Keep Byway status
  separate from application output. Refuse `direct` until it is available.
- **Exit:** a permitted non-root guest user launches without sudo. Check
  exact arguments including empty strings and shell characters, piped
  I/O, nonzero exit, detach, denied requests and failed exec. Verify the
  child's identity, no unintended launches and no network policy changes.

## M2 — Policy decisions before kernel writes

**Result:** `byway --plan POLICY` reads a separate trusted
`/etc/byway/policies.toml` as administrator and reports JSON. See the
[planner contract](../../README.md#read-only-policy-planning-m2) and
[example](../../example-policies.toml). A proposal describes observed
vacancy, not ownership or allocation. Two samples do not prove continuous
freshness. Live socket writers and hooks outside the supported nftables
model remain unknown, so even the simple guest needs explicit assumptions.
Do not use a proposal as an admission token.

The [guest suite](../../tests/guest/README.md) passed 32 checks on Ubuntu
26.04 LTS (`7.0.0-14-generic`) with both standard and CGO-disabled builds.
Eight planner checks extend M1, comparing live interface and family
decisions, opt-in invalidation, route intent, collisions, readers, writers
and denials against synthetic state. Network inventories matched around
each invocation. No direct packets were steered. Offline Go tests, race
tests, vet, build and module verification passed. Rollback baseline: `a90bc4c`.

Build a read-only inventory and a testable decision function. Given live
device identity, addresses, routes, reservations and relevant foreign
policy, report effective families, proposed actions and specific reasons
for refusal or administrator-assumed compatibility.

- Separate readiness, ownership, authority and compatibility. Only a
  covered compatibility unknown can be accepted by administrator opt-in.
  Define how its scope is recorded, invalidated on change and reported.
- Define recognition of split defaults and explicit off-link destination
  overrides per policy. Preserve intentional specific routes by default.
  Test identical prefixes under different policies. Never infer intent
  from priority or prefix length alone.
- **Exit:** table-driven tests cover absent and uncertain families,
  ambiguous gateways, local exceptions, mark masks, writers, preserved
  denials and known conflicts even with opt-in. Compare decisions with
  live guest inventory. No policy mutation or direct admission yet.

## M3 — One fixed direct uplink, end to end

**Result:** [Fixed guest policy](../../README.md#direct-policy-disposable-linux-guest-only)
uses independent owner and broker processes in the normal binary. The
broker authenticates a fixed non-root credential profile and creates a
gated child in the owner's cgroup at birth. After status acknowledgment
the owner rechecks authorization, child, policy and ownership and releases
the gate. The authorized UID is assumed cooperative. This is not a
sandbox. The owner journals issuance before staging and retains retired
marks. A broker restart does not reconstruct or retire policy.

Ubuntu 26.04 LTS (`7.0.0-14-generic`, amd64) passed 53 guest checks with
both standard and CGO-disabled builds, including M1/M2 regressions. Peer
observations confirmed the wire matrix below, both single-family cases,
and fresh sockets during and after broker loss. The suite also exercised
revocation while reporting was blocked, gateway drift, failed exec, early
pin-directory failure and late listener failure. Both staging failures
preserved issuance and restored the compared inventories. Offline tests,
race tests, vet, build and module verification passed. M3 controls commit:
`fae47dd`; pre-M3 baseline: `040f9a6`.

No claim of exhaustive interruption coverage, hostile same-UID isolation,
owner restart, stale-route withdrawal or desktop compatibility. A changed
gateway refuses admission but an already running app can still use a
stale copy. M3 requires controlled quiescence for teardown. Discard the
overlay on uncertain state; never delete the ledger to retry a mark.

Review the privilege boundary, resource reservations and protected record
format before the first write. Implement one owner, one policy and one
verified generation. Record allocation before exposure. Prepare owned
dual-stack routing state, pin the socket-create link and initialized hash
map, verify their relationships and serialize admission with publication.
Place the exact child before exec. Refuse partial state; never retry as
`host`. Include verified cleanup from the first trial.

**Exit:** the normal binary steers non-root TCP, connected UDP and first
`sendto` traffic on IPv4, IPv6 and mapped IPv4. Check peer ingress, source
and replies, mixed destinations on one socket, LAN, loopback, scoped traffic,
ordinary and `host` VPN controls, denials and each single-family case.
Restart the broker with the app running. Verify fresh sockets during downtime
and after restart. Inject partial setup failures and compare inventories.

## M4 — Live routes and supervised recovery

**Result:** [Integrated guest evidence](OUTAGE.md#integrated-m4-results).
The normal binary passed 63 suite checks and three isolated destructive
trials per build, with and without CGO. Go unit and race tests, vet, builds
and module verification passed. The owner follows one configured interface;
administrative switching remains M5. Rollback baseline: `02b8761`. Reverting
code does not retire kernel objects. Discard uncertain guest overlays.

[Owner outage trials](OUTAGE.md)
reproduced stale next-hop use with the normal M3 binary and tested
alternative lookups. No tested option met both arbitrary uplink selection
and continuous freshness without another source of authoritative routes.
The [lease trials](OUTAGE.md#option-b--route-local-deadlines) bounded
authorization at a kernel hook, not delivery of already queued packets.
Follow the [lease contract](ARCHITECTURE.md#policy-manager-failure)
without requiring new network-manager configuration.

Reconcile on startup, kernel notifications and periodic rescans. Follow
gateway and source changes without pinning addresses. Handle device
replacement, route loss, RA extension, shortening, expiry and restoration.
Supervise the owner independently of the broker. After restart verify the
boot-scoped record, kernel identities and inventory before reopening
admissions; the test harness must not supply missing authority.

Attach `LWT_OUT` only to owned direct defaults. Target 250 ms renewal.
Prove no authorization at or after the earliest supporting observation
plus one second, or an earlier upstream deadline. Test delayed validation,
missing lease state, owner suspension, suspend/resume and generation
isolation. If enforcement cannot be verified, refuse rather than silently
stretching the deadline. Keep the [user-facing limits](../../README.md#what-happens-if-the-network-changes-or-the-policy-owner-stops)
current when shipping the feature.

**Exit:** change networks on the same interface while the broker is down;
separately kill the owner and change the network during the outage. Test
fresh and retained sockets, including the interval before recovery. Verify
expiry drops traffic through the expired path without implicit retry,
distinguishing packets already past the check from new authorizations.
Verify selectors are reconciled, correct service resumes after verification,
and lost or corrupted records do not trigger adoption. No one-second
recovery guarantee is implied.

## M5 — Live switches and interrupted operations

**Result:** [Switchable guest profile](../../README.md#switching-the-guest-policy).
Both builds passed 91 checks in fresh Ubuntu 26.04 overlays. The same
application, broker and owner survived A → B → A with dual-stack and
IPv4-only B. Socket marks, peer ingress, source addresses, marked lookups,
owner status and new admissions agreed. Old descriptors retained their
marks even after slot reuse. The fixture forced read-only staging failure
and busy retirement pins, then verified retry and slot reuse. Killing the
worker at the same `switch-prepared` checkpoint on either side of publication
and allowing leases to expire recovered A before publication and B after.
A separate destructive trial replaced the record with identical bytes;
the surviving supervisor refused recovery. See [guest tests](../../tests/guest/README.md).
Rollback baseline `67bc569`; discard the overlay, never reset live history.

Stage a second selection with a fresh mark, verify both family decisions,
publish once, and retire old direct lookups before local exceptions. Test
concurrent admissions and socket creation. Reuse routing slots only after
verified retirement, never issued marks within a boot.

**Exit:** same running app and broker across A → B → A and a one-family
replacement. Check retained sockets including delayed first use, resource
exhaustion, failure before publication, interruption after publication,
incomplete cleanup and uncertain ownership. Compare status with actual
kernel state and traffic. Verify ordinary traffic and unaffected policies.

## M6 — Release candidate, not desktop activation

**Result:** On Ubuntu 26.04 LTS amd64, kernel `7.0.0-14-generic`,
the [guest runner](../../tests/guest/README.md) passed 95 checks per build
(CGO enabled and disabled, including RTC suspend). Four additional fresh
overlays per build verified refusal on missing, corrupt and replaced records
and on supervisor loss. No virtual NIC was attached. Both regular suites
verified unchanged surrounding rules, routes, nftables and Byway pin/cgroup
names. Unit, race, vet, build and module checks passed.

The normal owner rejected early and late destination rules, masked readers
in both families, unconditional packet-mark writers and mark-dependent
output denials. A more-specific main-table VPN route remained effective.
Guest output counters increased on denied probes without peer ingress.
Duplicate service starts refused; two fresh-mark lifecycles retired cleanly.
A separate manual guest smoke test installed `66ff544`, verified direct
and host paths, then upgraded after retirement, repeated those checks and
removed installed files while retaining both boot records. See the
[operator instructions](../../README.md#manual-upgrade-rollback-and-removal).

Scope is the tested disposable guest, not a packaged desktop release.
No historical state was imported. Hardware roaming, real desktop VPN
compatibility, sustained load and offload coverage remain unverified.
For rollback use a fresh overlay and the M5 baseline `66ff544`.

Run the complete normal-binary guest test from a clean overlay, including
the coexistence counterexamples, supervisor loss, repeated startup and
verified shutdown. Review installation, supervision, upgrades, removal,
operator diagnostics and recovery instructions. Document supported and
unsupported configurations. A desktop Wi-Fi/Ethernet trial with the VPN
running requires separate approval; do not adopt historical state.

## M7 — Desktop compatibility in isolation

**Result:** Both builds passed 102 normal-binary checks each on Ubuntu
26.04 amd64, including guest suspend, plus four independent destructive
trials per build. Linux 7.0 emits a trailing space even for an empty
`Groups:` vector; the strict parser and tests cover both empty forms.
The [desktop fixture](../../tests/guest/desktop.py) verified a non-guest
UID, actual supplementary membership, filtered session data, stale broker
refusal and supervised recovery after switching. The guest TXT responder
distinguished direct and ordinary sources without external traffic.

An additional offline Ubuntu guest ran the [service templates](../../contrib/runit/README.md)
under `runsv` from Ubuntu runit 2.3.0. Missing bpffs refused before issuance;
a private, protected bpffs mount allowed one-shot owner startup, authenticated
status, independent broker restart and verified teardown. This was not a
Void boot test. Unit, race, vet, build and module checks passed.

The AmneziaWG kind was tested with synthetic inventory, **not** a loaded
AmneziaWG module. The wire test uses real WireGuard with synthetic quick-style
hooks. Unknown nft interactions remain individually reviewed assumptions.
Extra RPDB lookups, including lookups into presently empty tables, still
block startup. Real desktop routing, GUI session compatibility and physical
egress remain unverified. Do not equate public IP with interface identity.

Preserve strict v1/v2 behavior. Add a v3 opt-in for real non-root session
groups and local desktop environment. Verify the final child, not only
its request. Check strict defaults, empty and duplicate groups, bounded
refusals, foreground and detached execution, descriptor closure and profile
consistency. Never transfer desktop state through a privileged environment.

Test the same narrow WG/AWG forwarding shape, rejecting unrelated link
kinds and unsupported rules. The upstream [awg-quick Linux script](https://github.com/amnezia-vpn/amneziawg-tools/blob/master/src/wg-quick/linux.bash)
requests `type amneziawg`. Exercise synthetic quick-style rules, real
WireGuard, and a guest-only DNS TXT echo across A → B → A. Run disabled
runit templates against protected bpffs. No desktop mutation, external
DNS, automatic approvals or import of historical configuration.
Rollback baseline `71ece9c`; use a fresh overlay, not a live downgrade.

## M7.1 — Shared gateway and auxiliary routing

**Result:** On Ubuntu 26.04 amd64 (Linux 7.0.0-14-generic), both the
standard and CGO-disabled builds passed 108 checks each and four separate
destructive trials each. Unit, race, vet, build and module checks passed.
M7 had rejected both the denial and the changing inventory. The bridge
garbage-collection and port forward-delay countdowns changed even at idle.
Normalizing volatile bridge telemetry allowed stable review without
ignoring membership, port state or topology changes.

Peer ingress counters and echoed addresses confirmed IPv4 and mapped
IPv4 A → B → A, with native IPv6 still tunneled. A matching foreign
socket received `ENETUNREACH` on tunnel miss. A conflicting future mark
blocked startup. Populating either extra IPv4 table or adding a bridge
stopped new admissions and direct forwarding. With the worker paused
across bridge creation, fresh, retained and delayed sends returned
`EPERM` after 1.1 seconds. Restoring reviewed evidence allowed revalidation.
The guest preserved the foreign rules. This is not a test of the Docker
daemon, AmneziaWG module, physical roaming or workstation activation.

A subsequent temporary desktop trial exposed one hybrid-cgroup bug:
`/proc/PID/cgroup` had both a unified entry and a legacy v1 entry, while
the owner required a single line. The strict parser now requires one
well-formed `0::/byway-guest` entry and tolerates valid legacy lines.
Unit tests cover malformed, duplicate and path-mismatched inputs; the
shared fixture mounts a legacy `devices` hierarchy during its normal-binary
run. Both builds still passed 108 checks each, with unit, race, vet and
build checks passing.

On that workstation, temporary trials with fresh reserved marks completed
verified A → B → A switches: IPv4 selected direct while native IPv6 stayed
ambient; the broker verified admission and routes,
and SafeDNS TXT identities were stable and distinct from ordinary VPN
traffic, with A and B sharing one public identity. All retired marks
remained ambient. Verified retirement restored routes and rules and
removed Byway pins and the cgroup while retaining the protected issuance
ledgers. No permanent service, configuration, firewall, Docker or
AmneziaWG change was made; bpffs was mounted only inside the private
trial namespace. Ledger cleanup remains deferred to reboot, and GUI
applications and sustained load remain unverified.

Exercise the [auxiliary proof](ARCHITECTURE.md#auxiliary-routing-proof)
in the [shared gateway fixture](../../tests/guest/shared.py). Use two
interfaces on one LAN, separate metrics, link-local-only physical IPv6,
real WireGuard, synthetic quick hooks, a bridge and legacy xtables.
Verify ingress and source independently, exercise conflicting and retired
marks, populate empty tables, and change bridge topology during operation.
Do not treat legacy firewall rules as automatically inventoried or accept
changed opaque evidence. Rollback baseline `975c181` on a fresh overlay.

## Verification and rollback

Keep a reviewable commit boundary per milestone and record actual checks
and omissions. Run `go test ./...`, `go vet ./...` and `go build ./...`
on code changes, with race tests for concurrent code. Exercise privileged
behavior only in a fresh disposable guest. Record aggregate results, not
private addresses, configuration or raw diagnostics.

Reverting code is not kernel cleanup. Before publication leave a verified
old policy active; after publication verify the selected generation and
report cleanup separately. Remove only demonstrably owned objects. If
ownership is uncertain, stop mutation and discard the guest overlay.
Never use broad cleanup or reinstall over residue to make a check pass.
