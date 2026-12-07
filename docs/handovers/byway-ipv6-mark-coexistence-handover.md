# Byway — IPv6 mark coexistence follow-up

**Current pointer:** These are historical mark coexistence findings, not
the launcher contract. Resume on `develop` from the
[main handover](byway-development-handover.md) and
[explicit policy launch v4](../explicit-policy-launch-v4.md). The first
prototype implements only `host` and `direct` via opt-in pre-exec
placement. Multiple tunnels and policy-specific firewalling are future
uses of named policies; the audit does not certify their coexistence.

## 1. Assignment and decision

Repository: https://github.com/Z3em/byway

Development context: `ipv6/native-bypass` branch; archive `byway-ipv6.tar.gz`. The supplied handoff identifies commits `b03f2ac`, `c8ea9db` and `03ff65f`; verify the current checkout and subsequent changes before starting.

**Decision:** Continue the guarded native IPv6 socket-marking design. Arbitrary external merging of VPN transport marks and Byway marks is not a mandatory compatibility target and is not a blocker for isolated IPv6 development. Make the IPv6 mark configurable, coordinate its allocation with M1 and existing host policy, and implement bounded compatibility checks. Keep the synthetic merge case as a negative regression documenting the limits of support.

The immediate target is Void Linux, an externally managed full-tunnel AmneziaWG connection, and explicitly enrolled workloads. The architecture must remain protocol-agnostic. No dependency on systemd, a particular VPN manager or a graphical management interface should be introduced.

## 2. Existing implementation and evidence

Read these files first:

- [Original mark investigation brief](ipv6-mark-investigation-handoff.md) — assignment and sanitized audit.
- [IPv6 lab guide](../ipv6-v1.md) — design decisions, lab observations and remaining gates.
- [Guarded BPF fixture](../../scripts/ipv6-sock-create-lab/) — prototype and synthetic mark-writer tests.
- [M1 guide](../m1-v1.md), [lifecycle](../../m1.go), [nftables](../../m1_nft.go), [routing](../../m1_route.go), and [configuration](../../config.go) — existing IPv4 policy and lifecycle.

Facts reported by the supplied archive:

- M1 is an opt-in IPv4 bypass mechanism. It currently leaves native IPv6 on host policy. Its packet-mark allocation is already configurable via `mark` and `mask` (example `0x100/0x300`, not a universal reservation). It sets its reserved bits only when eligible and preserves unrelated bits.
- Native IPv6 needs marking before the first route/source selection in the tested design. Late OUTPUT marking selected the direct route but did not correct the source address. NAT66 is a lab comparator, not the selected design.
- The isolated guest's cgroup socket-create hook sets `0x10000` only for `AF_INET6` sockets whose entire mark is zero; it preserves every existing nonzero mark. This includes IPv4-mapped sockets. TCP, connected UDP and unconnected UDP passed ordinary guarded controls.
- A deliberately injected OR in a single fixture BPF program produced `0x1ca6c` and broke an inverted exact VPN mark exception for off-allowlist IPv6 and mapped IPv4. Full replacement with `0xca6c` preserved the exception. This is a demonstrated mechanism, not evidence that real VPN traffic naturally acquires the merged mark, or that independent hooks execute in the fixture's order.
- The sanitized host audit found `not fwmark 0xca6c/0xffffffff` in both families, full-field UDP conntrack mark save/restore, and no observed bitwise writer. Audit coverage is bounded. The physical uplink had an IPv6 default but only a link-local source, so live direct Internet IPv6 has not been validated.

## 3. Research outcome and supported scope

Representative mainstream implementations were considered, not an exhaustive compatibility certification or market-share ranking.

| Implementation | Relevant mechanism | Implication |
| --- | --- | --- |
| Linux kernel WireGuard | `send4()`/`send6()` independently set the outer flow mark and replace `skb->mark` with the device `fwmark`. | Inner application marks do not normally merge into the outer VPN transport mark. |
| AmneziaWG kernel module | Inspected public source has the same transport assignments and packet scrubbing. | Same conclusion, conditional on deployed-version equivalence. |
| WireGuard-Go / AWG-Go | Separate transport sockets with their own configured mark. | No inherent requirement to merge application and transport marks; complete implementation not audited. |
| OpenVPN | Independent userspace transport sockets; optional `SO_MARK`; conventional full-tunnel routing can use an endpoint route. | No inherent merged-mark requirement. DCO behavior is version-dependent and needs validation if supported. |
| OpenConnect and similar userspace TUN clients | Separate transport and tunnel paths, subject to client scripts and local policy. | No general inherent merge requirement established. |
| Tailscale | Reserves `0x00ff0000` (bits 16–23), including known subnet/bypass values `0x00040000` and `0x00080000`. | Actual mark-allocation coexistence concern: the IPv6 fixture bit `0x10000` overlaps this reservation. Not proof of a runtime collision. |
| strongSwan / XFRM | Supports masked packet mark operations, including preserving existing bits after IPsec processing. | Deliberate merging can be legitimate; advanced policy-based IPsec is a future compatibility target. |

Default-style wg-quick/awg-quick conntrack operations copy whole fields. A full copy can propagate an existing combined mark but cannot construct it from independent values. The observed synthetic collision should not justify rewriting VPN-owned routing policy.

### Three conflict classes

1. **Overlapping allocations:** configurable non-overlapping reservations can resolve these. For example, `0x10000` lies in Tailscale's reserved field; an otherwise unused bit outside that field can be selected instead. No bit is globally guaranteed free.
2. **Compatible masked merging:** disjoint allocations can coexist where all relevant writers and selectors honor their respective masks. Byway should preserve unrelated bits in its packet updates. This does not require the guarded IPv6 socket hook to enroll already-marked sockets.
3. **Incompatible exact-match merging:** moving Byway to another disjoint bit cannot repair `0xca6c | B != 0xca6c` for nonzero disjoint `B`. If such a combined value actually reaches a lookup that requires the exact VPN exception, allocation alone is insufficient. Support detection and documented opt-out, not automatic repair.

## 4. Implementation requirements

### A. Configurable allocation

- Extend the native IPv6 opt-in configuration to accept a nonzero socket mark and explicit reservation/matching mask. Align naming and validation with existing M1 conventions where practical.
- Keep the whole-mark-zero guard: do not change it to a reserved-bits-zero guard or unconditional OR. Preserve existing nonzero socket marks, even when their bits are disjoint from Byway's allocation. Already-marked sockets may therefore remain ineligible for native IPv6 bypass.
- Require unsigned 32-bit values; reject zero mark/mask and marks with bits outside their mask. For the initial socket prototype a single reserved bit is sufficient; decide whether wider fields are needed rather than introducing unnecessary multi-profile machinery.
- Use the selected configuration consistently in BPF instruction generation, routing selectors, diagnostics and the test harness. Do not retain hidden dependencies on the fixture bit `0x10000`.
- Reserve all mask bits, not just set bits in the mark value. Coordinate with M1's allocation, including mapped IPv4 flows. Prefer separate, disjoint reserved fields for the current two mechanisms unless a different scheme is proven safe.
- Treat numeric defaults/examples as local choices, not global reservations. Document Tailscale's range and known conflicts. Do not automatically choose a supposedly free bit based only on the current RPDB snapshot.
- Preserve the existing M1-only and legacy behavior when native IPv6 opt-in is absent. Keep M1 configuration reload semantics unless a separate change is approved. Initially requiring a restart for allocation changes is acceptable and preferable to unsafe live reallocation.

The exact configuration schema and default value remain implementation decisions. This handoff does not prescribe a new section name or universally safe default bit.

### B. Bounded compatibility validation

- Reuse the existing M1 admission/reconciliation model where applicable, while evaluating both IPv4 and IPv6 because the socket mark can affect mapped IPv4.
- Validate owned rule priorities, table IDs, mark reservations and relevant existing RPDB selectors before enabling native bypass.
- For a plain inverted VPN mark-only selector, check that unmarked traffic and traffic carrying only the configured IPv6 mark have the same selector result when the Byway lookup misses. Preserve the existing M1-specific checks; this invariant alone is not sufficient for M1 masked updates or compound selectors.
- Identify conflicts with observed mark masks and known active reservations. Distinguish an intentional compatible selector from an incompatible allocation. Report the address family, selector/reservation and reason for rejection where possible.
- Inspect or document the need to inspect relevant nftables/iptables, conntrack, tc and effective cgroup BPF mark writers. Do not claim to prove compatibility with arbitrary program behavior or undiscovered writers. Distinguish enforced admission checks from operator audit prerequisites.
- Revalidate relevant observed policy and topology changes using the existing reconciliation design. Fail safely when the supported configuration becomes incompatible. Do not mutate third-party rules or marks to force admission.
- An IPv6-only incompatibility should leave the existing M1 IPv4 behavior intact if it remains independently valid. Unusable direct IPv6 must withdraw native IPv6 eligibility and retain host policy, not imply VPN-only enforcement.

### C. Lifecycle boundaries

- Retain explicit enrollment and restricted off-link IPv6 destination scope for the prototype. Do not silently enable automatic enrollment or generalize an allowlisted test into universal IPv6 bypass.
- Keep direct-source and route availability checks. A default route with only a link-local source is not sufficient for the intended direct Internet path.
- Detaching the hook does not remove marks from existing sockets. Establish what happens to previously marked sockets when routes/rules are withdrawn or allocation changes. Avoid reusing an old reservation while residual sockets can interfere with new policy; document limitations and safe restart/relaunch procedures as needed.
- Preserve local/connected/host-policy traffic, desktop privileges and externally managed VPN lifecycle.
- Do not introduce NAT66, DNS enforcement, automatic process classification, kill switches or connection migration as part of this follow-up. Those are separate project features. Fallback to host policy is not a kill switch.

## 5. Work sequence and acceptance gates

### Step 1 — Review and design

Inspect the current branch, compare it with the archived state, and determine what has already been implemented. Identify how the mark is generated and consumed and how M1 admission, ownership and recovery can be reused. Propose the config schema, defaults, supported selector checks and lifecycle behavior. Explicitly identify what cannot be checked automatically.

### Step 2 — Isolated implementation and regression

Use the existing disposable namespace/offline guest fixtures. Extend them rather than discarding established controls.

| Test | Expected outcome |
| --- | --- |
| Non-default valid mark allocation | Configured mark observed on fresh eligible sockets; correct masked lookup and source selection. |
| Invalid mark/mask values or overlapping M1 reservation | Refused with actionable diagnostics; no partial activation. |
| Existing nonzero socket mark | Preserved exactly, even if unrelated to Byway. |
| Ordinary off-allowlist IPv6, native IPv4, mapped IPv4, local/connected traffic | Retain intended host policy unless independently selected by M1. |
| Native IPv6 TCP, connected/unconnected UDP | Selected flows reach direct peer with correct source and no NAT66. |
| M1 plus IPv6 prototype active | Correct dual-stack routing and combined Byway bits where applicable; unmanaged control unchanged. |
| Tailscale-like reserved-mask conflict | Known overlap rejected or explicitly prevented by compatible configuration; test a disjoint allocation. |
| Compatible masked selectors | Independent allocations coexist; no unrelated bits overwritten. |
| Injected exact-match OR collision | Retain negative regression: reproduce incompatible selector behavior; do not make Byway repair it. |
| Full replacement and seeded exception controls | Verify actual socket mark and intended selector behavior. |
| Direct route/address withdrawal, policy drift, hook detach and reactivation | Fresh flows fall back or restore correctly; report behavior of previously marked sockets separately. |
| M1-only / legacy configuration | No regression from new optional IPv6 configuration. |

### Step 3 — Real-tunnel coexistence regression

Before production opt-in, extend the isolated test environment with a real WireGuard tunnel and, if feasible, the relevant kernel AmneziaWG version. Use ephemeral credentials and synthetic endpoints. Check outer IPv4 and IPv6 UDP mark assignments, default-style conntrack save/restore, marked inner traffic routed through the VPN after an allowlist miss, ordinary unmanaged traffic, M1+IPv6 coexistence, and tunnel reconnect/route-cache invalidation. Retain deliberately injected merge as a negative control. Use kernel tracing or guest-local nftables instrumentation; packet captures alone cannot expose internal skb marks.

OpenVPN and Tailscale runtime tests are desirable for future compatibility claims, not prerequisites for continuing the current isolated AWG-oriented prototype. Do not claim support for untested implementations.

### Step 4 — Production admission (separate approval)

Record the actual kernel and VPN implementation/version, sanitized routing/firewall policy, mark reservations and usable direct IPv6 source. Validate the selected allocation against both address families. Do not enable direct IPv6 on the current workstation until a usable uplink source is available and the relevant acceptance gates pass.

Escalate merged marks to a blocker only if ordinary supported VPN traffic actually receives a conflicting combined mark at a relevant routing decision, or the real-tunnel or dual-stack regression fails without deliberate external mark injection. An arbitrary custom mark writer that violates the documented contract is an unsupported configuration, not a reason to redesign the core mechanism.

## 6. Deliverables and working boundaries

Return a concise source-based review, proposed configuration and compatibility contract, changes/tests if authorized, and a summary of remaining limitations. Separate verified results from assumptions. Preserve the project's existing milestone structure and update IPv6 documentation to reflect the decision.

Begin with checkout inspection and design review. Isolated implementation and tests may proceed after the design is accepted; do not assume authority to install a service, change live networking, modify VPN settings, inspect private keys, push changes or deploy production policy. Use the existing isolated test environment for experiments.

## 7. References and evidence limitations

- Linux WireGuard: https://github.com/torvalds/linux/blob/master/drivers/net/wireguard/socket.c — `send4`, `send6`.
- AmneziaWG: https://github.com/amnezia-vpn/amneziawg-linux-kernel-module/blob/master/src/socket.c — inspected blob `9036e4d9f2325575a6b2af24b5fbf55816360ca5`.
- AmneziaWG packet reset: https://github.com/amnezia-vpn/amneziawg-linux-kernel-module/blob/master/src/queueing.h — inspected blob `f868b4216c1646360e70396a6282ec4762c6434d`.
- WireGuard tools: https://git.zx2c4.com/wireguard-tools/tree/src/wg-quick/linux.bash — full-tunnel rules and conntrack mark copies.
- Tailscale source: https://github.com/tailscale/tailscale — search the Linux firewall mark constants and reservation mask (`0x00ff0000`).
- OpenVPN manual: https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual.html — `--mark`, `--redirect-gateway`.
- strongSwan documentation: https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html — `mark_in`, `mark_out`, `set_mark_in`, `set_mark_out`.

The research compared representative public implementations. It did not establish the installed AWG revision, reproduce the archived experiments, or certify every commercial VPN client. Revalidate exact source versions when making production compatibility claims. No new runtime tests or repository changes were performed for this handover.
