# Byway successor handoff — v1

This branch starts from `master` at `265a45f` (also the recorded
pre-fork `upstream/master`). It is a clean starting point, not the
successor implementation. The inherited README and code describe
pre-fork behavior. See [Architecture v1](ARCHITECTURE.md) for the current
design. The contract and proposals below are the original handoff snapshot.

## Historical record

`develop-old` preserves `develop` at `63f44f1`. The original checkout
also preserves its modified and untracked personal CLI work **in the
working tree**; it is not recoverable from that commit alone. Do not
reset or remove that checkout to retrieve the following references.
Committed history is inspectable with `git log master..develop-old`.

| Work on `develop-old` | Evidence and limits |
|---|---|
| M1 IPv4, M2 explicit launch, native IPv6 | The historical handover indexes live M1 IPv4 HTTPS and UDP, guest M2 launch/placement, and isolated IPv6 source, route-loss and WireGuard coexistence research. Native Internet IPv6 direct on the workstation was not established. |
| Protected launch research v4–v11 | Disposable guest work progressed through exact authorization and placement, policy and process-lifecycle checks, routed first-packet evidence, and a fixed desktop download through the normal daemon. These were bounded experiments, not production app or desktop compatibility claims. |
| Personal `host` and foreground CLI | Configured non-root launches, literal arguments, foreground pipes and exit status, and explicit detach were exercised. The user confirmed the desktop `host` DNS baseline. |
| Personal `direct` profiles | Dedicated IPv4 and strict shared IPv4 passed isolated wire checks. Strict v3 rejected existing desktop legacy/native firewall state. Best-effort v4 tolerated that state under an administrator compatibility contract without modifying it. The normal guest binary passed same-link TCP/UDP and tunnel controls, and an applicable foreign drop still blocked direct traffic. |
| Desktop v4 | The user reported the expected direct IPv4 in the SafeDNS result and confirmed physical Wi-Fi egress by capture while the VPN was running. The gateway fix constrained discovery to the selected interface. A separate XFRM fix admitted recognized IPv4 socket-local policies while continuing to refuse global policy or IPv4 XFRM state. Wired egress was not tested: a restart hit retained state first. |
| Lifecycle dead end | Stopping the daemon detached the socket-marking hook but retained nft guards, routes and the classifier cgroup. New sockets could be blocked and startup refused the residue. An empty cgroup does not prove socket retirement; transferred FDs, TCP control state and delayed packets make that a poor basis for recycling marks. This old implementation is historical evidence, not the next implementation line. |

Archive paths (relative to the `develop-old` checkout, **not** to this
file): `docs/handovers/byway-development-handover.md` (milestones and
evidence index), `docs/handovers/byway-ipv6-mark-coexistence-handover.md`
and `docs/ipv6-v1.md` (mark/source research), `docs/personal-cli-mvp.md`,
`docs/personal-cli-foreground-v2.md`, `docs/personal-cli-invocation-v3.md`,
and `docs/personal-direct-v1.md` through `docs/personal-direct-v6.md`
(personal contracts and results). The successor discussion is in
`docs/handovers/personal-mvp-architecture-review-v1.md` and
`docs/handovers/personal-mvp-live-uplink-v2.md`. Some of those files are
in the historical working tree only.

Pre-fork `265a45f` built and passed `go vet` as an untouched source
export; it has no test files and was not wire-tested. Its best-effort
approach is useful context. Its process scanner enrolls by executable
path after exec, its shutdown moves enrolled processes to the root
cgroup, and its route policy is IPv4-only. Late marking can change
egress without fixing the source address; the earlier IPv6 experiment
observed exactly that. Do not mistake this base for a validated dual-stack
backend.

## Accepted product contract

**Byway overrides the system’s default network interface selection for
specific apps without changing the default for other apps.** Bypassing a
full-tunnel VPN is the primary validation scenario, not the definition
of the tool.

- **Explicit launch.** `byway APP [ARG ...]`, no sudo prompt for an
  administrator-configured app. Authenticate the permitted user, place
  the exact new child before exec, and execute the trusted configured
  program unprivileged with literal arguments. Preserve foreground
  stdin/stdout/stderr and the app’s exit status; detach is explicit.
  `host` means ambient policy. Refuse unauthorized or failed launches,
  never intentionally retry them as `host`. No process scanner,
  adoption, or browser-specific workaround. A handoff to an existing
  browser or independent resolver retains that process’s own policy;
  inherited/passed sockets are outside the fresh-socket claim.
- **Interface-only direct profile.** The administrator names the
  physical interface, not its SSID, addresses, gateway, prefixes or
  address families. The system owns association, addressing, DHCP,
  IPv6 router advertisements, and DNS. Byway follows current valid
  routes on the selected interface when it joins a different network,
  without reconfiguration; don't keep a stale gateway. No spare address,
  exclusive uplink, Byway NAT or `notrack`.
- **Dual-stack from day one.** Support native IPv4, native IPv6 and
  IPv4-mapped traffic. Use each verified family and report the effective
  policy before releasing the app. A positively unavailable family may
  stay ambient only when the Byway mark does not change its ambient
  treatment. Refuse neither-ready or uncertain/conflicting state.
  Preserve normal local, connected and scoped link-local treatment;
  refuse ambiguous overlapping policies instead of guessing. A
  link-local IPv6 next hop is normal; a link-local-only host source is
  not proof of Internet IPv6. Allow ordinary temporary source addresses.
- **Best-effort routing, strict authority.** Active traffic may fail or
  follow ambient policy if the direct path stops working. A successful
  launch or switch is not proof of actual egress. Leave foreign VPN and
  firewall policy authoritative; do not make an intended denial stop
  matching, flush rules or conntrack, or silently repair foreign state.
- **Same-uplink launcher restart.** Routing policy and socket
  classification must outlive the launcher. A surviving managed app
  must be able to open fresh sockets during and after a launcher
  restart on unchanged policy; no stream or exit-status reattachment.
- **Live uplink change is day one.** An administrator can switch
  Ethernet ↔ Wi-Fi with Byway and the same apps running, without a
  reboot. Prepare and verify the replacement's effective policy before
  one cutover for new eligible sockets. A socket created before the
  cutover can get the old policy; one after gets the new policy, not a
  half-installed mix. An intentionally one-family replacement is valid
  if reported. Ordinary launch rights do not grant reconfiguration.
- **Retire like `wg-quick down`.** Withdraw the old direct selectors
  without adding reject rules. Old connections need not survive and
  may fail or follow the remaining ambient route and firewall,
  including a VPN or the new physical uplink. Old packets must not
  gain the new *Byway* route by retaining their old mark. Do not move
  or restart apps or promise TCP/QUIC migration.
- **Report partial outcomes honestly.** Before cutover, report the old
  policy as active only if verified. If the replacement is verified
  active but old cleanup failed, report both. If the active policy is
  uncertain, say so. No claim that all kernel operations are atomic.

## Candidate design and next gate

1. Use a separate administrator-controlled policy lifetime and a small
   configured launch broker; the launcher does not tear down the
   dataplane on exit. Test one early, independently owned cgroup
   socket-create classifier with distinct IPv4 and IPv6 lookups.
   Preserve existing nonzero marks. Keep the new launch path explicit,
   not upstream's automatic enrollment.
2. Prototype distinct reserved marks for successive policy generations,
   never reused in the same boot, and a verified single publication
   point. The allocation size, tracking and recovery mechanism are
   **proposals**, not commitments. Prove that marks which miss a
   direct lookup (including absent families, local traffic and retired
   marks) preserve ambient behavior in both families, and that foreign
   denials still apply. On uncertainty, do not adopt objects by name
   or guess at policy. Ordinary apps cannot mutate these resources.
3. Prefer live kernel-maintained uplink routing where it meets the
   contract; otherwise prove a small policy owner can track link,
   route, address and RA expiry while the launcher is down. Neither a
   resident manager nor forever-copied defaults is a requirement.
   Do not assume a privacy address can be pinned across roaming.
4. Use one reusable disposable test of the normal binary, with two
   uplinks and a distinct ambient tunnel/source. Observe source,
   physical egress and replies for native v4/v6 and mapped TCP/UDP;
   include one-family behavior, local traffic, a foreign drop, and
   unchanged ordinary VPN traffic. Use the same running app for
   fresh sockets across launcher stop/restart and a live A→B→A
   round trip. Exercise route expiry, old-mark ambient behavior,
   cutover failure and ambiguous ownership. Keep only focused launch
   and lifecycle unit tests; do not import historical fixtures wholesale.

If the proposed mark/route model cannot satisfy those gates, revise it
before adding more product surface. If almost all upstream mechanisms
must be replaced, do not retain them solely because this branch starts
from upstream. Build, wire-test and desktop activation are separate
steps; no successor test or activation is implied by creating `dev`.
The old Wi-Fi epoch may require one clean boot before successor use.
Never flush or adopt that residue to make a test pass.
