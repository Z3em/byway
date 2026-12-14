# Personal Byway: architecture review v1

**Status:** `develop` is historical evidence, not the successor's
implementation branch. The [v4 best-effort profile](../personal-direct-v6.md)
remains the tested implementation. The successor experiment and any
migration are not yet authorized.

**Product purpose:** Byway is a Linux desktop tool for overriding the
system's default network interface selection for specific apps without
changing the default for other apps. Bypassing a full-tunnel VPN is the
primary validation scenario, not the definition of the tool.

**Successor requirements:** direct support for both IPv4 and native
IPv6, and [live uplink changes](personal-mvp-live-uplink-v2.md), are
required from the first release. V4's native IPv6 denial and reboot-only
uplink change are historical behavior, not the successor's contract.

## What we know

| Area | Evidence and limits |
|---|---|
| Launch | The personal CLI can launch administrator-configured programs as the desktop user, pass literal arguments, relay foreground streams, and return the app’s exit status. Detach is explicit. The desktop `host` SafeDNS baseline returned a result. |
| Shared IPv4 | The v4 desktop SafeDNS canary returned the expected direct public address while the VPN was running. The user confirmed the query on the configured Wi-Fi interface by packet capture. Offline, the normal build also carried bare TCP/UDP and tunneled traffic over the same link and IPv4 source. No spare address, Byway NAT or `notrack` was needed. |
| Firewall | The strict profile refused existing legacy and native firewall state even when the rules did not conflict with this query. V4 permits coexistence under an administrator contract, not certified firewall compatibility. An applicable foreign drop still blocked direct traffic in the smoke. The desktop's socket-local XFRM entries required a separate, narrow fix; global and unknown XFRM policy and IPv4 XFRM state still refuse startup. |
| Stop and restart | Guard tables, routing rules and the classifier cgroup survive a stop, but the BPF socket-marking hook does not. Old marked sockets can continue while their route stays valid; new sockets in that group can be blocked. The next daemon refuses the leftover state. The wired test reached that refusal, so no wired egress is established. |
| Retirement | An empty cgroup does not prove absence of sockets passed elsewhere. TCP `TIME_WAIT` and request sockets can retain marks, and an asynchronous firewall path can retain or reinject a packet after a socket dump. These findings do not establish that the workstation has such a queue; they establish why the proposed socket-only cleanup would not prove a general guarantee. |
| Pre-fork | Local `upstream/master` at `265a45f` uses an nftables output-route mark and an IPv4 policy route; it does not mark new sockets with BPF or gate on foreign firewall inventory. It treats shared-interface routing as best effort and reconciles its own state. It discovers and moves matching processes, has no equivalent foreground CLI, and its name-based recovery does not prove exact ownership. |

These are separate requirements: **same-uplink daemon restart with
running apps**, **stop after apps exit and restart on a different
uplink**, **crash recovery**, and **live switching of running apps**.
The first two are the usability problems raised by the desktop test.
Solving one does not prove the others.

## Options to compare

- **Thin fork from pre-fork upstream.** Use a daemon-independent,
  packet-time routing policy with explicit configured launches, rather
  than upstream’s process scanning and adoption. Keep the existing
  firewall authoritative. Prove source selection and wire behavior
  with a VPN route present; copying the old route-chain rule is not proof
  it works on the desktop.
- **Clean extraction of the proven v4 path.** Preserve the tested
  launch and shared-IP data path, but redesign state ownership, restart
  and retirement. Retaining the socket mark also retains the retirement
  problem; fewer files alone would not fix it.
- **Continue on `develop`.** Preserve the strongest existing checks and
  add a restart mechanism in place. This minimizes initial porting,
  but keeps the accumulated compatibility and verification machinery
  in the MVP's implementation path.

In any successor, keep the test set proportional: focused tests for
argument boundaries, authority and lifecycle semantics, plus a small
reusable normal-binary wire test and the desktop canaries. For example,
`personal_direct_discover_test.go` is a unit-test suite, not a privileged
fixture; it still need not be carried wholesale if its implementation
does not carry forward. The tagged direct fixture, long synthetic wire
script and diagnostic scripts are research assets, not an automatic
porting list.

## Pre-fork baseline investigation

The exact local upstream commit `265a45f` built from an untouched source
export using cached Go dependencies (`GOPROXY=off`). `go vet`
passed, `go test` reported no test files, and `-h` showed only the
daemon's `-config` option. No upstream network or lifecycle test has run.

- Enrollment is system-wide by exact `/proc/PID/exe` path. It scans
  already-running processes and moves matches after exec, not before.
  Normal stop deletes the Byway nft table and policy route and moves
  the cgroup's processes to the **root cgroup**, not their original
  service cgroups. A browser-wide desktop test would therefore change
  more than routing. A process rescan on restart also does not prove
  that old sockets follow the re-enrolled process.
- The fixed resources are `inet byway`, IPv4 routing table `100`,
  RPDB priority `32765`, mark `0x100`, and `/sys/fs/cgroup/byway`.
  The daemon can replace a route or adopt/replace its reserved nft name
  without the ownership proof expected in a clean fork. Test it in
  isolation first, not alongside another Byway instance.
- On Linux v6.12, an [nftables IPv4 route chain][route-chain] calls
  [`ip_route_me_harder`][route-lookup] after a mark change. The second
  lookup can retain the source already present in the packet; it does
  not rewrite that header to the ordinary uplink IPv4. Verify the
  actual packet source and TCP/UDP replies when ambient routing picks
  a different source. Seeing the packet on the desired interface is
  necessary but not sufficient.

[route-chain]: https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nft_chain_route.c#L16-L50
[route-lookup]: https://github.com/torvalds/linux/blob/v6.12/net/ipv4/netfilter.c#L21-L59

## Preservation and next decision

The current working directory is `develop` at `63f44f1`, with substantial
modified and untracked work. A branch pointer alone would not preserve
it. Before any move, preserve and verify that work separately; leave
the current checkout intact and use a separate branch and worktree for
an approved experiment. Do not delete, reset, rewrite or publish the
old branch as part of choosing an architecture.

## Recommended experiment, pending approval

Start from `265a45f` and try the thin fork first. Keep routing policy
separate from the launcher: an administrator provisions the active
uplink configuration, and the launcher verifies it before
releasing an app. Stopping the launcher closes new admissions but does
not turn off routing for already-launched apps. Restarting on the same
verified configuration should allow those apps to keep using direct
routing, including opening fresh sockets. Reattaching foreground I/O
or recovering an app's exit status across restart is not promised.
Missing, partial, replaced, or drifted state blocks admissions; a name
match is not ownership evidence.

**Accepted profile boundary:** the administrator selects a physical
interface, not a network. No addresses, gateways, prefixes, SSIDs,
or address-family settings are required in the direct profile. The
system network manager continues to own association, DHCP, IPv6
router advertisements, addresses, and DNS. Byway owns only its app
classification and routing policy. When the same interface joins
another network, Byway follows its current valid routes and reports
family availability without requiring reconfiguration. It must not
keep using a stale gateway, and existing connections may break when
their source address changes. Selecting another interface is the
explicit reconfiguration.

Preserve explicit, no-sudo invocation for administrator-configured
apps. Enroll the new child before exec, not other running processes.
The user accepts that a browser may hand off to an already-running
instance outside Byway; that instance stays on its existing policy.

The earlier clean-boot and closed-app-only proposals were superseded.
See the [live uplink contract](personal-mvp-live-uplink-v2.md) for
what a successful change means for new sockets and existing flows.

The lifecycle candidate is a privileged policy owner independent of
the launcher. Each uplink configuration gets a fresh reserved mark
from a bounded pool; marks are not reused in the same boot. A
completed handoff retires the old mark rather than assigning its
packets to the new direct route.

**Accepted retirement behavior:** follow the `wg-quick down` model:
withdraw the old Byway direct policy without adding reject rules for
retired marks. Late packets may fail or follow the remaining system
routing and firewall policy, including the VPN or the new physical
uplink if ambient routing selects it. A fresh mark keeps residual old
marks from selecting the new Byway direct rule; it does not guarantee
where ambient traffic goes. Leave the VPN and foreign firewall rules
untouched. Mark compatibility with ambient policy remains a design
and verification requirement.

The policy owner and bounded reservation are still implementation
proposals. A resident reconciler is not assumed to be necessary.

The first technical gate is packet source selection **in both
families**. A route chain may reroute output after the socket has
already chosen the ambient source. Earlier
[IPv6 evidence](byway-ipv6-mark-coexistence-handover.md) observed that
failure with late marking; an early socket mark passed limited
synthetic controls. The exact upstream binary installs only IPv4
policy routes and is not a candidate dual-stack backend unchanged.
Show actual IPv4, native IPv6 and mapped-IPv4 TCP/UDP with the correct
physical source, and re-test fresh sockets across a launcher restart,
with ordinary VPN traffic and an applicable firewall drop as controls.
Keep launch authorization and exact placement. The early classification
mechanism, its lifecycle, and the behavior when only one family is
usable are design decisions still to be made.

The candidate to test is one guarded mark at socket creation, shared
by distinct IPv4 and IPv6 policy lookups. Preserve nonzero marks and
leave ordinary traffic and foreign verdicts alone. The administrator
would provision the classifier independently of the launcher so the
same app can open fresh sockets during a launcher restart. Let the
kernel select the ordinary IPv6 source, including temporary addresses;
accept an RA-learned link-local next hop, but do not mistake a
link-local-only source for Internet readiness. Loss of an RA default
must not leave Byway using a stale copied route. None of this is
verified for the successor.

Dual-stack is a product capability, not a requirement for every
network: `direct` needs to work when only one family is available.
The proposed default is to use each verified family and report the
effective policy before release, for example `IPv4 direct; IPv6
ambient (no usable uplink route)`. Leave a positively unavailable
family under ambient policy only if Byway's mark is verified not to
change its routing. Refuse when neither family is ready or when
policy conflict, ambiguous ownership, or failed readback prevents a
safe determination; don't describe those as simple network absence.
Best effort on packet-path faults after release remains separate
from reporting the initial policy. This is not permission to add a
second direct family to running apps without a verified transition.

No experiment, branch or migration was approved by this review.
Desktop activation, the wired canary, and any change to live policy
remain separate.
