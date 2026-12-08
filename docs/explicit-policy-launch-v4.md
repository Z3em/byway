# Explicit policy launch — v4 design brief

Status: historical direction, superseded for the launcher boundary by the
[v5 guest prototype contract](explicit-policy-launch-v5.md). V4 superseded the
sudo-centered launch direction in [M2 v1](m2-v1.md) for new work. The
[v3 routing contract](dualstack-explicit-v3.md) and the [verified guest
checkpoint](dualstack-guest-fixture.md) remain the backend and test history;
neither demonstrates the launcher or protected matching described here.

## Launch contract

Protected pre-exec placement is an **opt-in guarantee**, not a requirement
for every application or a change to the default Linux launch path. Use
ordinary launch or keep existing best-effort automatic enrollment for
workloads that do not need first-connection guarantees. When a caller
chooses the protected path, its checks are mandatory: do not skip them
or downgrade a failed request to best-effort routing. A new best-effort
matched-launch interface, if wanted, is separate from this prototype.

| Invocation | Who selects the policy | Result |
|---|---|---|
| Ordinary exec | Nobody in Byway | Retains ambient routing, including any inherited Byway cgroup; no new matching or assignment |
| Matched Byway launch | Administrator's protected config, after the daemon verifies the target | No caller sudo or policy override; the privileged daemon performs the authorized placement |
| Explicit assignment | Caller through a separate sudo-gated path | Daemon validates the requested policy and placement before exec; ordinary matched launches cannot use this path |

```text
Opt in → pending (payload has not executed) → authorize and verify policy
                 ├─ failure or timeout → refuse; no inherited/host fallback
                 └─ success → place only the launch task → exec as the caller
```

Pending is a **pre-exec hold**, not a running app behind a temporary packet
drop rule. The launcher can initially inherit a parent's cgroup, but the
payload starts only after verified placement. The parent stays put. Any
child can opt in again: the caller chooses an approved target, not its
policy. A plain child still inherits. An approved child mapped to `host`
can leave a `direct` parent's group through this same verified launch
boundary. `host` means the existing system policy, not forced `main` or
necessarily a VPN. Historical M2's `default` means `host`, not pending.

A protected config is not, by itself, proof of target identity. The
prototype should bind the decision to the authenticated user and the
executable that will actually run. Start with fixed configured targets and
constrained arguments, not arbitrary commands via a privileged launcher.
A caller can select among approved targets and thereby get their configured
policies; this is not application-level authentication of the caller. A
shared interpreter, plugin loader, or game runtime is not necessarily the
identity of what it runs. The general target identity, argument and
environment rules, transport, and sudo grant still need design review.

## Policy model and prototype boundary

Use **named policies** so an application is not hard-wired to “bypass
the VPN.” The first opt-in prototype implements only `host` and `direct`.
Later, a policy can select an externally managed tunnel or interface and
apply egress restrictions; several policies can share a tunnel or use
different tunnels concurrently. Routing chooses a path for allowed traffic;
firewall policy decides what may leave. Neither selects or manages VPN
credentials. Marks, priorities, and rule ownership must be checked before
policies coexist.

**Refusal to start is not a post-exec kill switch.** A verified unavailable
family may follow host policy only where the selected policy deliberately
allows it. Loss of trustworthy evidence is not ordinary unavailability:
close admission and handle owned effects according to the lifecycle
contract. Later strict policies must define behavior on route loss, daemon
death, both families, and allowed local traffic, DNS, and loopback. A
pre-exec hold does not cover inherited or passed sockets, already running
instances, or requests relayed over IPC by a service in another cgroup.
Do not claim established-flow migration.

Keep the legacy process watcher unchanged; matched launch does not scan or
reassign unrelated processes. Build the prototype first with quick smoke
checks, then run the full suite against the actual entry point in a
disposable guest. Include an ordinary launch of the same target, a nested
authorized `direct` → `host` launch, and refusal without exec on a missing
or unauthorized match, unready policy, or timeout. Verify first connection
egress at the peer and cleanup independently. No workstation activation,
sudoers installation, or broad launcher authorization is implied.

## Performance and diagnosis

No overhead numbers have been measured for this design. Matching, IPC,
readiness checks, and cgroup placement are launch-time work, so repeated
short-lived launches are the first place latency could show. Some extra
startup latency is acceptable; measure it rather than treating it as a
blocker. Keep the launcher and daemon out of the packet path. The backend adds
kernel work: nftables and policy lookup for IPv4, and the guarded IPv6
hook at socket creation plus policy lookup. Larger rulesets, conntrack/NAT,
and event churn can increase costs independently of VPN encryption.

Provide opt-in launch timing in the prototype, with monotonic timings for
authorization/matching, waiting for readiness, placement, and release to
exec. Don't time or trace each packet in the normal path. Report the
launcher's release timestamp as such; an actual exec or first-connection
timestamp needs a workload or peer observation. For repeatable benchmarks,
compare the same workload in ordinary, explicit-host, and direct modes.
Measure launch-to-exec and first-connection latency separately (including
median and tail), and compare throughput and CPU on the same path where
possible. If paths differ, report the end-to-end difference rather than
attributing it all to Byway. Add a many-profile performance check only
when there are multiple profiles. Exact CLI and output format are open.

For diagnosis, provide an on-demand launch explanation and read-only
policy status: correlate a launch ID with the matched target and policy,
selection reason, verified placement, and per-family readiness and reason.
Report refusal and withdrawal reasons without needing packet capture.
Distinguish why a policy was selected, what the kernel state says, and
what a peer actually saw. Keep deeper traces opt-in and bounded; do not
log full argv, environment, or secrets. Useful
failure cases include inherited policy vs explicit host placement,
single-instance or IPC delegation, existing sockets, mapped IPv4, shared
DNS, mark/rule conflicts, and route loss during a launch. Treat an
acknowledged assignment and peer-observed egress as separate evidence.

## Implementation references

- [netleak](https://github.com/MuriloChianfa/netleak#usage) is a reference
  for cgroup v2/eBPF interface steering, descendant inheritance, and
  interface-down blocking. Its privileged caller-selected interface is
  not Byway's protected matched-launch model. Treat its leak-prevention
  claims as hypotheses for our tests, not evidence about Byway.
- [OpenSnitch](https://github.com/evilsocket/opensnitch) is a reference for
  outbound application firewall rules and connection diagnostics.
  Keep the firewall verdict separate from Byway's choice of route, and
  don't assume the two tools' rules coexist without verification.

Use them as design and test references, not dependencies. Review licensing
before reusing code: netleak separates MIT Go code from GPL-3.0-only eBPF/C
code, and OpenSnitch is GPL-3.0.
