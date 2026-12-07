# Independent investigation: Byway IPv6 marks and the VPN exception

**Historical brief.** See the [completed mark findings](byway-ipv6-mark-coexistence-handover.md)
and [main handover](byway-development-handover.md) for the current state.
The [v4 prototype](../explicit-policy-launch-v4.md) adds protected matching
only for explicit Byway launches; an ordinary exec is not a match request.
The original mark questions below do not authorize deployment or
multi-tunnel support.

## Assignment

Use substantial web search to independently assess whether Byway's proposed
IPv6 socket mark can realistically interfere with the VPN transport's exact
mark exception. Separate behavior on the audited configuration from failure
that requires a custom mark-combining rule. A deliberately injected lab
collision is not evidence of a live bug.

This is research only, **not a blocker for continued isolated IPv6
development**. Inform production compatibility and rollout. Do not install
anything, modify VPN/firewall/routing policy, run privileged live probes, or
inspect secrets, private configurations or raw workstation logs. Use the
sanitized observations below. If a runtime test would resolve material
uncertainty, propose an isolated test for separate approval.

## Verified starting evidence

- M1 leaves native IPv6 on host policy. The candidate adds a cgroup v2
  socket-create eBPF hook for explicitly placed workloads. It sets
  `0x10000` only on initially unmarked `AF_INET6` sockets and preserves
  nonzero marks. `AF_INET6` includes IPv4-mapped sockets.
- Pre-lookup marking selected the right direct route and source in the
  isolated IPv6 lab. A late nftables OUTPUT mark selected the direct
  route but retained the wrong source. NAT66 worked as a comparator, not
  the chosen fallback.
- In an offline Ubuntu guest the real guarded hook passed native IPv6
  TCP, connected UDP and unconnected UDP. Ordinary host-policy controls
  and connected/link-local, native IPv4 and IPv4-mapped paths were observed.
  Fresh sockets fell back after withdrawal and were unmarked after detach.
- The fixture deliberately wrote marks before or after the guard as
  instructions in **one test BPF program**. An existing `0xca6c` exception
  and an unrelated nonzero mark were preserved. Replacing with `0xca6c`
  also preserved the exception. Deliberately OR-ing in the exception
  produced `0x1ca6c`, missing the exception for off-allowlist IPv6 and
  mapped IPv4. This proves the mechanism, not the presence of a real
  merge writer or the execution order of separate hooks.
- The read-only audit found an inverted exact VPN exception in each
  family (`not fwmark 0xca6c/0xffffffff`); zero and `0x10000` alone matched
  those rules the same way. Visible nftables UDP rules saved
  `packet mark → conntrack mark` in POSTROUTING and restored
  `conntrack mark → packet mark` in PREROUTING as full-field copies.
  No bitwise mark writer was reported. The iptables frontends reported
  no mark actions; scoped tc queries showed no filters, and BPF queries
  showed no recognizable attachment IDs. This is snapshot evidence, not
  exhaustive inspection of tc shared blocks, BPF behavior, other namespaces,
  or changes since the audit. A full copy can propagate an existing
  combined mark but cannot form a new one by itself.
- The audited uplink has a main-table IPv6 default but only a link-local
  source. The audit is not a live direct-IPv6 test.

Lab sources are tracked on `develop`: `b03f2ac`
(source-selection lab), `c8ea9db` (real guest hook), `03ff65f` (guarded guest
comparison, archived as `archive/ipv6-native-bypass`). See the
[IPv6 lab guide](../ipv6-v1.md) and
[guest fixture README](../../scripts/ipv6-sock-create-lab/README.md).

## Research questions

1. **Inner traffic vs. encrypted outer transport.** Trace where `sk_mark`,
   `skb->mark`, the outer route lookup's flow mark, and the configured VPN
   `fwmark` come from in Linux WireGuard and relevant AmneziaWG implementations.
   Can an inner application's mark reach the actual outer lookup, or is the
   outer mark set independently/replaced? Check both families. Don't assume
   upstream and forks or userspace drivers behave identically.
2. **Full-copy save/restore.** Trace ordinary `wg-quick`-style UDP rules
   and conntrack/routing order. Can those copies alone form the combination,
   or only propagate a value originating elsewhere? Could an ordinary
   conntrack entry transfer a mark between flows that matter here? Identify
   which conclusions depend on selectors the sanitized audit omits.
3. **Where a genuine collision would originate.** Find realistic examples
   of masked/bitwise nftables or iptables actions, tc or BPF programs, a
   tunnel preserving or merging an inner mark, or overlapping runtime
   policy changes. Separate common defaults from customization. Explain
   when IPv4-mapped sockets affect IPv4 routing despite an IPv6-only lookup.
4. **Distinguish failures.** A combined mark can make the exact VPN
   exception fail; a full replacement can erase the Byway bit. Identify
   which traffic or path changes, what the operator would see, and whether
   a late packet-mark change is read by the relevant lookup at all.
5. **Compatibility gate.** What should production opt-in require:
   documentation, targeted audit, isolated regression, or an admission
   check? What concrete finding would make it a blocker earlier? Do not
   recommend VPN changes, NAT66, or a broad guarantee without evidence.

## Search guidance

Start with primary sources; cite exact file/function and version or commit:

- Linux: `struct bpf_sock` mark access at `BPF_CGROUP_INET_SOCK_CREATE`,
  IPv4/IPv6 flow and RPDB lookup, mapped UDP/TCP, and socket-to-packet
  mark propagation.
- Linux WireGuard `drivers/net/wireguard/socket.c`, transport route caches
  and UDP tunnel sending; compare public AmneziaWG source and release notes.
- `wireguard-tools` `src/wg-quick/linux.bash`, the inverted mark rules and
  generated UDP conntrack-mark save/restore rules.
- Netfilter/nftables docs and code for `meta mark`, `ct mark`, route hooks,
  conntrack attachment and restore order. Check maintainer discussions,
  kernel commits and concrete issue reports for counterexamples.

Cross-check summaries against code, note distro/version differences,
and ask for a sanitized variant/version if needed instead of a private
configuration. Don't invent a probability from the available evidence.

## Deliverable

Return a verdict for the audited/default-style setup with a confidence
statement; a small table or path diagram showing the mark at each important
lookup or write for an ordinary app flow and VPN outer traffic; concrete
counterexamples labeled observed, documented elsewhere, or hypothetical;
and a recommendation (prototype follow-up, production guard, or actual
blocker), with the smallest proposed test and what result would change it.
Return the brief only. No repository changes or deployment.
