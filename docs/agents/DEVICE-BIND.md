# Device binding investigation — v1

**Status: blanket binding breaks local traffic; destination-aware binding
works for fresh connected flows but fails for unconnected UDP.** `dev-device-bind`
explores whether Byway can select an interface without maintaining marks,
routing rules or copies of system routes. The [architecture](ARCHITECTURE.md)
defines the acceptance criteria. The [handoff](HANDOFF.md) records why we
need evidence of source selection as well as egress.

**Reproduction:** The disposable fixture stays on `dev-device-bind`, not
on `dev`. Read its instructions with
`git show 20701bc:experiments/device-bind/README.md`. The research commits
are `de29c09` (native binding), `791c3fe` (cgroup hooks) and `20701bc`
(per-datagram alternatives). Run only in a disposable guest.

## What qBittorrent does

With an interface selected and the optional address unset, qBittorrent
passes a name such as `wlp8s0` to libtorrent. For a listening port of
6881, the settings on Linux would look like:

```text
listen_interfaces   = wlp8s0:6881
outgoing_interfaces = wlp8s0
```

qBittorrent retains a missing interface's name instead of silently clearing
the restriction. Changing the selection schedules session reconfiguration.
libtorrent also responds to IP changes by reopening network sockets.

For outgoing TCP, libtorrent tries `SO_BINDTODEVICE` on Linux. On success
it can bind a wildcard address of the appropriate family and let the kernel
select the source. If device binding fails, the helper tries a matching
interface address instead. Binding a source address does **not** impose the
same output device constraint. UDP has a separate path: a failed device
bind can be logged and cleared before binding the local endpoint. These
paths do not establish a process-wide guarantee.

### Source references

- qBittorrent 5.3.1: [name and address selection](https://github.com/qbittorrent/qBittorrent/blob/release-5.3.1/src/base/bittorrent/sessionimpl.cpp#L3525-L3627),
  [session settings](https://github.com/qbittorrent/qBittorrent/blob/release-5.3.1/src/base/bittorrent/sessionimpl.cpp#L2305-L2371)
  and [interface changes](https://github.com/qbittorrent/qBittorrent/blob/release-5.3.1/src/base/bittorrent/sessionimpl.cpp#L3890-L3926).
- libtorrent 2.1.3: [Linux socket option](https://github.com/arvidn/libtorrent/blob/v2.1.3/include/libtorrent/aux_/bind_to_device.hpp#L40-L64),
  [outgoing bind and fallback](https://github.com/arvidn/libtorrent/blob/v2.1.3/include/libtorrent/aux_/enum_net.hpp#L143-L211),
  [UDP binding](https://github.com/arvidn/libtorrent/blob/v2.1.3/src/session_impl.cpp#L1875-L1892)
  and [IP change handling](https://github.com/arvidn/libtorrent/blob/v2.1.3/src/session_impl.cpp#L2017-L2029).

## M1/M2 results: native `SO_BINDTODEVICE`

Two fresh offline QEMU runs of the guest fixture
on Ubuntu 26.04 LTS, kernel `7.0.0-14-generic`, agreed on the results below.
The guest ran Python socket probes as root, not Byway. Both simulated links
terminate in one peer namespace. Peer input counters distinguish the links
from decrypted WireGuard traffic; replies report the source seen by the peer.
Client IPv4 reverse-path filtering was disabled in the test namespace.

| Test | Result per run |
|---|---|
| Off-link TCP and UDP, IPv4, native IPv6 and mapped IPv4, bound to A or B | Correct ingress, source and reply in 12/12 cases before and 12/12 after enabling the full tunnel. No Byway marks or routing tables. |
| Unbound controls | All six used A before the tunnel and WireGuard afterward. The peer firewall counted and dropped all 18 denied probes, including bound traffic. |
| Loopback | All six unbound exchanges worked. All 12 bound exchanges timed out, including `::1` and mapped loopback. |
| B's connected addresses | All six A-bound probes arrived on A instead of B. A reply is not evidence that the LAN path stayed unchanged. |
| B-scoped IPv6 link-local | Unbound worked; A-bound TCP and UDP returned `EINVAL`. |
| Mixed destinations on one UDP socket | Both bound sockets reached off-link destinations but timed out on `::1`. The unbound socket completed all four exchanges. |
| Listeners | A-bound listeners refused all six probes to B's addresses; unrestricted listeners accepted them. |
| B without global IPv6 or an IPv6 default | Both B-bound native IPv6 probes returned `ENETUNREACH`; unbound IPv6 worked via WireGuard. |
| B without IPv4 addressing or an IPv4 default | All four B-bound IPv4 and mapped probes reached the peer on B but timed out. Unbound probes worked via WireGuard. Do not equate failure with no transmitted packets. |

An early run had an unreliable unbound IPv6 listener control on A. The
final fixture explicitly assigns link-local addresses on both links and
requires the unbound listener controls to pass.

**Conclusion:** selecting the device works for these off-link flows, but
binding every socket is not a default-route preference. Before investing in
lifecycle machinery, test whether selection can depend on the destination
without changing listeners or subsequent sends on a shared UDP socket.
The fixture does not establish desktop VPN compatibility, local DNS behavior,
non-root app compatibility, or behavior under other firewall policies.

## M3/M4: where Linux reads the device

The order of operations matters more than whether an eBPF helper returns
success. In the upstream Linux 7.0 sources:

- For IPv4 UDP, [`ipcm_init_sk`](https://github.com/torvalds/linux/blob/v7.0/include/net/ip.h#L93-L105)
  copies the socket's device into `ipc.oif`. [`udp_sendmsg`](https://github.com/torvalds/linux/blob/v7.0/net/ipv4/udp.c#L1349-L1455)
  does this **before** the cgroup send hook and later uses the copy to
  look up the route.
- [IPv6 UDP](https://github.com/torvalds/linux/blob/v7.0/net/ipv6/udp.c#L1536-L1697)
  similarly fills `flowi6_oif` before the hook. Mapped sends can enter
  the IPv4 path instead.
- [The socket option helper](https://github.com/torvalds/linux/blob/v7.0/net/core/filter.c#L5316-L5340)
  changes socket state, not the current datagram's saved output interface.
  [Changing an existing binding](https://github.com/torvalds/linux/blob/v7.0/net/core/sock.c#L641-L666)
  also requires `CAP_NET_RAW` in the relevant namespace.

Test the first unconnected send separately from subsequent sends. Check
peer ingress even when a reply times out: an interface change can affect
reply delivery without steering the outgoing datagram. Connected UDP is a
separate case because its connect hook runs earlier.

### Guest results: destination-aware binding

Two fresh Ubuntu 26.04 overlays on `7.0.0-14-generic` produced the same
observations. The fixture attached
`connect4`, `connect6`, `sendmsg4` and `sendmsg6` to one guest cgroup.
Policy and ambient clients ran as UID/GID 65534 without capabilities.
The test targeted only the fixture's exact off-link destinations, using
`SO_BINDTOIFINDEX` for B. Family readiness was supplied by the test, not
discovered. The loader remained running throughout each matrix.

| Probe | Result per run |
|---|---|
| Fresh TCP and connected UDP | 6/6 correct paths, sources and replies in each of four phases: before WireGuard, with WireGuard, B IPv4-only, B IPv6-only. Mapped traffic followed IPv4. Unavailable families stayed on WireGuard. |
| Fresh local connections and listeners | 18/18 loopback and LAN exchanges, 2/2 scoped IPv6 exchanges and 12/12 incoming listener probes worked. All six policy probes to the denied port reached the peer's drop rule and timed out. |
| App chose A explicitly | Existing device bindings were preserved (6/6). Binding only A's source address did not prevent B selection: six probes reached B and timed out. Ambient address-bound controls also timed out, without counted peer ingress. |
| First unconnected `sendto` | All three helpers succeeded and the socket index changed from zero to B. **All three datagrams arrived over WireGuard**, not B, and the clients timed out. Ambient controls received replies. |
| One unconnected dual-stack socket | First IPv6 send arrived over WireGuard and timed out. Later mapped and native off-link sends reached B with replies. Both loopback sends timed out despite the hook skipping those destinations. |

All four hooks registered hits. Both runs removed the fixture cgroup.
Native mode was rerun separately with its original matrix results.

**Decision gate:** do not advance this combination of hooks to lifecycle
testing as a complete backend. A successful socket option change is too
late for the first unconnected datagram and persists into unrelated sends.
Any replacement needs to demonstrate correct first-datagram routing and
replies, then alternate destinations on the same socket. This does not
rule out other mechanisms. No application binary, general destination
classifier, live cutover or desktop configuration was tested.

### Can Byway select the interface per datagram instead?

Linux can do this **when the sender supplies the interface**. Two more
fresh guest runs on the same kernel reproduced these comparisons with
WireGuard active and non-root senders:

| Mechanism | Wire result per run |
|---|---|
| Application passes `IP_PKTINFO` or `IPV6_PKTINFO` to `sendmsg` | 3/3 first sends reached B. One dual-stack socket then passed 8/8 alternating A, B, loopback and ambient tunnel probes with the same source port and no device binding. The kernel selected the off-link sources. |
| Cgroup send hook requests `IP_UNICAST_IF` or `IPV6_UNICAST_IF` | The BPF helper returned `-EINVAL` for all three probes. The packets and replies used WireGuard, not B. These would be socket-wide preferences even if supported. |
| Cgroup send hook writes only B's source address | Before the tunnel, all three arrived via A with B's source and got replies. With the tunnel, client output counters showed B's source on `wg0`, none on B, no peer plaintext ingress and no replies. A source is not an output interface. |

Linux reads packet information from the application's control messages
([IPv4](https://github.com/torvalds/linux/blob/v7.0/net/ipv4/ip_sockglue.c#L289-L299),
[IPv6](https://github.com/torvalds/linux/blob/v7.0/net/ipv6/datagram.c#L792-L816)).
The [cgroup socket-address context](https://github.com/torvalds/linux/blob/v7.0/include/uapi/linux/bpf.h#L6869-L6891)
exposes message source addresses but neither the control-message buffer
nor a writable message output index. The [helper allowlist](https://github.com/torvalds/linux/blob/v7.0/net/core/filter.c#L5537-L5587)
does not include the unicast interface options.

Thus packet info is a useful positive control, not a transparent solution
for an arbitrary `sendto` caller. A UDP-only routing backend would still
need early classification, local exceptions, family handling and retirement.
Compare a single early routing-policy implementation against the same tests
before taking on both binding and routing lifecycles. No hybrid was tested.

## Original socket-create hypothesis (not implemented)

Byway does not own the application's sockets and cannot ask it to reopen
them. Linux 6.12 allows a `BPF_CGROUP_INET_SOCK_CREATE` program to write
`bpf_sock.bound_dev_if`, which maps to the socket's `sk_bound_dev_if`
([access checks](https://github.com/torvalds/linux/blob/v6.12/net/core/filter.c#L8755-L8775),
[field mapping](https://github.com/torvalds/linux/blob/v6.12/net/core/filter.c#L9919-L9936)).
This establishes a possible hook, not equivalence to every side effect
of `setsockopt` or proof that the resulting route works.

1. Keep the existing launch contract. Only the configured `direct` child
   enters the policy cgroup before exec. Leave `host` and other apps alone.
2. Resolve the configured name to a live interface index in the relevant
   network namespace. Verify identity, usable families and compatibility.
   The name is configuration; the index is temporary kernel state.
3. Test a launcher-independent hook that reads one published selection
   per eligible new socket and sets the device index before route lookup.
   Leave routes, source selection and firewall verdicts to the system.
4. For a live switch, prepare and verify the replacement before changing
   that selection once. Verify the result. Existing sockets keep their
   binding; changing the selection does not release or migrate them.

Do not assume a resident policy owner is unnecessary. Address changes on
the same device differ from removal and recreation. A stale or reused
index could select an unrelated device. Test both while the broker is down.

## Regression cases for future candidates

**A device constraint is stronger than a default interface preference.**
At socket creation the destination is unknown. An IPv6 socket may later
carry mapped IPv4, and an unconnected UDP socket can serve multiple
destinations. Start with the cases most likely to disqualify a blanket bind:

| Case | Required observation |
|---|---|
| Loopback, connected LAN on another link, scoped link-local | Compare with ambient traffic, including replies. Check local listeners and mixed destinations on one UDP socket. |
| IPv4-only and IPv6-only uplinks | The available family goes direct; the other retains ambient behavior. Test mapped IPv4 separately from native IPv6. |
| Full-tunnel VPN and foreign firewall drop | Confirm physical source, egress and replies for permitted TCP/UDP; ordinary traffic keeps its VPN path and the foreign denial still applies. |
| App explicitly binds an address or device | Record failures and actual routing. Do not silently substitute source-address binding or retry the launch as `host`. |
| Roaming, expiry and device recreation | Check fresh sockets against current addresses and gateways; never accept an unrelated device by index. |
| Restart and live A → B → A | Keep one app running. Check fresh sockets during broker downtime and across publication, old sockets including the return to A, and failed switch reporting. |

Use the same isolated normal-binary test as the mark candidate. If the
simple hook changes local or unavailable-family behavior, document the
counterexample before adding machinery. Compare alternatives against the
same contract rather than weakening it. No desktop activation is implied.
