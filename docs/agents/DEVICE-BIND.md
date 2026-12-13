# Device binding investigation — v1

**Status: source review, not a validated backend.** `dev-device-bind`
explores whether Byway can select an interface without maintaining marks,
routing rules or copies of system routes. The [architecture](ARCHITECTURE.md)
defines the acceptance criteria. The [handoff](HANDOFF.md) records why we
need evidence of source selection as well as egress.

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

## What Byway could do differently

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

## First questions for the wire test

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
