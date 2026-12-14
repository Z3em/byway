# Personal CLI direct routing, v2

**Status:** normal-build direct launch passed the offline wire smoke.
For prototype history, see [v1](personal-direct-v1.md).
Neither run verifies the workstation.
See [v3](personal-direct-v3.md) for compatibility with later VPN rules.

## Supported profile

One normal CLI and daemon binary, with direct routing off by default.
An administrator may opt in to an IPv4 profile with an explicit uplink,
on-link gateway, and network-authorized IPv4 source dedicated to Byway.
The source must be provisioned separately from addresses ordinary
traffic uses. Byway does not acquire an address or claim an existing
ambient address. An explicit configuration is not sufficient by itself:
the daemon refuses an unverified route or isolation boundary.

The v1 schema is `[protected.direct]` with `version = 1`, `interface`,
`gateway`, and `dedicated_source`. The source must already be assigned
as a usable `noprefixroute` `/32` after the uplink's ordinary primary.
The gateway must resolve on-link through the ordinary source on that
uplink. This implementation deliberately refuses unsupported IPv4
policy rules and foreign netfilter state; a full-tunnel VPN does not
automatically qualify. No workstation sysctl or VPN setting is changed.

Example config shape (replace the test addresses and interface with
values from an approved dedicated-source setup):

```toml
[protected]
account = "alice"

[protected.direct]
version = 1
interface = "wlan0"
gateway = "192.0.2.1"
dedicated_source = "192.0.2.20"

[protected.apps.direct-curl]
argv = ["/usr/bin/curl", "-4", "--noproxy", "*", "--fail", "--max-time", "10", "https://ip.me"]
policy = "direct"
```

The first iteration launches a configured non-root app through
`byway APP`; there is no ad hoc `direct` launch or live switch.
`host` continues to use ambient routing. Default-off and host-only
profiles install no direct policy. There is no new sandboxing promise
for inherited or passed sockets, external brokers, or root payloads.

## Routing and failure

Choose the IPv4 route and source before the socket's first lookup,
without Byway source NAT. Verify outbound source ownership and
reply-to-group isolation before conntrack, including incompatible
foreign policy and stale state. Require the exact interface, source
and next hop at egress, and a terminal marked-route failure path.
Block native IPv6 independently; mapped IPv4 is subject to the same
direct policy. Do not select an ambient route on failure.

On failure, close direct admission and retain effective guards while
covered sockets may still send. Clean up only state whose ownership and
quiescence are verified; otherwise report residual state. Do not flush
ambient conntrack or adopt groups or routing state left by a prior daemon.
Direct launches share an anchored policy cgroup within a daemon run.
This iteration retains the persistent group and routing guards across
shutdown rather than claiming socket quiescence. It does not automate
cleanup or restart recovery of that state.

## Build and test loop

Run the existing smoke against the exact normal artifact; the
disposable topology is test input, not a feature or a separate build.
Check the first TCP SYN and socket replies, connected and unconnected
UDP, mapped IPv4, native IPv6 denial, source and NAT conflicts,
wrong next hop, route and link loss, daemon death, and unchanged
ordinary traffic. Iterate on that build, without new one-off fixtures.
Report which cases ran and which did not.

The untagged artifact (SHA-256
`773d227627c7e37aab3bce1ab09dedcd99b33473dd77b2c48851c9dca140d8b9`)
passed the existing `scripts/personal-direct-fixture-smoke.py` in a
fresh no-NIC guest using a checked read-only transfer disk. The test
observed direct TCP and UDP and their replies, mapped IPv4 on the direct
link, ordinary Ethernet IPIP traffic, and repeated direct launches in
the exact same cgroup. Native IPv6 and direct access to the gateway
address were denied. Source ownership, policy-rule and foreign-NAT
conflicts were refused. There was no forbidden tagged UDP egress after
the wrong gateway, missing route or link loss. After daemon death, the
old connected UDP socket could still use the permitted route; the
fresh socket could not. The test did not cover faulted TCP flows, DNS
or browser behavior, or live switching.

The first run stopped because the existing smoke did not mark its
alternate gateway on-link with the new `/32` source. The repaired
smoke verified that it actually installed the alternate gateway before
sending the probes. The artifact was unchanged. The passing guest log,
`/tmp/opencode/byway-personal-run.qwb1gju5/serial.log`, contains
`BYWAY_PERSONAL_SMOKE_END rc=0` and `PERSONAL_DRIVER_RC=0`.

Desktop provisioning and activation are separate decisions. The
workstation's existing Wi-Fi source and route do not establish dedicated
source ownership. There is no workstation installation or route change
in this iteration. Live switching remains deferred until both
directions can be tested with old and fresh sockets.

For the first desktop comparison, use
`nslookup -q=txt black.safedns.com 195.46.39.39` through the configured
`host` and `direct` apps. The explicit IPv4 resolver avoids relying on
the system's configured DNS stub. [SafeDNS documents the `ip` field][safedns]
as the external address it observes. Compare it locally and verify the
outgoing query's interface independently; the reply does not rule out
DNS interception or prove the local egress path.

[safedns]: https://docs.safedns.com/books/installation-guides/page/how-to-check-the-filtering-status
