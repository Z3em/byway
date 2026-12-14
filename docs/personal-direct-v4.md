# Direct endpoint discovery on a shared uplink

**Status:** discovery implemented and unit-tested; shared-link wire
verification pending. The target is VPN transport and
Byway direct data on the **same physical interface**, without reserving
the interface or changing ordinary traffic. The
[previous backend](personal-direct-v3.md) requires explicit IPv4 pins.
For the in-progress shared-IP profile, see [v5](personal-direct-v5.md).

The discovery profile removes the need to enter address literals in
Byway's config. The administrator chooses an interface. Byway discovers
and pins one unambiguous on-link default gateway from the `main` routing
table and one previously provisioned direct IPv4 source:

```toml
[protected.direct]
version = 2
interface = "wlan0"
```

The direct source must meet the existing `/32 noprefixroute` checks and
carry the IPv4 address label `wlan0:byway` (substitute the actual
interface name). Linux limits labels to 15 bytes; use the v1 explicit
profile if the name is too long. In v2, optional `gateway` and
`dedicated_source` values are exact assertions against discovery, not
overrides. The v1 explicit profile remains supported, including when
no main-table default route is available for discovery. A missing,
ambiguous or changed discovery input refuses direct; it does not
cause automatic re-pinning or fallback.

This removes manual address **entry**, not the need for a distinct
network-authorized local address. Byway does not reuse the ordinary
DHCP address, probe for an unused address, request a second lease or
reserve the uplink. Two local addresses on one interface do not
necessarily mean two public IPs. The existing isolation, firewall,
route and ownership checks still apply.

Use the existing normal-build direct smoke for verification. A
shared-uplink run must observe both
the encapsulated ordinary traffic and unencapsulated direct traffic on
the same peer link. Desktop provisioning and activation remain
separate decisions. Rolling back restores the explicit pins or
disables direct; retain effective guards while covered sockets can
still send.
