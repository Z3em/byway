# Shared-IP direct routing

**Status:** normal build passed the disposable shared-IP wire smoke. This is a new opt-in
profile. The [dedicated-address profiles](personal-direct-v4.md) remain
available for users who need their stronger isolation contract.

The shared-IP profile is for a VPN and a direct app using the same
physical uplink and the same ordinary IPv4 address. The administrator
names the interface:

```toml
[protected.direct]
version = 3
interface = "wlan0"
```

Byway must verify and pin the usable source and gateway;
it does not allocate another address, reserve the uplink, or change
connection tracking. It adds neither NAT nor `notrack` rules.

This profile does not claim separate conntrack state or guaranteed
reply delivery under foreign NAT or filtering. It must still avoid
silent fallback for covered direct packets when the route is lost.
Ordinary traffic and the VPN keep their own routing policy.

The shared-IP gateway lookup is constrained to the configured uplink:
an unbound lookup for that address can legitimately select the VPN.
Installation still requires the kernel to accept the owned route and
Byway to read back the exact interface, gateway, and source.

The current scope refuses foreign firewall rules, including a VPN
kill switch; it does not change or bypass them. Byway's route-mark
class must also be reserved: a later VPN rule selecting a different
mark is not proof that no other process writes a conflicting mark.

Verify the normal build using the existing direct smoke, then use the
SafeDNS query for the separately authorized desktop comparison. The
TXT address is not proof of the local path: verify that the direct
query leaves outside the tunnel. Reuse the confirmed host baseline.
No live switching, installation, or workstation activation is part of
this implementation.

The existing smoke (`BYWAY_SMOKE_VERSION=3`) passed in a no-NIC guest
against the normal build with SHA-256
`08105195e3666028af1713f508829a34d878c36bd3817331b7f41f6979176244`.
The peer observed bare direct TCP/UDP and ordinary IPIP traffic on the
same link with the same outer IPv4 source. Ordinary traffic continued
through wrong-gateway and missing-route faults while the direct UDP
probes did not fall back. The smoke also covered mapped IPv4, native
IPv6 denial, foreign NAT refusal, daemon death and link-down. Physical
shared-link loss is not expected to preserve the ordinary path.
This did not test a real VPN, SafeDNS, or live switching.

The normal build with the gateway-lookup fix
(`ca4e957f9b98902ac08f8b952dc8f9f0e3883197b5f6a77b20931d4b9b5fe010`)
passed the same v3 smoke with an added regression: the unbound lookup
of the physical gateway selected the tunnel, but the uplink-constrained
lookup, owned route installation and readback, and shared-link wire
checks all passed. Both smoke and driver exited zero. This change did
not relax either firewall refusal.

### Legacy firewall readback limit

The legacy startup check inventories materialized tables via
`/proc/net/{ip,ip6}_tables_names`; those files do not contain rules. On
Linux v6.12, [`GET_INFO` uses the autoload-capable lookup][legacy-info].
[`GET_ENTRIES` avoids that autoload path][legacy-entries], but still uses
[`xt_find_table_lock`][legacy-lookup], which can initialize a table from a
loaded template. Inventory and lookup are not atomic, and the lookup's
kernel mutex has no caller-supplied deadline. A native parser would
avoid userspace xtables extensions but not those kernel properties.
Byway does not invoke a legacy dumper or admit this policy based on a
snapshot. The native nftables refusal is separate and also unchanged.

[legacy-info]: https://github.com/torvalds/linux/blob/v6.12/net/ipv4/netfilter/ip_tables.c#L946-L999
[legacy-entries]: https://github.com/torvalds/linux/blob/v6.12/net/ipv4/netfilter/ip_tables.c#L1002-L1033
[legacy-lookup]: https://github.com/torvalds/linux/blob/v6.12/net/netfilter/x_tables.c#L1235-L1297
