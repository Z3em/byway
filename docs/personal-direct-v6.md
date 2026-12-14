# Shared-IP direct: best-effort MVP decision

**Status:** normal build passed the disposable coexistence smoke. This supersedes the
shared-IP no-fallback requirement in [v5](personal-direct-v5.md), not
its implementation or test record. This document version is not a
configuration version.

## Decision

For the opt-in personal shared-IP MVP, `direct` means Byway attempts
to use the configured physical uplink instead of the ambient VPN.
It is **best effort, not fail-closed**: if the direct policy stops
taking effect, packets may follow ambient routing without a per-packet
warning. Make that limitation visible at opt-in and launch. Do not
intentionally retry a failed `direct` launch as `host`, and do not
relax launch authorization or placement checks. Revisit fail-closed
shared-IP routing after the MVP, not as a condition of shipping it.
Dedicated-address profiles and strict shared-IP `version = 3` are unchanged.

## Opt in

The new binary selects best effort only with this administrator-owned
configuration:

```toml
[protected.direct]
version = 4
interface = "wlan0"
```

Byway still discovers and pins the ordinary IPv4 address and on-link
gateway, installs and verifies its own route and guards, and denies native
IPv6 for the direct group. Both foreground and detached launches warn on
the launcher's stderr before release. A release or exit status does not
confirm the packet path. Older binaries do not support version 4.

## Firewall and verification

The MVP should aim to coexist with the workstation's existing firewall
without requiring a migration or exhaustive legacy rule readback. This
does not authorize changing or bypassing a VPN kill switch, flushing
rules or conntrack, or adding NAT or `notrack`. Byway should use the
ordinary uplink IPv4 address, keep the VPN running, and leave ordinary
traffic under its existing policy. Version 4 lets unrelated legacy and
native nftables state coexist; it does not interpret or certify those
rules. The administrator must reserve Byway's entire packet-mark class
`(mark & 0xbf000000) == 0x21000000`, including the `0x61000000` wire tag,
and must verify that Byway's marking and uplink choice do not stop an
intended kill-switch denial from matching. An applicable foreign drop
still applies. Do not rely on hook order at equal priorities. Keep version
4 disabled if those conditions are uncertain.

Use the existing wire smoke on the normal binary to prove healthy-path
direct and VPN traffic on the same link and source, and characterize
what actually happens on faults rather than claiming no fallback.
Before claiming desktop compatibility, keep the VPN up, reuse the
existing SafeDNS `host` baseline, and independently verify where the
`direct` query went. Live switching remains outside this MVP slice.

The existing smoke (`BYWAY_SMOKE_VERSION=4`) passed in a no-NIC guest
against the normal build with SHA-256
`d9ac81351b438abf299b2ce0de940e50713cee8a01ffc0870bf754b61b27fb35`.
Strict v3 refused synthetic legacy and native policy independently;
v4 admitted both but refused an unowned table reusing Byway's reserved
name. Foreground and detached v4 launches warned on stderr. The peer
saw direct TCP/UDP and ordinary IPIP on the same link and outer IPv4;
an applicable foreign drop counted a direct probe and prevented it
from reaching the peer, while the control destination responded.
The existing native IPv6 and routing-fault checks passed; this does not
guarantee no fallback with other foreign policy or faults. Both smoke
and driver exited zero. No desktop VPN or SafeDNS test has run.

The follow-up build admits known IPv4 XFRM socket input/output policies
in v4: the kernel attaches them to their own sockets and dumps them
alongside global policy. Global or unknown IPv4 policy directions and
all IPv4 XFRM states still refuse startup. Strict profiles still refuse
any IPv4 XFRM policy. The expanded smoke passed against the normal build
with SHA-256 `cba86a305e3f8bc6d61e54f3ca3b3945751424753af0df73b8184cdf71b3387a`.
It verified that the live socket-local block denied its own socket while
Byway's direct traffic passed, and that a global block still caused startup
refusal. Both smoke and driver exited zero.

Desktop canary: the user reported that the configured `direct` SafeDNS
query returned the expected direct public IPv4 address, and confirmed
by packet capture that the query traversed the configured Wi-Fi uplink.
No public address is recorded here. Wired uplink and live switching
remain unverified.

To roll back, stop direct admissions and use the `host` policy or return
to strict version 3 after a clean restart that passes its checks. Do not
adopt or flush leftover state; keep Byway's guards in place while covered
sockets may still send.
