# Personal direct routing with later VPN rules

**Status:** normal build passed the disposable direct wire smoke. This updates the normal
[IPv4 direct backend](personal-direct-v2.md) without a config schema
change. The v2 document retains the verified normal-build wire evidence.
See [v4](personal-direct-v4.md) for the shared-uplink discovery profile.

Byway is adding support for a bounded set of IPv4 policy rules that run
after its own direct lookup and terminal failure rule. Later lookups
cannot override either outcome. Byway verifies these rules in place;
it does not reorder, replace, or remove them. Startup and admission must
still verify the direct routing state, including that ordinary routes
in any allowed table cannot select the dedicated source. The targeted
rule shapes are a suppressed-prefix lookup of `main`, an inverted
firewall-mark lookup, and a plain lookup of an unowned custom table.
Rule order by itself does not prove that the target tables select
ordinary sources.

This is not broad VPN or firewall compatibility. Foreign firewall or
NAT, colliding packet marks, ambiguous source selection, and an absent
dedicated network-authorized source remain separate blockers. Byway
does not claim the existing Wi-Fi address or change ordinary traffic.
Desktop provisioning and activation remain separate.

The existing no-NIC direct smoke passed with the untagged artifact
`eb822bc5f77d0e0dd442b77b2e271c13e32a296a66c54451b07aab67118d9901`
(SHA-256). It exercised the suppressed `main` lookup, two later custom
tables carrying ordinary traffic, and the direct path. It retained the
foreign NAT, source-conflict, route-fault and daemon-death checks and
added refusals for unsupported or colliding lookup rules. The guest
serial log at `/tmp/opencode/byway-personal-run.zmz4z4a2/serial.log`
contains both zero exit markers. This is not a workstation result.

For the desktop canary, compare
the [SafeDNS TXT query](personal-direct-v2.md) through `direct` to the
confirmed host baseline, with independent interface and source checks.
