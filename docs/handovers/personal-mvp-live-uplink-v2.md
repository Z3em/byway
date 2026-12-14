# Personal MVP: live uplink change

**Status:** accepted requirement, not implemented. This supersedes the
closed-app-only uplink-change scope in the
[architecture review](personal-mvp-architecture-review-v1.md). Its
desktop evidence and other requirements remain in force.

An administrator must be able to change an active direct policy from
one physical interface to another without rebooting, restarting Byway,
or closing applications already launched under that policy. Once Byway
reports success, newly created eligible sockets from those same apps
must use the new policy in the available address families. Opening a
new tab does not prove a new socket was created.

Established connections do not have to survive. Byway must not move
them to the new direct route by reusing their old mark, kill the app,
or promise connection migration. The accepted retirement behavior is
unchanged: withdraw the old direct policy without adding reject rules;
residual traffic may fail or follow the remaining ambient policy.
Changing networks on the same selected interface remains automatic.

**Accepted cutover behavior:** prepare and verify the replacement's
effective policy before publishing one cutover for new sockets. A
socket opened before that point can get the old policy; one opened
after gets the new policy, not a partially installed mix. An
intentionally one-family replacement is valid if reported.

On failure, report what was verified. If preparation fails and the
old policy is still verified active, say so. If the replacement is
verified active but old policy cleanup is incomplete, report both
facts, not a clean success or a rollback. If the active policy cannot
be verified, report that uncertainty. This does not require every
kernel operation to be atomic.

The existing firewall and VPN remain authoritative. Ordinary configured
launch rights do not grant permission to change routing policy.

Use the reusable wire test to switch between two uplinks with the same
running app and launcher. Check fresh IPv4, native IPv6 and mapped IPv4
sockets against the new uplink's actual source and replies. Exercise a
one-family uplink and an unsuccessful change, and verify that an old
mark does not select the new Byway policy. Observe ordinary VPN traffic
as a control. Exact cutover mechanics remain a design decision.
