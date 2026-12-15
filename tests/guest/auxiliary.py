"""M8.1: bounded auxiliary-only compatibility through the normal binary."""

import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import blocked
import direct
import inventory
import shared
import switch
import wire


BASE = 0xb810
EXPECTED = ("direct", "blocked")
APPROVED = ""


def remove_accepts(text):
    lines, result, skip = text.splitlines(), [], False
    for line in lines:
        if line.startswith("["):
            skip = line.endswith(".accept]")
        if not skip:
            result.append(line)
    return "\n".join(result) + "\n"


def old_rules():
    # The existing complete masked-pair arrangement, after quick rules.
    wire.ip("-6", "rule", "del", "pref", "217", "lookup", "6002")
    wire.ip("-6", "rule", "add", "pref", "220", "lookup", "6002")
    wire.ip("-4", "rule", "add", "pref", "110", "fwmark", shared.MASKED,
            "iif", "lo", "lookup", "6001", "proto", "240")
    wire.ip("-4", "rule", "add", "pref", "111", "fwmark", shared.MASKED,
            "iif", "lo", "unreachable", "proto", "240")


def new_rules():
    # No masked pair, one empty auxiliary table. IPv4 aux follows quick;
    # IPv6 aux precedes quick. Ordering is family-specific but bounded.
    for priority in ("110", "111"):
        wire.ip("-4", "rule", "del", "pref", priority)
    wire.ip("-6", "rule", "del", "pref", "220", "lookup", "6002")
    wire.ip("-6", "rule", "add", "pref", "217", "lookup", "6002")


def refused_conflict(label, change, undo):
    change()
    try:
        report = inventory.accept_unknowns(remove_accepts(APPROVED), refused=True, policy="a1")
        assert any(i["kind"] == "conflict" for i in report["issues"]), (label, report)
        assert all(i["accepted"] for i in report["issues"] if i["kind"] == "unknown"), report
    finally:
        undo()
        inventory.CONFIG.write_text(APPROVED)


def reject_plan(label, conflict):
    rc, report = inventory.invoke("a1")
    assert rc == 1, (label, report)
    issues = report["issues"]
    if conflict:
        assert any(i["kind"] == "conflict" for i in issues), (label, report)
    assert any(i["kind"] == "unknown" and not i["accepted"] for i in issues), (label, report)


def traffic(peer, app, ordinary, path, source=None):
    for family in ("v4", "mapped"):
        wire.check(peer, app, family, "first", wire.PUBLIC, path, source=source)
    blocked.blocked(peer, app, "v6", ("tcp", "first"))
    wire.check(peer, ordinary, "v4", "first", wire.PUBLIC, "wg0")
    wire.check(peer, ordinary, "v6", "first", wire.PUBLIC, "wg0")


def drift(peer, app, label, change, undo):
    change()
    try:
        # The active owner may reconcile during the read-only snapshot, so
        # check only the plan result here. Inventory equality is a pre-start
        # planner assertion, not valid while the owner reacts to drift.
        result = subprocess.run([wire.BINARY, "--plan", "a1"], capture_output=True, timeout=10)
        report = json.loads(result.stdout)
        assert result.returncode == 1 and any(
            i["kind"] == "conflict" for i in report["issues"]), (label, report)
        shared.invalidate(peer, app)
    finally:
        undo()
    blocked.status("a1", EXPECTED)
    wire.check(peer, app, "v4", "first", wire.PUBLIC, "pa")
    blocked.blocked(peer, app, "v6", ("tcp", "first"))
    print("PASS drift refused and withdrawn:", label)


def exercise(peer):
    global APPROVED
    shared.policies()
    wire.ip("-6", "route", "del", "default", "dev", "a")
    wire.ip("-6", "route", "add", wire.LAN_B[1] + "/128", "dev", "wg0")

    # Approvals for the earlier arrangement must not authorize the variant.
    switch.configure(BASE, False, version=3, priority=80, policy_version=2)
    new_rules()
    reject_plan("old approvals", conflict=False)
    for name in ("config.toml", "policies.toml", "guest.toml"):
        wire.CONFIG.with_name(name).unlink()
    wire.CONFIG.parent.rmdir()

    switch.configure(BASE, False, version=3, priority=80, policy_version=2)
    APPROVED = inventory.CONFIG.read_text()

    # Conversely, variant approvals must not authorize the earlier shape.
    old_rules()
    reject_plan("new approvals", conflict=False)
    new_rules()
    rc, report = inventory.invoke("a1")
    assert rc == 0 and report["decision"] == "propose", report

    partial_positive = ("-4", "add", "pref", "110", "fwmark", shared.MASKED, "iif", "lo",
                        "lookup", "6001", "proto", "240")
    refused_conflict(
        "partial pair",
        lambda: wire.ip(partial_positive[0], "rule", *partial_positive[1:]),
        lambda: wire.ip("-4", "rule", "del", "pref", "110"))
    refused_conflict(
        "IPv4 aux before quick",
        lambda: (wire.ip("-4", "rule", "del", "pref", "220"),
                 wire.ip("-4", "rule", "add", "pref", "107", "lookup", "6002")),
        lambda: (wire.ip("-4", "rule", "del", "pref", "107"),
                 wire.ip("-4", "rule", "add", "pref", "220", "lookup", "6002")))
    refused_conflict(
        "IPv6 aux after quick",
        lambda: (wire.ip("-6", "rule", "del", "pref", "217", "lookup", "6002"),
                 wire.ip("-6", "rule", "add", "pref", "220", "lookup", "6002")),
        lambda: (wire.ip("-6", "rule", "del", "pref", "220"),
                 wire.ip("-6", "rule", "add", "pref", "217", "lookup", "6002")))
    refused_conflict(
        "unequal auxiliary tables",
        lambda: (wire.ip("-6", "rule", "del", "pref", "217", "lookup", "6002"),
                 wire.ip("-6", "rule", "add", "pref", "217", "lookup", "6003")),
        lambda: (wire.ip("-6", "rule", "del", "pref", "217", "lookup", "6003"),
                 wire.ip("-6", "rule", "add", "pref", "217", "lookup", "6002")))

    wire.ip("-4", "rule", "add", "pref", "110", "fwmark", shared.MASKED,
            "iif", "lo", "lookup", "6001", "proto", "240")
    rc, report = inventory.invoke("a1")
    assert rc == 1 and any(i["kind"] == "conflict" for i in report["issues"]), report
    direct.refused_service("--owner", "guest")
    wire.ip("-4", "rule", "del", "pref", "110")
    inventory.CONFIG.write_text(APPROVED)
    print("PASS unsupported auxiliary shapes refuse with opt-in and owner cannot start")

    before = shared.snapshot()
    with direct.service("--owner", "guest") as owner, direct.service("--broker"), \
            wire.application("direct") as (app, raw), wire.application("host") as (ordinary, _):
        assert blocked.effective(json.loads(raw[raw.index(b"{"):])) == EXPECTED
        blocked.status("a1", EXPECTED)
        traffic(peer, app, ordinary, "pa")
        for family in ("v4", "v6"):
            wire.check(peer, app, family, "first", wire.LOOP, None)
        wire.check(peer, app, "v4", "first", wire.LAN_A, "pa")
        wire.check(peer, app, "v6", "first", wire.LAN_B, "wg0")
        wire.check(peer, app, "v4", "first", wire.PUBLIC, "pa", port=wire.DENIED)
        print("PASS normal launch under auxiliary-only proof, blocking, mapped IPv4 and preserved destinations")

        change = []
        def populate4():
            wire.ip("-4", "route", "add", "203.0.113.0/24", "dev", "a", "table", "6002")
            change.append(lambda: wire.ip("-4", "route", "del", "203.0.113.0/24",
                                          "dev", "a", "table", "6002"))
        def populate6():
            wire.ip("-6", "route", "add", "2001:db8:23::/64", "dev", "a", "table", "6002")
            change.append(lambda: wire.ip("-6", "route", "del", "2001:db8:23::/64",
                                          "dev", "a", "table", "6002"))
        drift(peer, app, "populated IPv4 aux", populate4, lambda: change.pop()())
        drift(peer, app, "populated IPv6 aux", populate6, lambda: change.pop()())
        drift(peer, app, "partial masked pair",
              lambda: wire.ip("-4", "rule", "add", "pref", "110", "fwmark", shared.MASKED,
                              "iif", "lo", "lookup", "6001", "proto", "240"),
              lambda: wire.ip("-4", "rule", "del", "pref", "110"))
        drift(peer, app, "IPv6 ordering",
              lambda: (wire.ip("-6", "rule", "del", "pref", "217", "lookup", "6002"),
                       wire.ip("-6", "rule", "add", "pref", "220", "lookup", "6002")),
              lambda: (wire.ip("-6", "rule", "del", "pref", "220"),
                       wire.ip("-6", "rule", "add", "pref", "217", "lookup", "6002")))
        drift(peer, app, "unequal auxiliary tables",
              lambda: (wire.ip("-6", "rule", "del", "pref", "217", "lookup", "6002"),
                       wire.ip("-6", "rule", "add", "pref", "217", "lookup", "6003")),
              lambda: (wire.ip("-6", "rule", "del", "pref", "217", "lookup", "6003"),
                       wire.ip("-6", "rule", "add", "pref", "217", "lookup", "6002")))

        for name, path, source in (("b1", "pb", wire.SHARED_B), ("a2", "pa", None)):
            switch.admin("--switch", "guest", name)
            blocked.status(name, EXPECTED)
            traffic(peer, app, ordinary, path, source)
    assert shared.snapshot() == before
    for name in ("config.toml", "policies.toml", "guest.toml"):
        wire.CONFIG.with_name(name).unlink()
    wire.CONFIG.parent.rmdir()
    print("PASS auxiliary-only compatibility retires and restores policy inventory")


if __name__ == "__main__":
    with wire.network(shared_setup=shared.containers) as peer:
        exercise(peer)
