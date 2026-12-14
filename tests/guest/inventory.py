"""Disposable guest only: independent network fixture and read-only checks."""

import json
import os
from pathlib import Path
import subprocess


def command(*args):
    return subprocess.check_output(args, timeout=5)


def ip(*args):
    return command("ip", *args)


def configure():
    if not __debug__ or os.getuid() or subprocess.call(["systemd-detect-virt", "--vm", "--quiet"]):
        raise RuntimeError("requires root in a disposable guest with assertions enabled")
    if os.stat("/proc/self/ns/net") == os.stat("/proc/1/ns/net"):
        raise RuntimeError("run inside an isolated network namespace")
    assert [link["ifname"] for link in json.loads(ip("-j", "link"))] == ["lo"]
    ip("link", "set", "lo", "up")
    for dev in ("a", "vpn0"):
        ip("link", "add", "name", dev, "type", "veth", "peer", "name", "p" + dev)
        for end in (dev, "p" + dev):
            ip("link", "set", "dev", end, "addrgenmode", "none", "up")
    ip("addr", "add", "192.0.2.2/24", "dev", "a")
    ip("-6", "addr", "add", "2001:db8:a::2/64", "dev", "a", "nodad")
    ip("-6", "addr", "add", "fe80::2/64", "dev", "a", "nodad")
    ip("route", "add", "default", "via", "192.0.2.1", "dev", "a", "metric", "100")
    ip("-6", "route", "add", "default", "via", "fe80::1", "dev", "a")


def snapshot():
    state = [ip("-j", "link"), ip("-j", "addr"), command("nft", "-s", "list", "ruleset")]
    for family in ("-4", "-6"):
        state.append(ip("-j", family, "route", "show", "table", "all"))
        state.append(ip("-j", family, "rule", "show"))
    return state


def invoke(policy, *, unprivileged=False):
    binary = Path(__file__).with_name("byway")
    identity = dict(user=65534, group=65534, extra_groups=[]) if unprivileged else {}
    before = snapshot()
    result = subprocess.run([binary, "--plan", policy], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=10, **identity)
    if snapshot() != before:
        raise RuntimeError("network inventory changed during planner invocation")
    if unprivileged:
        assert result.returncode == 125 and not result.stdout, result
        return
    assert result.returncode in (0, 1), result
    report = json.loads(result.stdout)
    assert report["decision"] == ("refuse" if result.returncode else "propose")
    assert report["authority"] == "planner-only" and report["ownership"] == "unproven"
    return result.returncode, report


CONFIG = Path("/etc/byway/policies.toml")
BASE = Path(__file__).with_name("example-policies.toml").read_text()


def issues(report):
    return {i["id"]: i for i in report["issues"]}


def accept_unknowns(text=BASE, *, refused=False, policy="guest"):
    # Exercise exact administrator opt-in only on this synthetic fixture.
    CONFIG.write_text(text)
    rc, report = invoke(policy)
    assert rc == 1, report
    unknowns = [x for x in report["issues"] if x["kind"] == "unknown"]
    assert unknowns and all(x.get("fingerprint") for x in unknowns), report
    entries = "".join(f'"{x["id"]}" = "{x["fingerprint"]}"\n' for x in unknowns)
    CONFIG.write_text(text + f"\n[policies.{policy}.accept]\n" + entries)
    rc, report = invoke(policy)
    assert rc == int(refused), report
    assert all(issues(report)[x["id"]]["accepted"] for x in unknowns), report
    return report


def check():
    CONFIG.write_text(BASE)
    invoke("guest", unprivileged=True)
    print("PASS planner denies ordinary users")
    report = accept_unknowns()
    link, = json.loads(ip("-j", "link", "show", "dev", "a"))
    assert (report["interface"], report["ifindex"]) == (link["ifname"], link["ifindex"])
    v4, v6 = report["families"]
    assert [v4["gateway"], v6["gateway"]] == ["192.0.2.1", "fe80::1"]
    assert v4["effective"] == v6["effective"] == "direct"
    assert report["compatibility"] == "assumed" and report["resources"]["state"] == "vacant"
    assert {"kind": "preserve-connected", "prefix": "192.0.2.0/24"} in v4["actions"]
    print("PASS default refusal, scoped acceptance, both gateways and connected LAN")

    ip("-6", "route", "del", "default", "dev", "a")
    rc, changed = invoke("guest")
    assert rc == 1 and not issues(changed)["socket-writers"]["accepted"]
    report = accept_unknowns()
    assert [f["effective"] for f in report["families"]] == ["direct", "ambient"]
    ip("route", "del", "default", "dev", "a")
    assert "no-ready-family" in issues(accept_unknowns(refused=True))
    ip("-6", "route", "add", "default", "via", "fe80::1", "dev", "a")
    assert [f["effective"] for f in accept_unknowns()["families"]] == ["ambient", "direct"]
    print("PASS invalidated opt-in, each single family and neither ready")
    ip("route", "add", "default", "via", "192.0.2.1", "dev", "a", "metric", "100")
    ip("route", "append", "default", "via", "192.0.2.3", "dev", "a", "metric", "100")
    assert accept_unknowns(refused=True)["families"][0]["readiness"] == "unknown"
    ip("route", "del", "default", "via", "192.0.2.3", "dev", "a", "metric", "100")
    print("PASS ambiguous gateways refuse even after compatibility opt-in")

    prefix = "10.0.0.0/8"
    ip("route", "add", prefix, "dev", "vpn0")
    CONFIG.write_text(BASE + f"""
[policies.other]
interface = "a"
mark = 0xb702
table = 708
priorities = [18070, 18071, 18072]
overrides = ["{prefix}"]
""")
    for policy, action in (("guest", "preserve-specific"), ("other", "override-specific")):
        _, report = invoke(policy)
        assert {"kind": action, "prefix": prefix} in report["families"][0]["actions"], report
    print("PASS exact destination override isolated to one policy")
    halves = ["0.0.0.0/1", "128.0.0.0/1"]
    for half in halves:
        ip("route", "add", half, "dev", "vpn0")
    split = BASE + '\n[[policies.guest.split]]\ntable = 254\ndevice = "vpn0"\nprefixes = ' + json.dumps(halves) + "\n"
    for text, action in ((BASE, "preserve-specific"), (split, "override-split")):
        actions = accept_unknowns(text)["families"][0]["actions"]
        assert all({"kind": action, "prefix": half} in actions for half in halves)
        assert {"kind": "preserve-specific", "prefix": prefix} in actions
    ip("route", "del", halves[0], "dev", "vpn0")
    assert "ipv4.split-unmatched" in issues(accept_unknowns(split, refused=True))
    ip("route", "del", halves[1], "dev", "vpn0")
    print("PASS preserved, declared and incomplete split defaults")

    ip("route", "add", "default", "dev", "vpn0", "table", "707")
    assert accept_unknowns(refused=True)["resources"]["state"] == "collision"
    ip("route", "del", "default", "dev", "vpn0", "table", "707")
    ip("route", "add", "default", "dev", "vpn0", "table", "200")
    ip("rule", "add", "pref", "30000", "fwmark", "0xb700/0xff00", "table", "200")
    assert issues(accept_unknowns(refused=True))["ipv4.mark-reader"]["kind"] == "conflict"
    ip("rule", "del", "pref", "30000")
    print("PASS occupied table and late masked reader refuse despite opt-in")
    command("nft", "add", "table", "inet", "trial")
    command("nft", "add", "chain", "inet", "trial", "out", "{ type filter hook output priority 0; policy accept; }")
    command("nft", "add", "rule", "inet", "trial", "out", "tcp dport 9999 drop")
    assert issues(accept_unknowns())["nft-preserved-denial"]["kind"] == "preserved"
    command("nft", "add", "rule", "inet", "trial", "out", "tcp dport 9998 meta mark set 99")
    assert issues(accept_unknowns())["packet-writer"]["accepted"]
    command("nft", "insert", "rule", "inet", "trial", "out", "meta mark set 99")
    assert issues(accept_unknowns(refused=True))["packet-writer-overlap"]["kind"] == "conflict"
    print("PASS preserved denial, uncertain writer and conflicting writer")


if __name__ == "__main__":
    configure()
    os.umask(0o022)
    CONFIG.parent.mkdir()
    try:
        check()
    finally:
        CONFIG.unlink(missing_ok=True)
        CONFIG.parent.rmdir()
