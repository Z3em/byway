#!/usr/bin/env python3
"""Summarize `nft -j -s list ruleset` from stdin without raw identifiers or values."""

import argparse
import ipaddress
import json
import subprocess
import sys


def known(value, choices):
    return value if isinstance(value, str) and value in choices.split() else "other"


def operand(term):
    if not isinstance(term, dict) or len(term) != 1:
        return "value"
    kind, body = next(iter(term.items()))
    if kind == "meta" and isinstance(body, dict):
        return "meta." + known(body.get("key"), "mark iif iifname oif oifname skuid skgid cgroup nfproto l4proto")
    if kind == "ct" and isinstance(body, dict):
        return "ct." + known(body.get("key"), "mark state status direction zone")
    if kind == "payload" and isinstance(body, dict):
        return ".".join(("payload", known(body.get("protocol"), "ip ip6 tcp udp"),
                         known(body.get("field"), "saddr daddr sport dport")))
    if kind == "fib" and isinstance(body, dict) and isinstance(body.get("flags"), list):
        flags = ",".join(known(flag, "saddr daddr mark iif oif") for flag in body["flags"])
        return "fib." + known(body.get("result"), "type oif oifname") + f"({flags})"
    if kind in ("&", "|", "^", "<<", ">>") and isinstance(body, list) and len(body) == 2:
        return "(" + operand(body[0]) + kind + operand(body[1]) + ")"
    return known(kind, "fib set map concat prefix range socket")


def selector(left, right, uplink, addresses):
    if left == "meta.l4proto":
        if right in ("udp", 17):
            return "UDP"
        if right in ("tcp", 6):
            return "TCP"
    if left == "meta.mark":
        try:
            mark = int(right, 0) if isinstance(right, str) else right
        except ValueError:
            mark = None
        if type(mark) is int and 0 <= mark <= 0xffffffff:
            # Compare locally; never emit the firewall's configured value.
            if mark == 0x61000000:
                return "Byway-wire-tag"
            return "inside-Byway-mark-class" if mark & 0xbf000000 == 0x21000000 else "outside-Byway-mark-class"
    if uplink and left in ("meta.iifname", "meta.oifname") and isinstance(right, str):
        if right.startswith("@") or right.endswith("*"):
            return "unknown-interface-selector"
        return "uplink" if right == uplink else "other-interface"
    if addresses and left in ("payload.ip.daddr", "payload.ip6.daddr"):
        try:
            if isinstance(right, dict) and "prefix" in right:
                p = right["prefix"]
                right = (p["addr"], p["len"])
            if not isinstance(right, (str, tuple)):
                return operand(right)
            network = ipaddress.ip_network(right, strict=False)
        except (ValueError, KeyError, TypeError):
            pass
        else:
            return ("includes-uplink-address" if any(a in network for a in addresses)
                    else "excludes-uplink-addresses")
    if (left == "fib" or left.startswith("fib.")) and right == "local":
        return "local"
    return operand(right)


def summarize(rows, uplink=None, addresses=()):
    tables = {}
    chains = {}

    def table(obj):
        key = (obj["family"], obj["table"])
        alias = tables.setdefault(key, len(tables) + 1)
        return f"{known(key[0], 'ip ip6 inet arp bridge netdev')} table-{alias}"

    def chain(obj, name):
        key = (obj["family"], obj["table"], name)
        return f"chain-{chains.setdefault(key, len(chains) + 1)}"

    def expression(expr, rule):
        kind, body = next(iter(expr.items()))
        if kind == "match":
            op = known(body["op"], "== != < <= > >= in")
            left = operand(body["left"])
            return f"match {left} {op} {selector(left, body['right'], uplink, addresses)}"
        if kind == "mangle":
            return f"write {operand(body['key'])} from {operand(body['value'])}"
        if kind in ("jump", "goto"):
            return f"{kind} {chain(rule, body['target'])}"
        return known(kind, "accept drop reject return continue queue vmap dnat snat masquerade redirect notrack counter log flow dup fwd")

    for row in rows:
        if "table" in row:
            obj = row["table"]
            yield table(dict(obj, table=obj["name"]))
        elif "chain" in row:
            obj = row["chain"]
            line = f"{table(obj)} {chain(obj, obj['name'])}"
            if "hook" in obj:
                hook = known(obj["hook"], "ingress egress prerouting input forward output postrouting")
                typ = known(obj.get("type"), "filter nat route")
                policy = known(obj.get("policy"), "accept drop")
                priority = obj.get("prio")
                if type(priority) is not int:
                    priority = "unknown"
                line += f" type={typ} hook={hook} priority={priority} policy={policy}"
            yield line
        elif "rule" in row:
            obj = row["rule"]
            body = "; ".join(expression(expr, obj) for expr in obj["expr"])
            yield f"{table(obj)} {chain(obj, obj['chain'])}: {body}"
        elif "metainfo" not in row:
            yield "additional nftables object (contents omitted)"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uplink", help="compare selectors with this interface and its addresses locally")
    args = parser.parse_args()
    addresses = []
    if args.uplink:
        try:
            result = subprocess.run(
                ["ip", "-j", "addr", "show", "dev", args.uplink],
                capture_output=True, check=True, timeout=3,
            )
            addresses = [ipaddress.ip_address(a["local"])
                         for link in json.loads(result.stdout) for a in link["addr_info"]]
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            sys.exit("Could not read the uplink addresses. No raw output shown.")
    try:
        summary = list(summarize(json.load(sys.stdin)["nftables"], args.uplink, addresses))
    except (ValueError, KeyError, TypeError, AttributeError, StopIteration):
        sys.exit("No usable nftables JSON. Check sudo/nft for errors; do not share raw rules.")
    print("\n".join(summary) if summary else "No nftables objects reported.")


if __name__ == "__main__":
    main()
