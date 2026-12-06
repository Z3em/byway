#!/usr/bin/env python3
"""Fixture-only snapshot/reconcile observer for the synthetic IPv6 topology."""
import json
import os
import select
import signal
import subprocess
import sys
import time


ADDR = "2001:db8:10::2"
GW = "2001:db8:10::1"
RULE = "priority 217 to 2001:db8:99::1/128 fwmark 0x10000/0x10000 lookup 1717".split()
ROUTE = f"2001:db8:99::1/128 via {GW} dev direct src {ADDR} table 1717".split()
BOUND = 2.0
stopping = False


def ip(*args, missing=None):
    p = subprocess.run(
        ["ip", "-6", *args], capture_output=True, text=True, timeout=1,
        env={**os.environ, "LC_ALL": "C"},
    )
    if missing is not None and p.returncode == 2 and p.stderr.strip() == missing:
        return "[]"
    p.check_returncode()
    return p.stdout


def via_direct(route):
    return route.get("gateway") == GW and route.get("dev") == "direct"


def candidate_table():
    return json.loads(ip("-j", "route", "show", "table", "1717",
                         missing="Error: ipv6: FIB table does not exist.\nDump terminated"))


def snapshot():
    addr = next((a for link in json.loads(ip("-j", "addr", "show", "dev", "direct", "scope", "global"))
                 for a in link["addr_info"]
                 if a.get("local") == ADDR and a.get("prefixlen") == 64), None)
    default = next((r for r in json.loads(ip("-j", "route", "show", "table", "main", "default"))
                    if via_direct(r)), None)
    # An expired FIB entry can still be dumped until GC. The off-allowlist
    # probe with the exact fixture host exception mark tests kernel lookup
    # usability, including the subsecond period when `expires` rounds to 0.
    lookup = json.loads(ip("-j", "route", "get", "2001:db8:99::2", "mark", "0xca6c",
                           missing="RTNETLINK answers: Network is unreachable"))
    address_state = "absent" if addr is None else (
        "permanent" if addr["valid_life_time"] == 4294967295 else "finite"
    )
    route_state = "absent" if default is None or not any(map(via_direct, lookup)) else (
        "finite" if "expires" in default else "permanent"
    )
    return (address_state, route_state), (
        f"valid_lft={None if addr is None else addr['valid_life_time']} "
        f"main_dump_expires={None if default is None else default.get('expires', 'unset')} "
        f"main_lookup={'direct' if any(map(via_direct, lookup)) else 'not-direct'}"
    )


def stop(*_):
    global stopping
    stopping = True


def main():
    outer = os.readlink("/proc/self/fd/3")
    if not outer.startswith("net:[") or outer == os.readlink("/proc/self/ns/net"):
        raise RuntimeError("requires a distinct fixture network namespace and outer fd 3")
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, stop)
    # Refuse preexisting state; do not adopt or delete anything not installed here.
    if ip("rule", "show", "priority", "217") or candidate_table():
        raise RuntimeError("candidate priority/table not empty at observer start")
    rule = False
    previous, previous_sample = None, None
    deadline = time.monotonic() + 60
    try:
        while not stopping and time.monotonic() < deadline:
            sample = time.monotonic()
            state, evidence = snapshot()
            observed = time.monotonic()
            # At the timer boundary iproute2 can omit `expires` for one
            # tick while the route is still usable. The driver never
            # restores a finite timer before observing its loss.
            if previous == ("permanent", "finite") and state == ("permanent", "permanent"):
                state = previous
            want = "absent" not in state
            changed = want != rule
            if want and not rule:
                ip("route", "add", *ROUTE)
                ip("rule", "add", *RULE)
                rule = True
            elif not want and rule:
                ip("rule", "del", *RULE)
                rule = False
                ip("route", "del", *ROUTE)
            applied = time.monotonic()
            if state != previous:
                upper = applied - previous_sample if changed and previous_sample is not None else None
                if upper is not None and upper > BOUND:
                    raise RuntimeError(f"transition exceeded {BOUND}s bound: {upper:.3f}s")
                print(f"EXPIRY state={'/'.join(state)} policy={'eligible' if rule else 'fallback'} "
                      f"{evidence} snapshot_to_policy_ms={(applied-observed)*1000:.1f} "
                      f"last_old_sample_to_policy_ms={'n/a' if upper is None else round(upper*1000, 1)} "
                      f"bound_ms={BOUND*1000:.0f}", flush=True)
            previous, previous_sample = state, sample
            if select.select([sys.stdin], [], [], 0.1)[0]:
                if sys.stdin.readline() not in ("quit\n", ""):
                    raise RuntimeError("unexpected observer command")
                break
        else:
            if not stopping:
                raise RuntimeError("observer lifetime exceeded")
    finally:
        # Inspect actual state even after a command timeout (the kernel may
        # have applied a mutation before the subprocess was reaped).
        try:
            if ip("rule", "show", "priority", "217"):
                ip("rule", "del", *RULE)
        finally:
            if candidate_table():
                ip("route", "del", *ROUTE)
        if ip("rule", "show", "priority", "217") or candidate_table():
            raise RuntimeError("candidate policy survived observer cleanup")
        print("EXPIRY observer cleaned", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
