#!/usr/bin/env python3
"""Short-lived, token-gated IPv4 UDP peer for the Byway canary."""

import argparse
import hmac
import re
import secrets
import socket
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=49173)
    parser.add_argument("--seconds", type=int, default=300)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535 or not 1 <= args.seconds <= 900:
        parser.error("use an unprivileged port and a lifetime of 1–900 seconds")
    token = secrets.token_hex(32).encode()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", args.port))
        end = time.monotonic() + args.seconds
        print(f"UDP/{args.port}, expires in {args.seconds}s. Token (keep local):", flush=True)
        print(token.decode(), flush=True)
        while (remaining := end - time.monotonic()) > 0:
            sock.settimeout(remaining)
            try:
                data, peer = sock.recvfrom(128)
            except socket.timeout:
                break
            match = re.fullmatch(rb"BYWAY1 ([0-9a-f]{64}) ([0-9a-f]{32})", data)
            if not match or not hmac.compare_digest(match[1], token):
                continue
            reply = b"BYWAY1 " + match[2] + b" " + peer[0].encode("ascii")
            sock.sendto(reply, peer)


if __name__ == "__main__":
    main()
