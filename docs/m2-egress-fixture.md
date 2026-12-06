# Offline M2 fixed first-socket egress fixture

This is the follow-up to the [fixed terminal probe](m2-v1.md#fixed-terminal-sudo-probe-guest-only).
It uses a separate `BYWAY_M2_EGRESS` ISO; neither earlier CD entry point
changes. This fixture is not a launcher, deployment, VPN test, or activation
path. It has no production policy/configuration, Steam/Proton/GUI, enrollment
watcher, or configurable command.

## Run in a disposable guest

On the build machine, without sudo:

```sh
sh scripts/m2-egress-guest-iso.sh /absolute/path/byway-m2-egress.iso
```

Attach only the trusted ISO you built to a disposable x86-64 QEMU/KVM Linux
guest **with no virtual NIC**. In the guest, mount it read-only at `/mnt`
(e.g. `sudo mount -t iso9660 -o ro,nosuid,nodev,exec /dev/sr0 /mnt` if
`/dev/sr0` is the fixture CD). Then, **from the normal user's terminal**,
run the fixed probe with one sudo command:

```sh
sudo -- /bin/sh /mnt/run.sh
```

This uses existing sudo authority and requires a real terminal and nonzero
sudo caller UID/GID; it does not install a sudo rule or prove there was a
fresh password prompt. Do not copy the files to writable storage or grant
any new shell authority for this test. The guest needs cgroup v2 with
protected writable fixture creation, BPF cgroup socket-create links, IPv6,
veth, `ip`, `iproute2` policy rules, `findmnt`, `systemd-detect-virt`,
`unshare`, `nsenter`, `timeout`, `setpriv`, and `/usr/bin/python3`; no
packages are installed or modules explicitly manipulated by the fixture.

## What the assertions mean

In a new network namespace with only down loopback at entry, the fixture
creates two veth links to two peer interfaces in a second namespace. Only
the direct cgroup gets the existing lab's unpinned early `BPF_CGROUP_INET_SOCK_CREATE`
program: for native `AF_INET6`, set `0x10000` only if the existing mark is
zero. The separate host group has no fixture program. The exact test rule
matches local output (`iif lo`), destination `2001:db8:99::1/128`, and all
32 bits of `0x10000`; only then use table 1717. This follows the exact rule
shape of the [offline rollback fixture](ipv6-evidence-fixture.md#exact-staging-and-rollback),
not the older lab's bit-selector and not a production rule install. Exact
unmarked/main routes represent synthetic host policy; no VPN is modeled.

For each fixed placement the foreground worker writes `0` to its target
`cgroup.procs`, checks membership, records its PID and execs `setpriv`.
The fixed payload checks PID and cgroup again, all four UIDs and GIDs,
supplementary groups, all five capability sets and `NoNewPrivs` before
opening any socket. It creates a native IPv6 UDP socket first, reads
`SO_MARK` before the first send, and sends one datagram with no bind or
connect. Then it repeats for native IPv4. No payload mark is set by Python.
The peer corroborates route selection using received ancillary packet info
(ingress interface and destination) and the received source. It does not
read the sender socket mark off the wire.

| Placement | Socket | Immediate `SO_MARK` | Peer ingress | Observed source expected |
|---|---|---:|---|---|
| direct | IPv6 (first) | `0x10000` | `directp` | `2001:db8:10::2` |
| direct | IPv4 | `0x0` | `hostpolp` | `198.51.100.2` |
| host | IPv6 (first) | `0x0` | `hostpolp` | `2001:db8:20::2` |
| host | IPv4 | `0x0` | `hostpolp` | `198.51.100.2` |

An absent cgroup is tried first while the peer already listens. The
failed write returns a distinct status before `setpriv`/Python; there
must be no `placed`, `credentials`, or `socket_created` for `absent`.
The receiver rejects the reserved absent token or any extra/duplicate
packet received on either path. After all four positive packets and
completion of the senders, it observes another 500 ms of bounded
silence. This is a negative observation for the fixed test traffic, not
a claim of no arbitrary background packets or indefinite silence.

Require exit status zero and the serial frame from
`BYWAY_M2_EGRESS_BEGIN` through `BYWAY_M2_EGRESS_END rc=0`. In it, require:

- `hook state=attached profile=direct`, then `placement_refused
  profile=absent reason=self_move`.
- For each of `direct`, then `host`: `placed`, `credentials`, first
  `socket_created` with `ordinal=1 family=inet6`, then `ordinal=2
  family=inet`. The four PID-bearing records for a profile must agree;
  the two placements must be distinct fixture siblings.
- `hook state=closed profile=direct`; exactly the four matching
  `peer_packet` records in any receive order, four-packet `peer_complete`
  with `absent_packets=0 extra_packets=0`, and `cleanup result=removed`.
  The peer log is relayed after the run; its printed position relative
  to the sender records is not a timing observation.
- `BYWAY_M2_EGRESS_ASSERTIONS placements=2 sockets=4 peer_packets=4 absent_packets=0`.

The loader holds only its unpinned BPF link and normally closes it after
the socket owners exit. The fixture removes only its created empty
cgroups; only its own namespace processes are stopped and namespace
teardown reclaims the temporary links and policy. It never relocates
another PID, deletes a pre-existing group, or flushes guest routes. If
the bounded run is interrupted or cleanup fails, discard the disposable
overlay; do not broaden cleanup.

## Host mechanical smoke and evidence limits

```sh
bash scripts/m2-egress/smoke.sh
```

Run as an ordinary account with authorized unprivileged user/network
namespaces. This exercises the same veth topology, rules, and receiver,
without touching cgroups or loading BPF. A synthetic sender sets its own
mark with namespace-local authority. The four real packet observations
must match the matrix. A combined mark `0x10020` must instead land on
host policy and fail the peer assertion, and injecting an absent token
must fail the silence control. The smoke driver is not on the CD.

The mechanical smoke and the offline Ubuntu QEMU guest run both passed.
The guest's serial log showed the same PID from placement through
credential drop and both socket creations for each profile. The direct
profile's first IPv6 socket carried `0x10000` and its packet reached the
direct peer. The host profile's IPv6 packet and both native IPv4 packets
reached the host-policy peer. The missing-placement control sent no
observed packet; the owned link closed and the cgroups were removed.
The final serial frame reported `placements=2 sockets=4 peer_packets=4
absent_packets=0` and exit status zero.

This tests fixed UDP probes in synthetic namespaces, not configurable
payloads, production launcher authorization, Steam, or admission alongside
the reactive M1 watcher.
