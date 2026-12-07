# Offline explicit dual-stack guest fixture

The offline Ubuntu QEMU guest passed with `BYWAY_DUALSTACK_END rc=0`.
Both partial startups and missing placement were refused. Each withdrawal
order held the same already-placed PID through all its stages. The peer
verified all 72 expected UDP datagrams, and the M1 counters and packet
mark observations matched the native and mapped IPv4 paths.

Use only a trusted locally built read-only ISO on an offline disposable
Linux/amd64 QEMU/KVM overlay, with no production Byway process. Build with
cached Go dependencies and `xorriso`:

```sh
sh scripts/dualstack-guest-iso.sh dual.iso
```

Attach as the guest CD. From the normal guest user's TTY (existing sudo only),
mount the CD read-only at `/mnt` using the guest's CD device (commonly `sr0`):

```sh
sudo mount -o ro /dev/sr0 /mnt
sudo sh /mnt/run.sh
```

No installs, sudoers changes, payload arguments or guest network uplink. The
run creates two private network namespaces with synthetic documentation
addresses and a temporary protected cgroup parent, never a real VPN. Look for
`DUALSTACK assertions passed`, the peer datagram count, and
`BYWAY_DUALSTACK_END rc=0` on the terminal/serial log. A failure, timeout or
missing final success line means discard the overlay; do not retry on that
overlay or remove ambiguous state by hand.

The guest checks 72 new native IPv4, mapped IPv4 and native IPv6 UDP sends
(connected and unconnected), their socket marks, peer ingress and source;
off-link allowlist misses and connected-subnet destinations; direct descendant
inheritance; explicit-host and unmanaged controls; missing placement and both
partial startups; M1 mark/SNAT counters and exact IPv4 packet mark counters;
and independent family withdrawal on the same PID per epoch. “Connected
subnet” means the on-link gateway, distinct from connected UDP to an off-link
hit. The `E`/`B|E` probes are route lookups only. No TCP, established-socket
migration, or full production IPv6 admission is tested.

Host-side `bash scripts/dualstack/smoke.sh` checks topology and the
counterfactual lookups in disposable unprivileged user/network namespaces.
Optionally exercise the actual M1 marking/SNAT and IPv6 transaction in that
topology, with test enrollment and an explicitly injected mapped socket mark:

```sh
go test -c -tags 'byway_dualstack_fixture byway_ipv6_evidence_fixture' -o dual.test .
BYWAY_DUALSTACK_TEST_BINARY=$PWD/dual.test bash scripts/dualstack/smoke.sh
```

The mechanical smoke cannot establish the guest's cgroup, credential or
BPF behavior.
