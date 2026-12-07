# Offline explicit dual-stack guest fixture

The historical v2 regression passed in an offline Ubuntu QEMU guest
with `BYWAY_DUALSTACK_END rc=0`.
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

The original phases check 72 native IPv4, mapped IPv4 and native IPv6 UDP sends
(connected and unconnected), their socket marks, peer ingress and source;
off-link allowlist misses and connected-subnet destinations; direct descendant
inheritance; explicit-host and unmanaged controls; missing placement and both
partial startups; M1 mark/SNAT counters and exact IPv4 packet mark counters;
and independent family withdrawal on the same PID per epoch. “Connected
subnet” means the on-link gateway, distinct from connected UDP to an off-link
hit. The `E`/`B|E` probes are route lookups only. No TCP, established-socket
migration, or full production IPv6 admission is tested.

The appended [v3 roaming phases](dualstack-explicit-v3.md) expect 36 more
datagrams (108 total). Watch for `DUALSTACK event=roam_entry` for `roam4`,
`roam6`, and `roam0`, all in the real direct group. Compare the PID on
`roam0` through `neither`, `restore6`, `restore4`, and `withdraw6`.
`DUALSTACK event=retained_marks` reports an unmarked socket surviving hook
publication alongside one opened while the hook was attached. After
withdrawal the latter still has `B`; neither retained socket sends.
Socket marks, IPv4 packet-mark counters and peer ingress/source are
separate assertions. Fault cases in the roaming gate test are scripted
(collision, observation gap, lost ACK and bad placement); they do not
inject those failures in the guest.

The fixture sizes its `BPF_PROG_QUERY` argument as the kernel's full
152-byte `union bpf_attr` and reads `prog_cnt` at offset 24. That is
settled: if a run stops early in the test harness, record the last
`DUALSTACK event=`, discard the overlay and report; do not re-investigate
the harness itself.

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
