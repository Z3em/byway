# Offline explicit dual-stack guest fixture

The historical v2 regression passed in an offline Ubuntu QEMU guest
with `BYWAY_DUALSTACK_END rc=0`.
Both partial startups and missing placement were refused. Each withdrawal
order held the same already-placed PID through all its stages. The peer
verified all 72 expected UDP datagrams, and the M1 counters and packet
mark observations matched the native and mapped IPv4 paths.

Use only a trusted locally built read-only ISO on an offline disposable
Linux/amd64 QEMU/KVM overlay, with no production Byway process. Build with
cached Go dependencies, Python 3 and `xorriso`:

```sh
sh scripts/dualstack-guest-iso.sh dual.iso
```

For the established lab, use a temporary copy of AQEMU's saved guest
profile to preserve its display and performance settings. In the copy,
verify that there is no network adapter, the writable disk is a fresh
overlay, and the fixture CD is read-only. Do not boot the original disk
directly or change the saved profile.
If AQEMU opens a separate QEMU GTK window, use **View → Zoom to Fit**.
On builds that support it, the temporary profile can pass
`-display gtk,zoom-to-fit=on` to make window fitting the launch default.
Zoom to Fit preserves the guest aspect ratio, so a differently shaped
window can still show black bars. Host GTK theme parsing warnings are
separate from the guest result; diagnose them on the launcher side without
changing the saved profile or the host's default theme.

Attach as the guest CD. From the normal guest user's TTY (existing sudo only),
mount the CD read-only at `/mnt` using the guest's CD device (commonly `sr0`):

```sh
sudo mount -t iso9660 -o ro,uid=0,gid=0 /dev/sr0 /mnt
sudo sh /mnt/run.sh
```

The launcher requires the guest to see the media and native binaries as
root-owned. The explicit `uid=0,gid=0` avoids inheriting a guest mount
default that maps the volume to the ordinary user.

With no arguments, `run.sh` runs UDP, TCP, observer-loss, orderly stop,
IPv6 notification, the foreground runtime prototype, and then the
[protected launcher phase](explicit-launch-guest-fixture.md). Each phase
has fresh isolation and the suite stops at the first failure. Pass `all`
for only the historical six phases, or `udp` for the first phase alone.
On the host,
verify the captured serial log with
`python3 scripts/dualstack/validate_runtime_serial.py SERIAL_CAPTURE`;
there is no need to transcribe guest output. The four- and five-phase
blocks retain their existing trailers; the historical six-phase frame ends
with `BYWAY_RUNTIME_SUITE_END rc=0`. Validate the launcher frame separately.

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

On 2026-12-07 the rebuilt v3 CD passed in a fresh offline QEMU overlay:
the serial log recorded `roam_prepared`, all three roaming entries, the
same-PID recovery and retained-mark stages, 108 unique peer-verified UDP
datagrams, and `BYWAY_DUALSTACK_END rc=0`.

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
sh scripts/fixture-go.sh test -c -tags 'byway_dualstack_fixture byway_ipv6_evidence_fixture' -o dual.test .
BYWAY_DUALSTACK_TEST_BINARY=$PWD/dual.test bash scripts/dualstack/smoke.sh
```

The mechanical smoke cannot establish the guest's cgroup, credential or
BPF behavior.

The separate unprivileged post-prepare replay requires a seam-tagged binary
(the guest ISO binary does not include this test):

```sh
sh scripts/fixture-go.sh test -c -tags 'byway_dualstack_fixture byway_ipv6_evidence_fixture byway_roaming_seam' -o roaming-seam.test .
BYWAY_ROAMING_SEAM_BINARY=$PWD/roaming-seam.test bash scripts/dualstack/roaming-seam.sh
```

The replay stubs the cgroup/BPF hook query; it does not satisfy the guest gate.

## Separate TCP phase

On an artifact built with TCP support, run the no-argument UDP regression
first. After its success marker, run `sudo sh /mnt/run.sh tcp`. Each
invocation builds fresh private namespaces and uses separate counters. If
either invocation fails or times out, discard the overlay rather than
running another phase on it.

The TCP phase expects 72 fresh connections across native IPv4, mapped IPv4,
and native IPv6. It checks the peer's SYN ingress and wire tuple, the
completed connection and fixed request/reply, the pre-connect socket mark,
and separate IPv4 packet-mark and SNAT counters. Require the TCP peer
completion report and `BYWAY_DUALSTACK_END rc=0` for that invocation.
This tests fresh connections, not established-flow migration or production
runtime behavior.

On 2026-12-07 the same guest CD passed both phases, in separate invocations
with fresh namespaces. The UDP peer counted 108 unique datagrams; the TCP
peer reported `72 accepted; 0 duplicate SYNs`. Each serial frame ended
with `BYWAY_DUALSTACK_END rc=0`.

## Observer loss

The fixed `observer-loss` phase parks a direct child before socket creation
with both families' policy published. The wrapper confirms that state,
terminates the actual peer observer, and independently checks the original
namespace and cgroup before teardown. The automated suite passed with
observer exit status 143, an admission latch from the observer pidfd,
zero callbacks on the same gate's refusal, both families' owned policy
absent, an empty direct cgroup, and unchanged fixture topology.

This is evidence for one bounded checkpoint with a parked child, not for
continuous detection, concurrent workload containment, or orderly stop.

## Orderly stop

The fourth suite phase requests a cooperative stop while the original
observer is healthy. In the verified guest run, the controller latched
admission and refused to reopen (`callbacks=0`). Before teardown, the
wrapper verified policy absence in both families, an empty direct cgroup,
and unchanged topology with the original observer still alive. Only then
did the observer exit normally (`status=0`). The host validator accepted
all four phases and `BYWAY_DUALSTACK_ALL_END rc=0`. This is a fixed fixture
test with a parked child, not evidence for a production service shutdown
under workload.

## IPv6 notification and receive gap

The final phase (also selectable as `ipv6-notify`) passed in the guest.
Real `RTM_NEWADDR` notifications for the fixed source triggered fresh
topology checks. The peer saw IPv6 move from direct to synthetic host
policy on deprecation and back to direct on restoration. IPv4 stayed
direct and the placed child PID did not change.

A deliberately short receive returned real `MSG_TRUNC`. The admission
gate latched and refused to rearm; independent readback verified both
families' owned policy absent and foreign policy unchanged before
teardown. This was induced truncation, not spontaneous queue overflow,
and does not establish continuous production observation.

## Foreground runtime prototype

The sixth phase passed in the guest. The process handled notification
wakeups, verified and reconciled policy, and issued fresh TCP permits to
one placed child. The wrapper injected address changes and independently
verified outcomes without scheduling attempts. Nine attempts completed
at the peer: six counted as stable (one per family in each of the three
states); three were reported as transition or unproved, not counted as
stable evidence.

The runtime baseline waits for link-local duplicate-address detection and
compares the unfiltered peer snapshot again at stop. The wrapper verified
withdrawal of both families, empty direct placement and unchanged foreign
policy before teardown. This was an orderly guest stop, not a guest fault
test of the new loop; its fault path was tested separately with seams.
