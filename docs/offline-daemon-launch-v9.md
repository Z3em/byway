# Offline daemon launch integration (v9)

**Status:** the backend-only witness has passed. Admission remains
unwired, and deployment is out of scope. The
[v8 guest fixture](download-guest-fixture.md) passed, but
its controller ran in a tagged test binary. This milestone uses the
normal `byway` binary through `main` and `Daemon.Run`.

The startup seam validates the literal grant, refuses mixed modes and
reload activation, and uses the candidate's common cgroup interlock.
The backend runs both kernel policy families under the normal daemon
entry point. Admission is still unwired. The backend witness establishes
policy readback and cleanup, not protected exec or packet egress.

## Backend-only witness

```sh
sh scripts/dualstack-backend-v9-iso.sh /absolute/path/to/backend-v9.iso
sha256sum /absolute/path/to/backend-v9.iso
```

Attach the ISO read-only at boot in a fresh offline guest with no virtual
NIC. Mount it at `/mnt` with effective `root:root` ownership, using a
[checksum-verified loop mount](explicit-launch-guest-fixture.md) if
necessary. The guest must already have `ip`, `nft`, and Python. From the
UID/GID 1000 desktop session run `sudo /bin/bash /mnt/run.sh` and collect
the host serial log. No login-time shortcut or application is launched.

The witness starts the actual daemon in separate namespaces for orderly
stop and an IPv6 topology fault. It checks readback for both address
families, confirms no admission socket, and inspects owned policy and
foreign state after the daemon exits. This stage is separate from the
end-to-end desktop acceptance below.

The first live run stopped in the orderly phase before readiness:
the daemon rejected IPv4 nftables output-chain readback with `invalid
rtnetlink dump framing`. Admission stayed absent. The daemon reported
verified startup unwind, but the independent witness did not reach its
post-readiness cleanup checks or the fault phase. The serial frame ended
with status 1; the guest was stopped and its overlay marked not to reuse.

The repaired ISO
(`20c69b34453988e7a3333161532301b15ccf300a2a85673f4ca1e0cd42a4c80f`)
passed in a fresh guest. The nftables decoder now checks the kernel's
`MULTI | APPEND` rule-record flags separately from the successful
`MULTI` terminal record. The independent witness recorded
`before → ready → closed_clean` with admission absent in both phases.
The normal daemon reported verified readiness and cleanup on orderly stop.
In the fault phase, an IPv6 topology notification caused invalidation
and daemon exit status 1 as expected; independent readback still
confirmed owned-only cleanup and foreign-state preservation.
The complete host frame ended `BYWAY_BACKEND_V9_END rc=0`.
The temporary capture is `/tmp/opencode/byway-v9-run.t92u3shf/serial.log`.

## Contract

- Explicit launch is a startup-only mode, default off and mutually
  exclusive with legacy/M1. With it off, there is no launch listener,
  launch worker, or launch-owned state. A reload cannot enable it.
  Refuse invalid or mixed enabled configuration before mutation; never
  fall back to another mode.
- Use a common startup interlock across the candidate binary's modes,
  held through teardown. This does not exclude older binaries that ignore
  the interlock. Verify the fresh guest has no competing instance or
  service that can start one. Do not adopt existing state or change an
  installed service to make this test pass.
- The daemon must own and verify the actual IPv4 and IPv6 policies and
  the direct cgroup before it opens admission. The disposable guest
  harness supplies topology and independent observations, not readiness
  or permission. If the daemon cannot own both families, keep admission
  closed. A startup seam is not a backend pass.
- Keep the [v7 launch contract](explicit-policy-launch-v7.md): one
  connect-time trusted account and fixed `direct` shortcut, the exact
  opener's live pidfd through permit, and only the daemon's exact child
  placed. Check placement and fresh readiness for both address families
  before committing the permit. Close privileged handles, permanently
  drop privilege, and exec the pinned image. A permit is not evidence
  of exec or egress. A post-permit setup failure stops without fallback.
- Retain the fixed, checksum-verified read-only guest desktop bundle.
  The pin covers the native stub and workflow, not installed curl,
  Zenity, or their runtime dependencies. The request supplies no
  executable, argv, environment, cwd, PID, or descriptor.

## Acceptance and rollback

First prove default-off behavior, refusal of mixed or competing starts,
and no reload activation. Then, in a fresh GNOME Wayland guest without a
virtual NIC, test refusals before workflow exec: wrong account or
malformed request, unavailable exact handles or image pin, placement
failure, either family unready or invalidated, opener death or
disconnect, expiry, and stop. A stalled client must not delay
invalidation. Record exact pending-child exit and reap where applicable.

Compare the same ordinary and protected v8 download. Keep final permit
and dropped, pinned exec as separate evidence. Correlate each exact curl
child's IPv4/TCP socket with the independently observed first SYN and
request at `hostpolp` versus `directp`, including the verified source
translation. Capture both dialogs. Ordinary launch has no admission or
new placement. Both-family readiness does not establish IPv6 or UDP
egress in this milestone.

Close admission and invalidate permits first on shutdown or failure.
Reap only exact pending children; make no post-permit containment claim
on fault. Withdraw only verified owned policy and remove only verified
empty owned groups. Check cleanup and preservation of foreign state
before the guest harness tears down its topology. Do not move live
processes, retry an indeterminate reply, adopt residue, or automatically
rearm. Discard an ambiguous overlay; retain v8 as the last fixture
checkpoint.

No workstation activation, deployment, legacy/M1 coexistence, generic
app support, or host prerequisites are part of this milestone.
