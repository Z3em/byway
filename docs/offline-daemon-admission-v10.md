# Offline daemon launch admission (v10)

**Status:** the no-listener preflight and both no-permit prerequisites
passed. The real shortcut listener is still unwired. The
[v9 backend witness](offline-daemon-launch-v9.md) verified actual daemon
policy ownership and cleanup with admission absent. The
[v8 download fixture](download-guest-fixture.md) verified the desktop
workflow, but its launch controller was not the daemon. Neither result
verifies this integration.

The candidate preflight has no listener and cannot send a permit. It
checks the anchored grant and pinned images, then starts and places a
gated child before obtaining fresh dual-family policy readback. The
controller closes the gate without releasing the child. Its private
socketpair only probes whether `SO_PEERPIDFD` is available; it does not
prove connect-time opener identity across a held-open handoff.
Local tests passed and the preflight ISO rebuilt byte-for-byte.

```sh
sh scripts/dualstack-launch-v10-preflight-iso.sh /absolute/path/to/preflight.iso
sha256sum /absolute/path/to/preflight.iso
```

In the same disposable no-NIC guest profile as v9, attach the verified
ISO read-only at boot and mount it with effective root ownership at
`/mnt`. From the ordinary guest terminal run `sudo /bin/bash /mnt/run.sh`
and capture serial output. This is a prerequisite test, not a shortcut
or desktop test.

The ISO with SHA-256
`4e3d6a931cd85a5320a0db7c3816588c77b9a5904e9e3dee590e34542b00c8a1`
passed in a fresh offline guest. The normal daemon recorded the
socketpair capability check, backend readiness, and successful
post-placement verification for exact child PID 3287 without a
permit. It closed the gate and completed cleanup. The guest witness
confirmed restored route and nftables baselines, with owned groups and
admission absent. The host frame ended `BYWAY_PREFLIGHT_V10_END rc=0`.
Temporary serial evidence: `/tmp/opencode/byway-v10-run.6nnzfmsn/serial.log`.
The run did not exercise a live invalidation during a pending
verification or verify a connected socket's opener after handoff.

## Test-only prerequisite witnesses

The separate `--witness` artifact compiles in two no-permit test paths.
The normal daemon build contains neither the witness listener nor the
test rendezvous. Build it with:

```sh
sh scripts/dualstack-launch-v10-preflight-iso.sh --witness /absolute/path/to/witness.iso
```

Use the same fresh, offline, checksum-verified guest procedure as the
preflight. The private test listener checks that a retained connect-time
pidfd sees the original opener exit while a same-account holder can
still use the handed-off connection. It never spawns a child. The
placement witness parks the start of readback **after** it verifies the
exact child has placed itself. The guest harness deprecates the fixed
IPv6 source in the policy namespace; the controller must veto on the
real watch notification, close the gate, and reap the child before
readback starts. This does not test an in-flight kernel read or a final
listener-to-permit turn. Neither witness can release a workflow.

The reviewed witness ISO
(`1f033b5c9846ccc466a1544bf0451dac9f7b4e65d52644533823a4164bd43897`)
passed in a fresh offline guest. The retained opener pidfd reported
exit while the exact same-account holder continued using the connection.
After the independent placement check, the daemon recorded a
`topology-change notification`, closed the pending gate before expiry,
and reaped the stub without starting readback or executing the workflow.
The guest witness confirmed owned removal and the unchanged foreign
baseline. The host frame ended `BYWAY_WITNESS_V10_END rc=0`; temporary
evidence is `/tmp/opencode/byway-v10-run.js27im3d/serial.log`.

## Trust and permit

Use the normal daemon and its startup-only explicit mode, off by default
and mutually exclusive with legacy/M1. Keep the v9 backend-only profile
as a separate test and rollback target. Provision the fixed grant, stub,
workflow, and literal desktop client together on a new checksum-verified,
read-only guest ISO. Anchor the grant and the static image objects to
that mount and approved artifact identity; verify the opened objects and
retain the image descriptors through exec. An ISO's own label is not a
trust root. There is no installed-path fallback. The pin does not cover
the installed curl, Zenity, or their runtime dependencies.

Retain the [v7 ordering](explicit-policy-launch-v7.md): the daemon's exact
child is gated while privileged; commit only after exact placement and
fresh dual-family readback; then close control and privileged handles,
permanently drop privileges, and exec the pinned workflow. The request
supplies no paths, commands, environment, cwd, descriptors, or PID.
Authenticate the connecting account and retain its exact opener pidfd
and the spawn-time child pidfd through permit. No numeric PID fallback.
Permit is neither exec nor egress, and a post-permit setup failure
does not fall back.

The daemon controller alone consumes the policy watch, latches
invalidation, and writes the final permit. Slow client I/O, child setup,
and bounded read-only verification must not delay invalidation. One
verification slot is sufficient; tag the result to the attempt and
observation generation. Discard stale or late results. Before the
nonblocking gate write, check the exact placement and child, fresh
post-placement policy evidence for both families, watch health, live
opener and child handles, connection state and record count, deadline,
and stop state. No atomicity with outside changes is implied. The stub
independently rejects an expired permit.

## Verification gates

Before enabling a listener, verify the integrated prerequisites in the
offline guest: exact pidfd acquisition, exact placement, healthy watch
in the policy namespace, and bounded invalidation even with a stalled
client or delayed readback. A no-listener prerequisite witness is not
a desktop routing pass. Keep fixture callbacks and fault injection out
of the shipped path.

Then exercise refusal and exact pending-child cleanup on bad
account/record/pin, missing handle, unsafe placement, opener exit
(including an open duplicated connection), disconnect, expiry, either
family unready or invalidated, observer loss, stop, and daemon death.
In a fresh no-NIC GNOME guest, independently observe both completion
dialogs and correlate the two exact curl sockets to the first SYNs and
HTTP requests at `hostpolp` versus `directp`. Verify the protected
translation explicitly. Check owned cleanup and unchanged foreign
state before removing fixture topology. This is one fixed IPv4/TCP
workflow, not a dual-stack egress or generic-app claim.

On a fault or stop, latch closed, stop admission and close pending
gates before cleanup. Reap only exact pending children; drain released
work only during orderly shutdown while policy remains verified. Never
claim containment after permit, adopt residue, or retry an indeterminate
reply. Discard an uncertain overlay and return to v9. No deployments,
package installs, workstation prerequisites, or service activation
are authorized by this milestone.
