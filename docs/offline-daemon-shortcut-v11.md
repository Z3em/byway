# Offline daemon desktop shortcut (v11)

**Status:** one end-to-end fixed download passed in a fresh offline
GNOME Wayland guest. The [v9 backend](offline-daemon-launch-v9.md) and
[v10 no-permit witnesses](offline-daemon-admission-v10.md) remain
separate checkpoints.

The launch bundle runs the normal untagged `byway` daemon. Its fixed
guest grant opens one bounded shortcut listener only after verified
dual-family readiness. The daemon accepts one connection, retains the
connect-time opener's pidfd, and closes the listener before starting
the request. Only the exact daemon child is placed. The controller
checks fresh post-placement readback, its watch, both exact pidfds,
the request and its deadline, and stop state before its single
nonblocking permit. There is no retry or fallback. Permit is not
proof of exec, successful download, or egress.

The grant authenticates the fixed **account**, not the client's
executable. The bundled literal client is pinned as an artifact, not
enforced as the connected program. As in the
[v7 contract](explicit-policy-launch-v7.md#recommended-design-and-trust-boundary),
the approved account can send the fixed request itself or hand off an
unused connection while the opener remains live. This single-use
offline listener stops after its first accepted connection, even if it
later refuses that request. It makes no availability guarantee against
a bystander racing the shortcut.

## Run and verify

```sh
sh scripts/dualstack-launch-v11-iso.sh /absolute/path/to/launch.iso
sha256sum /absolute/path/to/launch.iso
```

In a fresh no-NIC GNOME Wayland guest, attach the verified ISO read-only
at boot and mount it with effective root ownership at `/mnt`. From the
UID/GID 1000 desktop session run `sudo /bin/bash /mnt/run.sh`. Capture
and acknowledge the ordinary dialog. At `shortcut_ready` launch once
as the same account without sudo:

```sh
gio launch /mnt/byway-v11.desktop
```

Capture and acknowledge the direct dialog, then check the host serial
log with `python3 scripts/dualstack/validate_launch_v11_serial.py SERIAL`.
The guest witness must separate permit from pinned exec and permanent
privilege drop. Match the exact curl connections to the first SYN and
HTTP request at `hostpolp` versus `directp`, including verified IPv4
translation. Read back owned-only cleanup and unchanged foreign state
before tearing down the fixture topology. If any evidence is uncertain,
do not retry on the same overlay.

This is a fixed IPv4/TCP workflow; dual-family readiness does not
establish IPv6 or UDP egress. The image pin covers the static workflow
and stub, not installed curl, Zenity, or their runtime dependencies.
No workstation canary, installation, coexistence, or post-permit
containment claim is part of this test.

## Live result

The ISO with SHA-256
`0d3396cdfd40e2baa226e81733f16f57715863387994400c2fb6fb799a413a9d`
passed. The host validator accepted the serial frame ending
`BYWAY_LAUNCH_V11_END rc=0`. QEMU separately captured the **ordinary**
and **direct** Zenity completion dialogs.

- Both downloads reached `192.0.2.99:39666` and verified the expected
  content. The ordinary curl socket and the peer's first SYN/request
  agreed on `198.51.100.2:41530` on `hostpolp`. Admission was not present
  during the ordinary comparison.
- The normal daemon recorded release of PID 4809. The independent
  observer verified the pinned, permanently dropped workflow and
  correlated its exact curl child with source `198.51.100.2:41544`.
  The zone-zero conntrack lookup matched that socket to
  `203.0.113.2:41544`, seen on the first SYN and HTTP request on
  `directp`. The application launch used no caller sudo.
- The daemon drained and exited. The guest witness verified that the
  endpoint and owned policy and groups were gone and foreign state was
  unchanged.

Temporary host evidence is under `/tmp/opencode/byway-v11-run.b4ch2ynt/`:
`serial.log`, `ordinary-dialog.png`, and `shortcut-dialog.png`. Go race
tests and vet (normal and tagged), 34 Python tests, and byte-identical
ISO rebuilds passed. This successful run did not exercise the full v11
live refusal, stop, and deadline matrix; v9/v10 fault and refusal
witnesses are separate evidence and not a substitute for that matrix.
