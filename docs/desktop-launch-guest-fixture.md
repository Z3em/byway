# v7 desktop launch guest fixture

This is the separate, offline-only fixture for the
[v7 desktop launch contract](explicit-policy-launch-v7.md). It does not
enable a production listener or change the v5 suite.

## Run in a disposable guest

Build the guest ISO from the repository root:

```sh
sh scripts/dualstack-launch-v7-iso.sh /absolute/path/to/desktop.iso
```

Use the [offline QEMU setup](dualstack-guest-fixture.md): a fresh overlay,
no virtual NIC, and verified read-only media. Log into the graphical
GNOME Wayland guest as UID/GID 1000. The fixed profile uses
`/run/user/1000/wayland-0`; X11 and session discovery are out of scope.
Mount the ISO read-only at `/mnt` with effective root ownership. If an
optical mount applies the desktop UID, use the
[checksum-verified loop mount](explicit-launch-guest-fixture.md) rather
than changing the launcher check.

Run `sudo /bin/bash /mnt/run.sh` from a guest graphical terminal. When
it prints `V7 event=shortcut_ready`, launch the literal desktop entry
once from the same ordinary account, **without sudo**:

```sh
gio launch /mnt/byway-v7.desktop
```

The ordinary comparison shows a teal/gold checkerboard; the `direct`
shortcut shows purple/gold. Capture both from the VM display. Verify the
serial evidence on the host:

```sh
python3 scripts/dualstack/validate_launch_v7_serial.py SERIAL_CAPTURE
```

Both screen evidence and a successful serial validation are required.
A failed phase, absent or ambiguous evidence, or uncertain cleanup
means discard the overlay without retrying on it.

## Standalone pending-controller-death evidence

This is a separate ISO, not an option to the graphical runner. From
the repository root, build it twice to different, nonexistent outputs
if checking reproducibility:

```sh
sh scripts/dualstack-launch-v7-iso.sh --death-only /absolute/path/to/death.iso
sha256sum /absolute/path/to/death.iso
```

In a **fresh disposable QEMU/KVM overlay**, with no virtual NIC, no
other fixture instance, and host serial capture enabled, attach the
checksum-verified death ISO as read-only media. Mount it at `/mnt`
with effective root ownership as above. Log in using UID/GID 1000 on a
guest tty and run exactly:

```sh
sudo /bin/bash /mnt/run-death.sh
```

No graphical login, desktop interaction, network setup, or settings
changes are needed. Do not invoke either binary by hand. Validate the
capture on the host:

```sh
python3 scripts/dualstack/validate_launch_v7_death_serial.py SERIAL_CAPTURE
```

The supervisor requires a clone-created controller pidfd and a
clone-created launcher child pidfd, transferred over a private
inherited channel only after the real stub reports placement. It
matches the still-live child to the pinned stub, its controller parent,
and the sole member of the owned `direct` cgroup before signaling only
the controller. The controller cannot leave the pre-permit hook or
authorize release. The supervisor observes and reaps the controller
after `SIGKILL`, then observes and reaps the adopted child with native
status 125 before the original permit deadline. The only possible gate
writer died without sending a permit, so the stub cannot drop IDs or
exec the probe. The unmodified fixed client exits with unknown status
and does not fall back. The successful frame also requires the exact
client reaped, owned cgroups empty and removed, and the owned admission
socket/directory removed.

On failure or interruption the wrapper cannot produce valid success
evidence. The supervisor closes the control channel and attempts
bounded cleanup of exact known tasks; it does not guess an identity or
drain a group. Discard the overlay on any error, missing evidence, or
uncertain cleanup; do not retry on that overlay.

## Verified result and limits

The final v7 ISO completed with `BYWAY_LAUNCH_V7_END rc=0` in the
offline GNOME Wayland guest. QEMU screen readback independently captured
both 440×230 checkerboards. The serial validator confirmed the pinned
probe exec as the unprivileged user in `direct`, twelve first TCP/UDP
paths across ordinary and shortcut launches (native IPv4, mapped IPv4,
and native IPv6), and independent cleanup with foreign state unchanged.
No SELinux profile or `fs.suid_dumpable` change was used for this run.

The standalone v7 pending-controller-death run passed in a separate
fresh overlay. The host validator confirmed the pending exact-child
witness, controller death, the stub's exit before its deadline with no
permit or probe exec, the client's unknown result without fallback, and
removal of owned admission and cgroup resources. This verifies death
while pending, not behavior after a permit or a live routing fault.

The separate v5 seven-phase checkpoint remains the evidence for its
original launcher. The v7 fixtures do not establish support for other
compositors, real desktop apps, single-instance relays, or a live
workstation.
