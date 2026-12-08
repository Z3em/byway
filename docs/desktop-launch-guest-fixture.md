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

## Verified result and limits

The final v7 ISO completed with `BYWAY_LAUNCH_V7_END rc=0` in the
offline GNOME Wayland guest. QEMU screen readback independently captured
both 440×230 checkerboards. The serial validator confirmed the pinned
probe exec as the unprivileged user in `direct`, twelve first TCP/UDP
paths across ordinary and shortcut launches (native IPv4, mapped IPv4,
and native IPv6), and independent cleanup with foreign state unchanged.
No SELinux profile or `fs.suid_dumpable` change was used for this run.

The separate v5 seven-phase checkpoint remains the evidence for its
original launcher. For v7, the native gate tests cover EOF, but a full
daemon-death test was not run. The fixture does not establish support
for other compositors, real desktop apps, single-instance relays, or a
live workstation.
