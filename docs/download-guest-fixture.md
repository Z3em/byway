# Offline desktop download fixture (v8)

This guest-only test compares the same fixed `curl` → Zenity workflow
launched ordinarily and via Byway. It retains the
[v7 desktop launch contract](explicit-policy-launch-v7.md) and its
unchanged static stub. The v8 ISO fills the internal `/mnt/v7-probe`
slot with a different static workflow. The pin covers the stub and
workflow, not the guest's installed `curl`, Zenity, or their runtime
dependencies. Those programs run unprivileged. Do not run v7 and v8
together; they share internal paths and the admission socket.

Build the separate v8 media on Linux/x86-64:

```sh
sh scripts/dualstack-launch-v7-iso.sh --workflow-v8 /absolute/path/to/v8.iso
sha256sum /absolute/path/to/v8.iso
```

Attach it read-only at boot to a fresh offline GNOME Wayland overlay,
using the saved guest profile. Use no virtual NIC; no download or guest
package installation is needed. Mount at `/mnt` with effective
`root:root` ownership, using the
[checksum-verified loop mount](explicit-launch-guest-fixture.md) if the
optical mount shows a different owner. From a terminal as UID/GID 1000:

```sh
sudo /bin/bash /mnt/run.sh
```

Capture the ordinary **Download complete** dialog before acknowledging
it. At `shortcut_ready`, launch once as the ordinary account (not with
sudo), then capture and acknowledge the direct dialog:

```sh
gio launch /mnt/byway-v8.desktop
```

On the host, verify the serial capture:

```sh
python3 scripts/dualstack/validate_launch_v8_serial.py SERIAL_CAPTURE
```

The mechanical check ties each exact curl child's live socket to the
fixture peer's first SYN and exact HTTP request. Ordinary traffic
requires exact tuple equality; protected traffic uses one exact,
read-only default-zone conntrack lookup to correlate the original socket
tuple with the translated wire tuple. The expected
peer interfaces are `hostpolp` (ordinary, no admission or new placement)
and `directp` (protected). The validator checks the final permit, the
separately observed pinned exec with dropped credentials, and independent
owned-only cleanup. The screen captures separately establish that the
two completion dialogs were visible; neither a permit nor a mechanical
pass substitutes for them. If a run fails or evidence is ambiguous, do
not retry on that overlay.

The traffic check covers one fixed IPv4/TCP download per launch. The
controller still checks readiness for both address families before
permit. This fixture adds no IPv6, mapped IPv4, UDP, general desktop-app,
or post-permit containment claim. The production listener remains
unwired.

## Live-run evidence

The v8 ISO with SHA-256
`e6d2cdd85bbc52761ed0d3e0c14586c3e8c4e8bdda47e1440ad04338bea18a1c`
passed in a fresh GNOME Wayland guest with no virtual NIC. The host
validator accepted the serial frame ending `BYWAY_LAUNCH_V8_END rc=0`.
QEMU separately captured the visible **Download complete** dialogs
labelled **ordinary** and **direct**.

Both downloads reached `192.0.2.99:39666` and verified the expected body.
The ordinary curl socket and peer both showed `198.51.100.2:34956` on
`hostpolp`. On the protected launch, the controller observed final permit
followed by pinned exec as UID/GID 1000, with empty groups, zero
capabilities, and `NoNewPrivs`. The exact curl child inherited `direct`.
Its socket source was `198.51.100.2:34972`; the zone-zero conntrack reply
matched the peer's `203.0.113.2:34972` source on `directp`. In both cases
the peer tied the accepted HTTP request to the first SYN. Independent
readback found empty owned groups, owned policy and admission absent,
and foreign state unchanged.

The host serial log and both screenshots were retained in
`/tmp/opencode/byway-v8-final-run.6q5bz924/` (`serial.log`,
`ordinary-dialog.png`, `shortcut-dialog.png`). This is temporary
evidence storage, not a repository artifact.

### Earlier attempts

The initial v8 run in a fresh offline GNOME Wayland guest reached the
ordinary launch but recorded no timely, matching HTTP request at the peer.
It stopped before the protected shortcut. Neither route nor completion
dialog was verified. The independent cleanup check also failed, and the
bounded reap utility refused the v8 phase. The failed guest was stopped
and its overlay marked not to boot again.

A second run with the v8 reap phase admitted and the peer's timeout-mode
peek fixed reached the ordinary workflow again. The native wrapper
exited with status 120 (a dropped-identity or native-supervision check)
before any HTTP evidence. The cleanup helper no longer refused the phase,
but the run did not produce a successful independent cleanup frame. The
guest was stopped and that overlay was also marked not to boot again.

A separate diagnostic build reports the failed v8 check by stage
without relaxing it or collecting app output. Its ISO was reproducible
(`066b7f4ecaaff413787343d681bc70d340c845afab551048cc2996ef622d904d`).
The diagnostic run stopped before HTTP with exit 114: the ordinary
workflow saw an unexpected inherited descriptor. A host-side test
reproduced an extra FD 63 through the test driver's Bash process
substitution around `script`; an ordinary pipeline removed that extra
descriptor in the host-side test. Use a plain terminal or a pipeline
without process substitution when capturing live output. The pipeline
variant was then tested in a fresh guest with the same diagnostic ISO.
The ordinary launch completed: the exact curl socket matched the first
SYN and request at `hostpolp` from `198.51.100.2`, and QEMU captured its
visible completion dialog. The protected launch logged final permit and
pinned exec as the dropped account. The peer observed its expected next
request at `directp` from `203.0.113.2`, but the controller did not find an
established socket row using that peer-side tuple. It withheld the
response; the direct download, dialog, exact socket correlation, and
independent cleanup did not pass. The run failed validation and its guest
was stopped. The fixture uses scoped IPv4 source NAT; whether it explains
the socket-row mismatch still needs runtime evidence.

The next build audited the socket inode first and issued one exact,
read-only conntrack lookup. The ordinary flow passed again; the protected
flow reached pinned exec and the expected peer ingress, but the
conntrack receive timed out and no HTTP response was released. Linux
marks even a single successful conntrack GET reply `NLM_F_MULTI` without
sending a `DONE` message on that non-dump path. The Go receive helper
waits for `DONE` when it sees that bit. This explains how the helper can
time out after receiving a single reply; the specific guest reply was
not captured or verified. The failed guest was stopped without a
protected dialog or independent cleanup pass. The successful run above
used a single-datagram receiver for the exact non-dump GET.
