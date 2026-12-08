# Protected launch guest fixture

This is the separate `launch-v4` test phase for the
[v5 launch contract](explicit-policy-launch-v5.md). It uses the v3 backend
and does not change ordinary launch, legacy enrollment, or the historical
six-phase `all` frame.

Build the guest ISO on Linux/x86-64 with cached Go dependencies, `xorriso`,
and a C compiler with static libc available:

```sh
sh scripts/dualstack-guest-iso.sh /absolute/path/to/dual.iso
```

In the offline disposable guest configured as described in the
[dual-stack fixture guide](dualstack-guest-fixture.md), mount the CD
read-only and run `sudo sh /mnt/run.sh` for both suites. For the launcher
phase alone, use `sudo sh /mnt/run.sh launch-v4`. Only the fixture
bootstrap uses the guest's existing sudo. The ordinary account's
`/mnt/v4-launch` connects directly to the fixture daemon without sudo,
including for refusals and permission to launch. The fixed client supports
`status`, `direct-probe`, `host-probe`, and an optional `--timing`. It takes
no payload parameters; its reply is not workload output.

Validate the serial capture on the host:

```sh
python3 scripts/dualstack/validate_launch_v4_serial.py SERIAL_CAPTURE
```

Record a failed or missing frame as an unverified run and discard the
overlay; do not retry on that overlay or manually remove uncertain state.
The launch phase uses fixed `/run/byway-v4` admission and refuses to take
over an existing directory. Do not run these commands against workstation
state or install the artifact.

For the successful combined run, the optical mount still presented the
files as owned by the ordinary guest UID even with explicit ownership
options. The guest instead copied the ISO to a private root-owned file
under `/run`, checked its SHA-256 against the host artifact, and mounted
that copy read-only on a separate loop device with effective root
ownership. The guest's prior `fs.suid_dumpable` value was restored after
the run. Neither workaround requires a host settings change.

The combined capture passed both validators with
`BYWAY_RUNTIME_SUITE_END rc=0` and `BYWAY_LAUNCH_V4_END rc=0`. The launcher
validator counted 36 first TCP/UDP paths. Independent readback verified
owned-state removal and foreign-state preservation for both orderly stop
and runtime fault.

The frame distinguishes a release decision from an executed native probe
and from peer-observed first TCP SYN or UDP ingress. The fixed matrix sends
six independent paths per case: ordinary same-target, matched direct,
plain descendant, nested host, and direct parent after the nested request.
Mapped IPv4 uses an IPv6 socket but is independently witnessed as IPv4 on
the wire. The probe checks its own membership, credentials, capabilities,
`NoNewPrivs`, and available descriptor slot before opening application
sockets. A separate wrapper checks original topology and owned-state
absence after shutdown.

The account match uses the connecting UID/GID and `SO_PEERPIDFD`; no
fallback resolves a requesting numeric PID. A privileged wrapper verifies
bootstrap authority from the read-only ISO and cgroup2. The daemon starts
a static native stub, which only places itself using the anchored
`cgroup.procs`, verifies membership, drops privileges, and acknowledges
that state. The saved gate and image descriptors are close-on-exec.
`suid_dumpable=0` is required; the target account can disrupt a pending
task with signals but cannot use ptrace or `/proc` to rewrite it.

Sending the private commit token is release, not evidence that the kernel
completed exec. Liveness and readiness are sampled just before that
send; there is no atomic Linux operation that spans policy readback, peer
exit, and release. A late token cannot authorize an expired stub, and
disconnect or daemon death after commit does not undo a release. A
transport failure is indeterminate. This is not application or user
presence authentication, and does not prevent delegation of a connected
socket or relay through an authorized process.
