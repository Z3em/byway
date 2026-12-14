# Optional runit templates — disposable guest only

These are separate foreground services. Both ship with a `down` file.
Do not enable them during installation, boot or before reviewing policy
assumptions for this boot and network namespace. The binary and reviewed
configuration must already be installed as described in the
[operator guide](../../README.md#direct-policy-disposable-linux-guest-only).

## Prerequisites

Use the same namespaces for the services and the user. Check the actual
mount at `/sys/fs/bpf`, not just the directory. It must be bpffs with
a root-owned root that is not group- or world-writable. If the mountpoint
is **unused, empty and unmounted** in a fresh test VM, an administrator
can provision it for that boot:

```sh
mount -t bpf -o mode=0700,nosuid,nodev,noexec bpf /sys/fs/bpf
```

Do not mount over existing objects or change a shared mount. No template
mounts, remounts, changes permissions on or unmounts bpffs.

## Lifecycle

1. In a disposable runit guest, copy the two service directories to
   `/etc/sv/`, keeping `run` and `check` executable, `down` present,
   and all files root-owned and non-writable by users. Use a fresh,
   unoccupied service path. Ensure the supervisor's stderr is observable.
   Have `runsv` watch each directory, e.g. through Void's `/var/service/`
   symlinks. Both must remain down until requested.
2. Request `sv once /var/service/byway-owner`. Wait for the ready message
   and require `/usr/local/bin/byway --status guest` to report the intended
   verified selection, families and complete cleanup. The `check` script
   tests status, not the operator's intended selection. Never use `sv up`
   or `sv restart` on the owner: a new supervisor cannot adopt live state.
3. Use `sv up /var/service/byway-broker` and wait for `byway: broker ready`.
   Only the broker is restartable by runit. The owner itself supervises the
   policy worker. A lost supervisor requires investigation, not a restart
   loop. Stop admissions if the owner becomes unavailable.
4. Stop the broker with `sv down /var/service/byway-broker`, wait for
   managed apps to exit, then `sv down /var/service/byway-owner`.
   Require verified retirement in the service log, not just `sv status`
   reporting down. Keep `/run/byway` intact. A new start requires a
   fresh initial mark and reviewed policy. Discard an uncertain overlay.

These templates do not install startup hooks, change network settings
themselves, assume ownership of other services or implement migration.
