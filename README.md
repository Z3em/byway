# Byway

Byway M1 is an unprivileged Linux launcher for administrator-configured
applications. The only supported policy is `host`: the application uses the
caller's ambient networking, including any VPN, routing or firewall already in
effect. Byway changes no networking settings. `direct` and legacy configurations
are rejected, not translated or silently downgraded.

## Build and configure

Build the ordinary executable with `go build .` (Go 1.23 or later).
Linux must support `no_new_privs` and `close_range` with `CLOSE_RANGE_CLOEXEC`
(Linux 5.11 or later; a backport can also suffice). Byway has no installer,
daemon or privileged mode. Run it as the intended non-root user, without sudo
or any set-ID or file capabilities on Byway itself.

An administrator supplies `/etc/byway/config.toml`:

```toml
version = 1

[apps.grep]
path = "/usr/bin/grep"
policy = "host"
uids = [1000]
```

Replace the example UID with the intended user's numeric non-root UID.
The config must be readable, regular, and at most 64 KiB. It and the executable
must use canonical absolute paths without symlinks. Every path component must
be root-owned and not group- or other-writable. Use the actual path (for
example `/usr/bin/grep`, not `/bin/grep` on a merged-`/usr` system). Targets
must be readable native ELF executables, not scripts, set-ID files or files
with capabilities. Ordinary dynamically linked executables are supported.
Keep configuration and trusted system paths stable during launch; the check
assumes administrator-controlled filesystems and mount layout.

## Run

```text
byway [--detach] [--status-fd N] APP [ARG ...]
```

Options are recognized only before `APP`. The launcher passes remaining
arguments literally, without a shell. Before attempting exec, it writes one
`host` policy line to the controlling terminal (`/dev/tty`), or to an explicit
inherited writable descriptor `N` (at least 3). Headless callers must provide
that descriptor and a receiver able to accept the report. An unavailable or
failed status channel prevents launch. For example, in a shell with `status.log`
as the chosen status destination:

```sh
printf 'hello world\n' | byway --status-fd 3 grep hello 3>status.log
```

Foreground Byway replaces itself with the executable, preserving the current
directory, environment, standard streams and application exit/signal behavior.
`--detach` starts the app in a new session with all three streams connected
to `/dev/null`; Byway returns after successful exec, not when the app exits.
Only launch failures produce launcher diagnostics on stderr and exit 125.
A policy line indicates the selected policy, not successful exec.

The caller's real, effective and saved IDs must match (all non-root), with no
effective, permitted, inheritable or ambient capabilities. Supplementary
groups stay intact. The app and its descendants inherit `no_new_privs`, which
blocks exec-based privilege gains and may affect tools that expect them.
Descriptors above 2, including the status descriptor, do not pass through exec.
This is not a sandbox, an access-control boundary against the user, or a
privilege-granting broker. Byway does not restrict what an app can do with the
caller's existing permissions or prevent users launching programs themselves.
