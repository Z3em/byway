# Personal CLI invocation arguments, v3

**Status:** normal build passed the disposable CLI smoke. This extends configured launches;
the [foreground v2 contract](personal-cli-foreground-v2.md) still governs
terminal I/O, exit status, and `--detach`.

For a command whose arguments belong on the command line:

```toml
[protected.apps.nslookup]
program = "/usr/bin/nslookup"
policy = "host"
```

```sh
byway nslookup example.com
```

Use the actual trusted, absolute executable path on the system. The
daemon takes the program and routing policy from its administrator-owned
config and passes the invocation arguments literally to that program.
Only a leading `--detach` affects Byway; an option after the app name
belongs to the program. There is no shell expansion by Byway.

Existing `argv` entries still mean a fixed command with no caller-supplied
arguments; `program` and `argv` cannot both be set. A `program` entry
authorizes all bounded arguments accepted by its executable, so use a
fixed `argv` where the argument list is part of the grant. `direct` still
requires an authorized configured app and a verified direct profile.

Exercise literal arguments and fixed-entry refusal in the existing CLI
smoke against the normal build. Do not retry a refused invocation with
arguments removed or a different policy. Restore a fixed `argv` entry
before rolling back to a binary that does not support `program`.

The no-NIC guest smoke passed on the untagged artifact
`417a2169864f208bd61ab9912391c7a120b6a8086206470bf3e081feb218df61`
(SHA-256). It verified literal arguments in foreground and detached
launches, fixed-entry refusal, and the previous host launch checks.
The [foreground](personal-cli-foreground-v2.md) and
[direct](personal-direct-v2.md) scope limits still apply. This was not
a DNS connectivity test, a direct rerun, or a workstation activation.
