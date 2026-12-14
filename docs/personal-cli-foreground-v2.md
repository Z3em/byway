# Personal CLI foreground contract, v2

**Status:** normal build passed the disposable host CLI smoke. This supersedes detached-by-default
launch for non-root clients in the [v1 CLI contract](personal-cli-mvp.md).
Authorization, verified placement, and routing policy are unchanged.
For configured commands with invocation arguments, see the
[v3 invocation contract](personal-cli-invocation-v3.md).

- `byway APP` is foreground for a configured app, including a supported
  `direct` app. `byway --policy host PROGRAM [ARG ...]` is foreground once
  any required sudo approval completes.
- The client passes stdin bytes, displays stdout and stderr separately,
  and returns the initial program's exit status (`128 + signal` if
  signaled). Stdin EOF closes only stdin. Byway error messages go to
  stderr; refusal, an exec failure, or an indeterminate outcome is not
  a successful payload exit.
- Prefix the launch with `--detach` to get the previous start-and-return
  behavior with no terminal streams. Explicit root launch remains
  detached-only, with its existing warning.
- Foreground uses pipes, not a PTY. It does not provide job control,
  `/dev/tty`, or terminal emulation. Ctrl-C stops the client with
  status 130 and closes the streams; it does not promise to stop a
  released app. The daemon still reaps the exact child.

The daemon creates the pipes. It does not accept or inherit caller
descriptors or the caller's environment. The payload receives its
three pipe ends only after non-root credentials are verified. A pipe
offer is not a launch permit; the existing verified commit still
controls release.

Test both modes through the existing CLI smoke with the normal build.
Use `--detach` for older release-only test cases. Do not silently retry
a foreground request as a detached launch. While changing versions,
keep the installed daemon and CLI on the same build.

The existing no-NIC guest smoke passed on the untagged artifact
`3c0fe86440dbbb679c667e592479ccef6d089212fe1654426461f2e208863efd`
(SHA-256). It checked configured and sudo-approved foreground output,
separate stderr, input larger than a pipe buffer, stdin EOF, exit 37,
signal exit 143, exec failure, detach and explicit-root compatibility,
and owned cleanup. Go race tests and vet passed with and without
fixture tags. This run did not exercise Ctrl-C end to end, rerun direct
wire tests, or replace the workstation daemon.
