"""Fixed fixture helper: bound the wait for an original wrapper child."""
import os
import select
import signal
import sys


def identity(pid):
    with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as stat:
        fields = stat.read().rsplit(")", 1)[1].split()
    return int(fields[1]), int(fields[19])


def reapable(pid, start, parent, abort, grace_ms=1500, escalation_ms=400):
    """0: exited as requested; 1: forced exit; 2 (CLI only): unsafe to wait."""
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return 0  # Kernel no longer has the child; Bash retains its status.
    try:
        poll = select.poll()
        poll.register(fd, select.POLLIN)

        def exited(ms):
            events = poll.poll(ms)
            if not events:
                return False
            flags = events[0][1]
            if not flags & select.POLLIN or flags & ~(select.POLLIN | select.POLLHUP):
                raise RuntimeError(f"unusable pidfd events {flags:#x}")
            return True

        try:
            actual = identity(pid)
        except FileNotFoundError:
            if exited(0):
                return 0
            raise
        if actual != (parent, start):
            raise RuntimeError("PID is not the original direct child; not signalling or waiting")
        # If the PID exited between pidfd_open and reading /proc, the pidfd
        # still denotes that original process (never its replacement).
        if exited(0 if abort else grace_ms):
            return 0
        print(f"DUALSTACK bounded reap: {'cleanup' if abort else 'deadline expired'} pid={pid}; escalating",
              file=sys.stderr, flush=True)
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                signal.pidfd_send_signal(fd, sig)
            except ProcessLookupError:
                pass  # Confirm pidfd readiness before permitting shell wait.
            if exited(escalation_ms):
                return 0 if abort else 1
        raise RuntimeError("pidfd still not ready after TERM and KILL")
    finally:
        os.close(fd)


def main():
    try:
        if (len(sys.argv) != 4 or sys.argv[0] != "/mnt/reap.py" or os.geteuid() != 0
                or os.environ.get("BYWAY_IPV6_LAB") != "disposable-qemu"
                or os.environ.get("BYWAY_DUALSTACK_PHASE") not in (
                    "observer-loss", "orderly-stop", "ipv6-notify", "runtime", "launch-v4", "launch-v7", "launch-v8")
                or sys.argv[3] not in ("finish", "abort")):
            raise RuntimeError("requires fixed guest wrapper invocation")
        pid, start = map(int, sys.argv[1:3])
        if pid <= 1 or start < 0:
            raise RuntimeError("invalid child identity")
        return reapable(pid, start, os.getppid(), sys.argv[3] == "abort")
    except (OSError, RuntimeError, ValueError, IndexError) as err:
        print(f"DUALSTACK bounded reap refused: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
