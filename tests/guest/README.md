# Normal-binary guest checks

Use a **fresh disposable offline Linux VM**. The guest runner requires
root, `systemd-detect-virt`, Python 3, `ip`, `nft`, GNU coreutils and
an unused `/etc/byway`. It creates a temporary administrator configuration
there. The test deliberately authorizes a Python interpreter for an isolated
probe user. Do not copy that configuration onto a workstation.

1. On a matching Linux architecture, build from the repository root with
   `CGO_ENABLED=0 go build -o /path/to/staging/byway .`.
2. Copy `tests/guest/run.sh`, `tests/guest/host.py` and the repository's
   `example.toml` into that staging directory. Present it
   read-only with execution enabled; preserve the binary's execute bits.
3. As root in the guest, run `bash /mnt/run.sh` if mounted at `/mnt`.
   The runner invokes the production binary as non-root for the positive
   cases. Root invocation is a negative test.
4. Require exit zero and the final unchanged-inventory message. Discard
   the overlay after testing, particularly on failure.

The inventory compares both families' rules and routes, stateless nftables
output and Byway-named pin and cgroup paths. It is not a trace of every
system call. M1 tests ambient `host` execution only; no direct path or
service is installed.
