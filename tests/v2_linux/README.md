# Linux containment fixtures

These tests exercise the experimental `verification_v2.execution` launcher with a
fixed, statically linked C probe. They do not invoke Lean, accept submission
commands, issue evidence, or establish a production profile. Both roles use
the same probe. The compiler sees a read-only source and the checker sees a
read-only target. The probe checks that the other input and a private canary
are absent, examines the network interface list without connecting to anything,
and checks that capabilities have been dropped.

## Reproduce on a disposable Linux VM

Use a non-root account in a dedicated VM with cgroup v2, systemd delegation,
kernel support for `cgroup.kill`, unprivileged user namespaces, non-setuid
`/usr/bin/bwrap` supporting `--disable-userns`, and a C compiler with static
libc. Use a local, executable checkout and temporary directory. Start in the
repository root with the test environment installed in `.venv`. These commands
use administrative access in the VM only to provision the dedicated tmpfs and
transient delegated unit. The launcher and tests run as the calling account.
Keep normal host security policy enabled. If required controls are unavailable,
the profile is unavailable.

```bash
set -eu
scratch="$(mktemp -d)"
sudo mount -t tmpfs -o "size=8M,nr_inodes=128,nodev,nosuid,noexec,mode=0700,uid=$(id -u),gid=$(id -g)" tmpfs "$scratch"
trap 'sudo umount "$scratch" && rmdir "$scratch"' EXIT
sudo systemd-run --quiet --pipe --wait --collect --uid="$(id -un)" \
  --property=Delegate=yes --property=RuntimeMaxSec=120s \
  --working-directory="$PWD" --setenv="DN_V2_SCRATCH=$scratch" \
  /bin/bash -eu -c '
    export DN_V2_CGROUP="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
    mkdir "$DN_V2_CGROUP/main"
    echo 0 > "$DN_V2_CGROUP/main/cgroup.procs"
    echo "+cpu +memory +pids" > "$DN_V2_CGROUP/cgroup.subtree_control"
    exec .venv/bin/python -m pytest -q tests/test_v2_containment.py tests/v2_linux/
  '
```

Writing zero to `cgroup.procs` moves the writing shell into the `main` child
before it activates controllers on the parent. This avoids passing a shell
PID expression through systemd expansion. Job groups are siblings of
`main`. Do not run tests in parallel
on one scratch mount. With neither environment variable set, live tests skip.
Setting either one opts in and requires both. A skip gives no Linux assurance.

## What the tests measure

- Configure a single local, private, stable operator directory for all participating
  engines regardless of cache path. Its nonblocking exclusive lock precedes
  preparation. The ordinary experimental engine's default remains in-process.
- Check controller readback and exact launcher membership before releasing the
  trusted gate. The kernel enforces 64 MiB of memory, zero swap, a 12-task
  ceiling, and a CPU quota of 50 ms per 100 ms. A separate 500 ms cumulative
  CPU stop samples `cpu.stat` about every 10 ms, subject to scheduling latency.
  The launcher also applies a one-second CPU limit per process.
- Enforce a three-second outer deadline or an earlier supplied deadline and
  allow two seconds for reconciliation. Stop when combined bytes read exceed
  64 KiB, retaining at most 512 bytes per stream. Counts include discarded
  bytes read up to termination. In-flight pipe bytes can remain unread.
- Bound staging, work, home, temp and output together with one dedicated
  tmpfs of at most 8 MiB and 128 inodes, with a 1 MiB per-file limit. Only
  collect a two-byte regular receipt after verified reaping. Disk-limit exit
  codes are diagnostics from this fixed test fixture.
- On owner loss the independent supervisor terminates and reaps the job tree.
  An unreconciled marker blocks reuse after owner loss or uncertain cleanup.
  There is no automatic recovery. Retire the disposable environment after such
  a failure. Never delete a marker to force a retry on an occupied host.
