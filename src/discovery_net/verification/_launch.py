"""Trusted, single-threaded POSIX launcher. Run by absolute path with -I -S."""

import os
import resource
import sys
from pathlib import Path


def main() -> None:
    """Set hard limits and confirm kernel attachment before executing the sandbox."""
    group, cpu, size, *args = sys.argv[1:]
    if group:
        membership = Path(group) / "cgroup.procs"
        membership.write_text(str(os.getpid()))
        if str(os.getpid()) not in membership.read_text().splitlines():
            raise SystemExit(125)
    for key, cap in (
        (resource.RLIMIT_CPU, int(cpu)),
        (resource.RLIMIT_FSIZE, int(size)),
        (resource.RLIMIT_CORE, 0),
    ):
        resource.setrlimit(key, (cap, cap))
    os.execvp(args[0], args)


if __name__ == "__main__":
    try:
        main()
    except OSError:
        raise SystemExit(125) from None
