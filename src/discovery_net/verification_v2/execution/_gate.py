"""Trusted, isolated single-threaded trampoline. Only an exact token permits exec."""

import os
import resource
import sys


def main() -> None:
    if os.read(0, 1) != b"1":
        raise SystemExit(1)
    os.dup2(os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC), 0)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (1, 1))
    limit = int(sys.argv[1])
    resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
    os.execve("/usr/bin/bwrap", sys.argv[2:], {})


if __name__ == "__main__":
    main()
