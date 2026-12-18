"""Convert an explicit filesystem grant into a fail-closed platform sandbox."""

from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from .model import FailureKind, Incomplete
from .process import Limits

_SYSTEM_PATHS = (
    "/usr",
    "/lib",
    "/lib64",
    "/lib32",
    "/bin",
    "/sbin",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
)


@dataclass(frozen=True, slots=True)
class Grants:
    writable: Path
    readonly: tuple[Path, ...]
    scratch: tuple[Path, ...] = ()

    def wrap(self, command: tuple[str, ...], limits: Limits) -> tuple[str, ...]:
        if sys.platform == "darwin" and shutil.which("sandbox-exec"):
            return ("sandbox-exec", "-p", self.profile(Path(command[0])), *command)
        if sys.platform.startswith("linux") and shutil.which("bwrap"):
            return (*self._bwrap(limits.max_tmpfs_bytes), "--", *command)
        if limits.allow_unsandboxed:
            return command
        raise Incomplete(
            "no OS sandbox available for Lean (install bubblewrap on Linux)",
            FailureKind.SANDBOX_UNAVAILABLE,
        )

    def _bwrap(self, size: int) -> list[str]:
        args = [
            "bwrap",
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--die-with-parent",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--size",
            str(size),
            "--tmpfs",
            "/tmp",
        ]
        for path in _SYSTEM_PATHS:
            if os.path.islink(path):
                args.extend(("--symlink", os.readlink(path), path))
            elif os.path.exists(path):
                args.extend(("--ro-bind", path, path))
        for root in dict.fromkeys(str(p.resolve()) for p in self.readonly):
            args.extend(("--ro-bind", root, root))
        work = str(self.writable.resolve())
        args.extend(("--bind", work, work))
        for folder in self.scratch:
            args.extend(("--size", str(size), "--tmpfs", str(folder.resolve())))
        return args

    def profile(self, executable: Path) -> str:
        reads = " ".join(f"(subpath {_quote(p)})" for p in (*self.readonly, self.writable))
        return "\n".join(
            (
                "(version 1)",
                "(deny default)",
                '(import "bsd.sb")',
                "(deny network*)",
                "(deny process-fork)",
                f"(allow process-exec (literal {_quote(executable)}))",
                f"(allow file-read* {reads})",
                f'(allow file-write* (subpath {_quote(self.writable)}) (literal "/dev/null"))',
            )
        )


def _quote(path: Path) -> str:
    return '"' + str(path.resolve()).replace(chr(92), chr(92) * 2).replace('"', chr(92) + '"') + '"'
