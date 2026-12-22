"""Locate the pinned Lean binary for live tests and benchmarks without invoking Elan."""

import os
import shutil
import subprocess
from pathlib import Path


def _is_lean_436(binary: Path, shim: Path) -> bool:
    try:
        target = binary.resolve(strict=True)
        if any(p.name == "elan" or p.match(".elan/bin/*") for p in (binary, target)):
            return False
        # Elan also installs hard links, which resolve() alone cannot identify.
        if shim.is_file() and target.samefile(shim):
            return False
        version = subprocess.check_output(
            [binary, "--version"], stderr=subprocess.DEVNULL, timeout=5
        )
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return False
    return version.startswith((b"Lean (version 4.36.0,", b"Lean (version 4.36.0)"))


def find_lean_436() -> str | None:
    """Try the explicit override, installed toolchain, then PATH."""
    elan = Path.home() / ".elan"
    shim = Path(os.getenv("ELAN_HOME") or elan) / "bin" / "lean"
    installed = elan / "toolchains" / "leanprover--lean4---v4.36.0" / "bin" / "lean"
    candidates = os.getenv("DISCOVERY_NET_LEAN_436"), str(installed), shutil.which("lean")
    for name in dict.fromkeys(candidates):
        if not name:
            continue
        # A bare relative override must not trigger a second lookup on PATH.
        binary = Path(name).absolute()
        if _is_lean_436(binary, shim):
            return str(binary)
    return None
