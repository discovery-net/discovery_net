"""Lazy Lean discovery and compilation of the trusted checker."""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from .cache.certificates import Store

from discovery_net.verification._checker_source import (
    CHECKER_MODULE_PATH,
    CHECKER_RUNNER_SOURCE,
    load_checker_lean_source,
)
from discovery_net.verification._mathlib import MathlibInstallation, load_mathlib

from .artifacts import (
    _clean_subprocess_env,
    _set_tree_readonly,
)
from .certificates import FailureKind
from .certificates import _UnverifiableError as _UnverifiableError
from .process_limits import Limits, deadline_for, run

_LEAN_VERSION_RE: Final = re.compile(r"version\s+(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)")


@dataclass(frozen=True, slots=True)
class _ToolchainInfo:
    version: str
    sysroot: Path
    libdir: Path
    lean_exe: str
    checker_dir: Path
    checker_runner: Path
    checker_executable: Path | None
    mathlib: MathlibInstallation | None
    identity: str

    @property
    def library_paths(self) -> tuple[Path, ...]:
        return self.mathlib.libraries if self.mathlib else ()


def query(binary: str, flag: str, end: float) -> str:
    try:
        code, out = run(
            (binary, flag),
            Path.cwd(),
            dict(os.environ),
            "toolchain discovery",
            deadline_for(end, 15),
            Limits(),
        )
    except OSError as error:
        raise _UnverifiableError("Lean binary unavailable") from error
    if code:
        raise _UnverifiableError(f"Lean binary '{binary}' unavailable")
    return out.decode().strip()


def build(root: Path, sysroot: Path, lib: Path, binary: str, end: float) -> Path | None:
    source = root / CHECKER_MODULE_PATH
    source.parent.mkdir()
    text = load_checker_lean_source()
    source.write_text(text)
    (root / "RunChecker.lean").write_text(CHECKER_RUNNER_SOURCE)
    (root / "home").mkdir()
    env = _clean_subprocess_env(lean_path=str(lib), home_dir=root / "home")

    def execute(*args: str) -> None:
        code, _ = run(args, root, env, "building trusted checker", deadline_for(end, 90), Limits())
        if code:
            raise _UnverifiableError("trusted checker build failed")

    leanc = sysroot / "bin/leanc"
    if not leanc.is_file():
        execute(binary, f"--root={root}", "-o", str(source.with_suffix(".olean")), str(source))
        return None
    source.write_text(
        text + "\ndef main (args : List String) : IO Unit := DiscoveryVerify.runChecker args\n"
    )
    execute(binary, f"--root={root}", "-c", "Checker.c", str(source))
    execute(str(leanc), "-O1", "-o", "checker", "Checker.c", "-lleanshared", f"-Wl,-rpath,{lib}")
    return root / "checker"


def discover(
    binary: str, mathlib_root: Path | None, root: Path, end: float, store: Store | None = None
) -> _ToolchainInfo:
    version_out = query(binary, "--version", end)
    match = _LEAN_VERSION_RE.search(version_out)
    if not match:
        raise _UnverifiableError("could not parse Lean version")
    version = match.group(1)
    try:
        mathlib = load_mathlib(mathlib_root, version) if mathlib_root else None
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise _UnverifiableError("Mathlib unavailable", FailureKind.MATHLIB_UNAVAILABLE) from error
    sysroot = Path(query(binary, "--print-prefix", end)).resolve()
    lib = Path(query(binary, "--print-libdir", end)).resolve()
    exe = str(sysroot / "bin/lean")
    from .cache import runtime

    identity = runtime.fingerprint(version_out, lib, exe, mathlib)

    def compile_checker() -> Path | None:
        return build(root, sysroot, lib, exe, end)

    checker = (
        runtime.checker(store, identity, root, end, compile_checker) if store else compile_checker()
    )
    _set_tree_readonly(root, preserve_executable=True)
    return _ToolchainInfo(
        version, sysroot, lib, exe, root, root / "RunChecker.lean", checker, mathlib, identity
    )


def _normalize_toolchain_version(toolchain: str) -> str:
    value = toolchain
    if ":" in value:
        _, _, value = value.rpartition(":")
    if value.startswith("v"):
        value = value[1:]
    return value


def _require_matching_toolchain(pinned: str, local_version: str) -> None:
    normalized = _normalize_toolchain_version(pinned)
    if normalized != local_version:
        raise _UnverifiableError(
            f"toolchain mismatch: artifact pins '{pinned}' (version {normalized}), "
            f"local Lean is {local_version}",
            FailureKind.TOOLCHAIN_MISMATCH,
        )
