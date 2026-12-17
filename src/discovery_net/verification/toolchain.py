"""Lazy Lean toolchain discovery, Mathlib loading, and trusted checker compilation."""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import weakref
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from discovery_net.verification._checker_source import (
    CHECKER_MODULE_PATH,
    CHECKER_RUNNER_SOURCE,
    load_checker_lean_source,
)
from discovery_net.verification._mathlib import MathlibInstallation, load_mathlib
from discovery_net.verification.certificates import (
    FailureKind,
    ResourcePolicy,
    UnverifiableError,
    VerificationFailure,
)
from discovery_net.verification.process_limits import (
    ProcessRunRequest,
    clean_subprocess_env,
    run_lean_process,
    verify_linux_cgroup_root,
)
from discovery_net.verification.sandbox import SandboxPaths

_LEAN_VERSION_RE: Final = re.compile(r"version\s+(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)")

type SandboxWrapper = Callable[[tuple[str, ...], SandboxPaths], tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class ToolchainInfo:
    """Resolved local Lean toolchain and compiled trusted checker paths."""

    version: str
    sysroot: Path
    libdir: Path
    lean_exe: str
    checker_dir: Path
    checker_runner: Path
    checker_executable: Path | None
    mathlib: MathlibInstallation | None

    @property
    def library_paths(self) -> tuple[Path, ...]:
        """Return pinned Mathlib `.olean` search directories, if configured."""
        return self.mathlib.libraries if self.mathlib else ()


def normalize_toolchain_version(toolchain: str) -> str:
    """Strip repo prefix and leading `v` from a pinned Lean toolchain identifier."""
    value = toolchain.rpartition(":")[2] if ":" in toolchain else toolchain
    return value[1:] if value.startswith("v") else value


def require_matching_toolchain(pinned: str, local_version: str) -> None:
    """Fail closed as `UNVERIFIABLE` when local Lean does not match `pinned`."""
    normalized = normalize_toolchain_version(pinned)
    if normalized != local_version:
        raise UnverifiableError(
            f"toolchain mismatch: artifact pins '{pinned}' (version {normalized}), "
            f"local Lean is {local_version}",
            failure_kind=FailureKind.TOOLCHAIN_UNAVAILABLE,
        )


def run_simple_lean_query(lean_binary: str, flags: tuple[str, ...]) -> str:
    """Run a quick metadata query (`--version`, `--print-prefix`, `--print-libdir`)."""
    try:
        completed = subprocess.run(
            (lean_binary, *flags),
            capture_output=True,
            check=False,
            encoding="utf-8",
            errors="replace",
            timeout=15.0,
        )
    except OSError as error:
        raise UnverifiableError(
            f"Lean binary '{lean_binary}' is not executable: {error}",
            failure_kind=FailureKind.TOOLCHAIN_UNAVAILABLE,
        ) from error
    except subprocess.TimeoutExpired as error:
        raise UnverifiableError(
            "timed out querying Lean toolchain",
            failure_kind=FailureKind.TOOLCHAIN_UNAVAILABLE,
        ) from error
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise UnverifiableError(
            f"Lean toolchain query failed: {detail}",
            failure_kind=FailureKind.TOOLCHAIN_UNAVAILABLE,
        )
    return completed.stdout


def probe_os_sandbox(
    *,
    lean_exe: str,
    sysroot: Path,
    libdir: Path,
    policy: ResourcePolicy,
    deadline: float | None,
    wrap_sandbox: SandboxWrapper,
) -> None:
    """Verify OS sandbox and optional Linux cgroup v2 controls before untrusted runs."""
    if sys.platform.startswith("linux") and policy.cgroup_root is not None:
        verify_linux_cgroup_root(policy.cgroup_root)
    with tempfile.TemporaryDirectory(prefix="discovery_net_sandbox_probe_") as probe_root:
        root_path = Path(probe_root).resolve()
        ro_deps_dir = root_path / "ro_deps"
        work_dir = root_path / "work"
        home_dir = work_dir / "home"
        tmp_dir = work_dir / "tmp"
        for directory in (ro_deps_dir, home_dir, tmp_dir):
            directory.mkdir(parents=True, exist_ok=True)
        paths = SandboxPaths(
            writable_dir=work_dir,
            ro_deps_dir=ro_deps_dir,
            sysroot=sysroot,
            max_tmpfs_bytes=policy.max_tmpfs_bytes,
        )
        run_lean_process(
            ProcessRunRequest(
                args=wrap_sandbox((lean_exe, "--version"), paths),
                cwd=work_dir,
                env=clean_subprocess_env(lean_path=str(libdir), home_dir=home_dir, tmp_dir=tmp_dir),
                label="probing OS sandbox",
                timeout_seconds=15.0,
                deadline=deadline,
                failure_is_unverifiable=True,
                max_output_bytes=policy.max_output_bytes,
                memory_max_bytes=policy.memory_max_bytes,
                max_tmpfs_bytes=policy.max_tmpfs_bytes,
                max_pids=policy.max_pids,
                cgroup_root=policy.cgroup_root,
            )
        )


def build_toolchain_info(
    *,
    owner: object,
    lean_binary: str,
    mathlib_root: Path | None,
    policy: ResourcePolicy,
    deadline: float | None,
    wrap_sandbox: SandboxWrapper,
    set_readonly: Callable[[Path], None],
    cleanup_tempdir: Callable[[tempfile.TemporaryDirectory[str]], None],
) -> tuple[ToolchainInfo, weakref.finalize[[tempfile.TemporaryDirectory[str]], object]]:
    """Discover Lean/Mathlib, probe the sandbox, and compile the trusted checker."""
    version, sysroot, libdir, lean_exe = _discover_local_lean(lean_binary)
    mathlib = _load_optional_mathlib(mathlib_root, version)
    if not policy.allow_unsandboxed:
        probe_os_sandbox(
            lean_exe=lean_exe,
            sysroot=sysroot,
            libdir=libdir,
            policy=policy,
            deadline=deadline,
            wrap_sandbox=wrap_sandbox,
        )
    tempdir = tempfile.TemporaryDirectory(prefix="discovery_net_checker_")
    checker_dir = Path(tempdir.name).resolve()
    try:
        checker_runner, checker_exe = _compile_checker_tree(
            checker_dir=checker_dir,
            lean_exe=lean_exe,
            sysroot=sysroot,
            libdir=libdir,
            build_timeout=max(policy.timeout_seconds, 60.0),
            cgroup_root=policy.cgroup_root,
            deadline=deadline,
        )
    except Exception:
        cleanup_tempdir(tempdir)
        raise
    set_readonly(checker_dir)
    finalizer = weakref.finalize(owner, cleanup_tempdir, tempdir)
    info = ToolchainInfo(
        version=version,
        sysroot=sysroot,
        libdir=libdir,
        lean_exe=lean_exe,
        checker_dir=checker_dir,
        checker_runner=checker_runner,
        checker_executable=checker_exe,
        mathlib=mathlib,
    )
    return info, finalizer


def _discover_local_lean(lean_binary: str) -> tuple[str, Path, Path, str]:
    version_out = run_simple_lean_query(lean_binary, ("--version",))
    match = _LEAN_VERSION_RE.search(version_out)
    if match is None:
        raise UnverifiableError(
            f"could not parse Lean version from: {version_out.strip()}",
            failure_kind=FailureKind.TOOLCHAIN_UNAVAILABLE,
        )
    version = match.group(1)
    sysroot = Path(run_simple_lean_query(lean_binary, ("--print-prefix",)).strip()).resolve()
    libdir = Path(run_simple_lean_query(lean_binary, ("--print-libdir",)).strip()).resolve()
    direct_lean = sysroot / "bin" / "lean"
    lean_exe = str(direct_lean) if direct_lean.is_file() else lean_binary
    return version, sysroot, libdir, lean_exe


def _load_optional_mathlib(
    mathlib_root: Path | None,
    version: str,
) -> MathlibInstallation | None:
    if mathlib_root is None:
        return None
    try:
        return load_mathlib(mathlib_root, version)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise UnverifiableError(
            f"Mathlib unavailable: {error}",
            failure_kind=FailureKind.MATHLIB_UNAVAILABLE,
        ) from error


def _compile_checker_tree(
    *,
    checker_dir: Path,
    lean_exe: str,
    sysroot: Path,
    libdir: Path,
    build_timeout: float,
    cgroup_root: Path | None,
    deadline: float | None,
) -> tuple[Path, Path | None]:
    checker_src = checker_dir / CHECKER_MODULE_PATH
    checker_src.parent.mkdir(parents=True, exist_ok=True)
    checker_source = load_checker_lean_source()
    checker_src.write_text(checker_source, encoding="utf-8")
    checker_runner = checker_dir / "RunChecker.lean"
    checker_runner.write_text(CHECKER_RUNNER_SOURCE, encoding="utf-8")
    home_dir = checker_dir / "home"
    home_dir.mkdir(parents=True, exist_ok=True)
    clean_env = clean_subprocess_env(lean_path=str(libdir), home_dir=home_dir)

    checker_exe = _try_build_native_checker(
        checker_dir=checker_dir,
        checker_source=checker_source,
        lean_exe=lean_exe,
        sysroot=sysroot,
        libdir=libdir,
        clean_env=clean_env,
        build_timeout=build_timeout,
        cgroup_root=cgroup_root,
        deadline=deadline,
    )
    if checker_exe is None:
        run_lean_process(
            ProcessRunRequest(
                args=(
                    lean_exe,
                    f"--root={checker_dir}",
                    "-o",
                    str(checker_src.with_suffix(".olean")),
                    str(checker_src),
                ),
                cwd=checker_dir,
                env=clean_env,
                label="building trusted kernel checker",
                timeout_seconds=build_timeout,
                deadline=deadline,
                failure_is_unverifiable=True,
                cgroup_root=cgroup_root,
            )
        )
    return checker_runner, checker_exe


def _try_build_native_checker(
    *,
    checker_dir: Path,
    checker_source: str,
    lean_exe: str,
    sysroot: Path,
    libdir: Path,
    clean_env: dict[str, str],
    build_timeout: float,
    cgroup_root: Path | None,
    deadline: float | None,
) -> Path | None:
    leanc_path = sysroot / "bin" / "leanc"
    if not leanc_path.is_file():
        return None
    native_src = checker_dir / "DiscoveryVerify" / "NativeMain.lean"
    native_src.write_text(
        f"{checker_source}\n"
        "def main (args : List String) : IO Unit := DiscoveryVerify.runChecker args\n",
        encoding="utf-8",
    )
    c_file = checker_dir / "Checker.c"
    exe_path = checker_dir / "discovery_verify_checker"
    try:
        run_lean_process(
            ProcessRunRequest(
                args=(lean_exe, f"--root={checker_dir}", "-c", str(c_file), str(native_src)),
                cwd=checker_dir,
                env=clean_env,
                label="emitting trusted kernel checker C code",
                timeout_seconds=build_timeout,
                deadline=deadline,
                failure_is_unverifiable=True,
                cgroup_root=cgroup_root,
            )
        )
        run_lean_process(
            ProcessRunRequest(
                args=(
                    str(leanc_path),
                    "-O2",
                    f"-Wl,-rpath,{libdir}",
                    "-o",
                    str(exe_path),
                    str(c_file),
                    "-lleanshared",
                ),
                cwd=checker_dir,
                env=clean_env,
                label="compiling trusted kernel checker binary",
                timeout_seconds=build_timeout,
                deadline=deadline,
                failure_is_unverifiable=True,
                cgroup_root=cgroup_root,
            )
        )
        return exe_path
    except (VerificationFailure, UnverifiableError):
        return None
