"""Lazy Lean environment identification, toolchain path resolution, and checker build."""

from __future__ import annotations

import hashlib
import re
import subprocess
import tempfile
import weakref
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from discovery_net.verification._checker_source import (
    CHECKER_MODULE_PATH,
    CHECKER_RUNNER_SOURCE,
    load_checker_lean_source,
)
from discovery_net.verification._mathlib import EMPTY_MATHLIB, MathlibInstallation, load_mathlib
from discovery_net.verification.artifacts import set_tree_readonly, set_tree_writable
from discovery_net.verification.certificates import (
    DEFAULT_COMPILER_FLAGS,
    EnvironmentFingerprint,
    FailureKind,
    PipelineCounters,
    ResourcePolicy,
    UnverifiableError,
    VerificationFailure,
)
from discovery_net.verification.execution import ExecutionPlan, run_planned_process
from discovery_net.verification.process_limits import (
    ProcessRunRequest,
    clean_subprocess_env,
    run_lean_process,
)
from discovery_net.verification.workspace import compilation_workspace

_LEAN_VERSION_RE: Final = re.compile(r"version\s+(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)")


def compute_checker_digest() -> str:
    """Compute a deterministic SHA-256 digest of the trusted Lean kernel checker sources."""
    hasher = hashlib.sha256()
    hasher.update(str(CHECKER_MODULE_PATH).encode("utf-8"))
    hasher.update(b"\x00")
    hasher.update(load_checker_lean_source().encode("utf-8"))
    hasher.update(b"\x00")
    hasher.update(CHECKER_RUNNER_SOURCE.encode("utf-8"))
    return hasher.hexdigest()


@dataclass(frozen=True, slots=True, kw_only=True)
class ToolchainPaths:
    """Filesystem paths of the local Lean toolchain and optional pinned Mathlib build."""

    version: str
    sysroot: Path
    libdir: Path
    lean_exe: str
    mathlib: MathlibInstallation = EMPTY_MATHLIB

    @property
    def library_paths(self) -> tuple[Path, ...]:
        """Return pinned Mathlib `.olean` search directories, if configured."""
        return self.mathlib.libraries


@dataclass(frozen=True, slots=True, kw_only=True)
class CheckerRuntime:
    """Compiled trusted Lean kernel checker artifacts in a read-only temporary directory."""

    checker_dir: Path
    checker_runner: Path
    checker_executable: Path | None
    checker_digest: str


@dataclass(frozen=True, slots=True, kw_only=True)
class CheckerBuildRequest:
    """Parameters needed to compile the trusted kernel checker into a temporary directory."""

    owner: object
    toolchain: ToolchainPaths
    policy: ResourcePolicy
    deadline: float | None
    counters: PipelineCounters | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class _CheckerBuildSpec:
    checker_dir: Path
    lean_exe: str
    sysroot: Path
    libdir: Path
    build_timeout: float
    deadline: float | None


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


def identify_lean_version(lean_binary: str) -> str:
    """Discover the local Lean version without loading Mathlib or building the checker."""
    version_out = run_simple_lean_query(lean_binary, ("--version",))
    match = _LEAN_VERSION_RE.search(version_out)
    if match is None:
        raise UnverifiableError(
            f"could not parse Lean version from: {version_out.strip()}",
            failure_kind=FailureKind.TOOLCHAIN_UNAVAILABLE,
        )
    return match.group(1)


def identify_environment(
    lean_binary: str,
    mathlib_root: Path | None = None,
) -> tuple[EnvironmentFingerprint, MathlibInstallation]:
    """Identify local Lean, optional Mathlib pin, and checker digest without building Lean."""
    version = identify_lean_version(lean_binary)
    mathlib = _load_optional_mathlib(mathlib_root, version)
    fingerprint = EnvironmentFingerprint(
        lean_version=version,
        mathlib_digest=mathlib.effective_digest,
        mathlib_reserved_roots=mathlib.reserved_roots,
        checker_digest=compute_checker_digest(),
        compiler_flags=DEFAULT_COMPILER_FLAGS,
    )
    return fingerprint, mathlib


def resolve_toolchain_paths(
    lean_binary: str,
    *,
    version: str,
    mathlib: MathlibInstallation = EMPTY_MATHLIB,
) -> ToolchainPaths:
    """Resolve Lean sysroot, libdir, and executable path lazily before execution."""
    sysroot = Path(run_simple_lean_query(lean_binary, ("--print-prefix",)).strip()).resolve()
    libdir = Path(run_simple_lean_query(lean_binary, ("--print-libdir",)).strip()).resolve()
    direct_lean = sysroot / "bin" / "lean"
    lean_exe = str(direct_lean) if direct_lean.is_file() else lean_binary
    return ToolchainPaths(
        version=version,
        sysroot=sysroot,
        libdir=libdir,
        lean_exe=lean_exe,
        mathlib=mathlib,
    )


def ensure_sandbox_probed(
    *,
    toolchain: ToolchainPaths,
    policy: ResourcePolicy,
    deadline: float | None,
) -> None:
    """Verify the host OS sandbox can execute Lean before running untrusted code."""
    if policy.allow_unsandboxed:
        return
    with compilation_workspace((), ()) as workspace:
        plan = ExecutionPlan.for_sandbox_probe(
            workspace=workspace,
            sysroot=toolchain.sysroot,
            libdir=toolchain.libdir,
            policy=policy,
        )
        run_planned_process(
            (toolchain.lean_exe, "--version"),
            plan,
            label="probing OS sandbox",
            deadline=deadline,
        )


def _cleanup_checker_tempdir(tempdir: tempfile.TemporaryDirectory[str]) -> None:
    set_tree_writable(Path(tempdir.name))
    tempdir.cleanup()


def build_checker_runtime(
    request: CheckerBuildRequest,
) -> tuple[CheckerRuntime, weakref.finalize[[tempfile.TemporaryDirectory[str]], object]]:
    """Compile the trusted kernel checker into a read-only temporary directory."""
    if request.counters is not None:
        request.counters.checker_builds += 1
    tempdir = tempfile.TemporaryDirectory(prefix="discovery_net_checker_")
    checker_dir = Path(tempdir.name).resolve()
    spec = _CheckerBuildSpec(
        checker_dir=checker_dir,
        lean_exe=request.toolchain.lean_exe,
        sysroot=request.toolchain.sysroot,
        libdir=request.toolchain.libdir,
        build_timeout=max(request.policy.timeout_seconds, 60.0),
        deadline=request.deadline,
    )
    checker_runner, checker_exe = _build_checker_in_tempdir(spec, tempdir)
    set_tree_readonly(checker_dir, preserve_executable=True)
    finalizer = weakref.finalize(request.owner, _cleanup_checker_tempdir, tempdir)
    runtime = CheckerRuntime(
        checker_dir=checker_dir,
        checker_runner=checker_runner,
        checker_executable=checker_exe,
        checker_digest=compute_checker_digest(),
    )
    return runtime, finalizer


def _build_checker_in_tempdir(
    spec: _CheckerBuildSpec,
    tempdir: tempfile.TemporaryDirectory[str],
) -> tuple[Path, Path | None]:
    try:
        return _compile_checker_tree(spec)
    except Exception:
        _cleanup_checker_tempdir(tempdir)
        raise


def _load_optional_mathlib(
    mathlib_root: Path | None,
    version: str,
) -> MathlibInstallation:
    if mathlib_root is None:
        return EMPTY_MATHLIB
    try:
        return load_mathlib(mathlib_root, version)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise UnverifiableError(
            f"Mathlib unavailable: {error}",
            failure_kind=FailureKind.MATHLIB_UNAVAILABLE,
        ) from error


def _compile_checker_tree(spec: _CheckerBuildSpec) -> tuple[Path, Path | None]:
    checker_src = spec.checker_dir / CHECKER_MODULE_PATH
    checker_src.parent.mkdir(parents=True, exist_ok=True)
    checker_source = load_checker_lean_source()
    checker_src.write_text(checker_source, encoding="utf-8")
    checker_runner = spec.checker_dir / "RunChecker.lean"
    checker_runner.write_text(CHECKER_RUNNER_SOURCE, encoding="utf-8")
    home_dir = spec.checker_dir / "home"
    home_dir.mkdir(parents=True, exist_ok=True)
    clean_env = clean_subprocess_env(lean_path=str(spec.libdir), home_dir=home_dir)
    checker_exe = _try_build_native_checker(spec, checker_source, clean_env)
    if checker_exe is None:
        olean_args = (
            spec.lean_exe,
            f"--root={spec.checker_dir}",
            "-o",
            str(checker_src.with_suffix(".olean")),
            str(checker_src),
        )
        _run_checker_build_step(spec, olean_args, clean_env, "building trusted kernel checker")
    return checker_runner, checker_exe


def _try_build_native_checker(
    spec: _CheckerBuildSpec,
    checker_source: str,
    clean_env: dict[str, str],
) -> Path | None:
    leanc_path = spec.sysroot / "bin" / "leanc"
    if not leanc_path.is_file():
        return None
    native_src = spec.checker_dir / "DiscoveryVerify" / "NativeMain.lean"
    native_src.write_text(
        f"{checker_source}\n"
        "def main (args : List String) : IO Unit := DiscoveryVerify.runChecker args\n",
        encoding="utf-8",
    )
    c_file = spec.checker_dir / "Checker.c"
    exe_path = spec.checker_dir / "discovery_verify_checker"
    emit_args = (spec.lean_exe, f"--root={spec.checker_dir}", "-c", str(c_file), str(native_src))
    link_args = (str(leanc_path), "-O2", "-o", str(exe_path), str(c_file), "-lleanshared")
    try:
        _run_checker_build_step(
            spec, emit_args, clean_env, "emitting trusted kernel checker C code"
        )
        _run_checker_build_step(
            spec, link_args, clean_env, "compiling trusted kernel checker binary"
        )
        return exe_path
    except (VerificationFailure, UnverifiableError):
        return None


def _run_checker_build_step(
    spec: _CheckerBuildSpec,
    args: tuple[str, ...],
    clean_env: dict[str, str],
    label: str,
) -> None:
    run_lean_process(
        ProcessRunRequest(
            args=args,
            cwd=spec.checker_dir,
            env=clean_env,
            label=label,
            timeout_seconds=spec.build_timeout,
            deadline=spec.deadline,
            failure_is_unverifiable=True,
        )
    )
