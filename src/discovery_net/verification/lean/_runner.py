"""Subprocess runner protocol, resource/mount descriptors, and outcome mapping.

Defines the private ``_ProcessRunner`` dependency-injection seam used by
``LeanArtifactChecker`` alongside immutable command/limit/mount descriptors,
discriminated ``_ProcessOutcome`` variants, ``_UnavailableSandboxRunner``,
``build_clean_env``, and ``map_process_outcome``.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol, assert_never

from ..budget import Budget
from ..models import Incomplete, Rejected
from ._config import (
    DEFAULT_MAX_FILE_SIZE_BYTES,
    DEFAULT_MAX_PIDS,
    DEFAULT_MAX_TMPFS_BYTES,
    DEFAULT_MEMORY_MAX_BYTES,
)


@dataclass(frozen=True, slots=True)
class _ResourceLimits:
    """Resource ceilings enforced on one untrusted subprocess invocation."""

    timeout_seconds: float
    max_output_bytes: int
    memory_max_bytes: int = DEFAULT_MEMORY_MAX_BYTES
    max_tmpfs_bytes: int = DEFAULT_MAX_TMPFS_BYTES
    max_pids: int = DEFAULT_MAX_PIDS
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES


@dataclass(frozen=True, slots=True)
class _SandboxMountSpec:
    """Least-privilege filesystem visibility requested for one confined subprocess."""

    exec_path: Path
    ro_paths: tuple[Path, ...] = ()
    rw_paths: tuple[Path, ...] = ()
    tmpfs_paths: tuple[Path, ...] = ()


@dataclass(frozen=True, slots=True)
class _ProcessSpec:
    """Immutable command, environment, limits, and mounts for one untrusted subprocess."""

    args: tuple[str, ...]
    cwd: Path
    env: Mapping[str, str]
    limits: _ResourceLimits
    mounts: _SandboxMountSpec


@dataclass(frozen=True, slots=True)
class _HostCommandSpec:
    """Immutable command and bounds for a trusted host query or build."""

    args: tuple[str, ...]
    cwd: Path
    env: Mapping[str, str]
    timeout_seconds: float
    max_output_bytes: int


@dataclass(frozen=True, slots=True)
class _ProcessExited:
    """Subprocess terminated on its own within time, output, and limit caps."""

    returncode: int
    stdout: bytes
    stderr: bytes
    total_output_bytes: int


@dataclass(frozen=True, slots=True)
class _ProcessTimedOut:
    """Subprocess exceeded its wall-clock or CPU ceiling and was terminated."""

    elapsed_seconds: float


@dataclass(frozen=True, slots=True)
class _ProcessOutputExceeded:
    """Subprocess exceeded its combined stdout+stderr byte cap and was terminated."""

    limit_bytes: int
    observed_bytes: int


@dataclass(frozen=True, slots=True)
class _ProcessMemoryExceeded:
    """Subprocess was terminated for exceeding a memory ceiling."""

    detail: str


@dataclass(frozen=True, slots=True)
class _ProcessFileSizeExceeded:
    """Subprocess was terminated by ``SIGXFSZ`` for exceeding its file-size ceiling."""

    limit_bytes: int


@dataclass(frozen=True, slots=True)
class _ProcessSignaled:
    """Subprocess was terminated by a fatal signal without an OOM/CPU/FSIZE cause."""

    signum: int


@dataclass(frozen=True, slots=True)
class _ProcessSandboxUnavailable:
    """Required OS confinement runner is unavailable and execution failed closed."""

    detail: str


@dataclass(frozen=True, slots=True)
class _ProcessSpawnError:
    """Subprocess could not be spawned (missing binary, permissions, OS error)."""

    detail: str


type _ProcessOutcome = (
    _ProcessExited
    | _ProcessTimedOut
    | _ProcessOutputExceeded
    | _ProcessMemoryExceeded
    | _ProcessFileSizeExceeded
    | _ProcessSignaled
    | _ProcessSandboxUnavailable
    | _ProcessSpawnError
)


type _ProbeFailure = _ProcessSandboxUnavailable | _ProcessTimedOut


class _HostCommandRunner(Protocol):
    """Dependency-injection seam for bounded trusted host subprocesses."""

    def run(self, spec: _HostCommandSpec, *, budget: Budget) -> _ProcessOutcome: ...


class _ProcessRunner(Protocol):
    """Dependency-injection seam for executing confined or bounded subprocesses."""

    @property
    def policy_tag(self) -> bytes:
        """Stable tag identifying this runner's confinement backend for policy digests.

        Intentionally backend-specific (e.g. ``linux-bwrap-v1`` vs ``macos-seatbelt-v1``)
        so caches and ``mode="reuse"`` lookups stay isolated across distinct OS trust tiers.
        """
        ...

    def probe(self, *, budget: Budget) -> _ProbeFailure | None:
        """Verifies that this runner can execute subprocesses under ``budget``."""
        ...

    def run(self, spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        """Executes ``spec`` under ``budget`` and returns a discriminated outcome."""
        ...


class _UnavailableSandboxRunner:
    """Fail-closed runner used when no OS sandbox is installed or opted out."""

    __slots__ = ()

    @property
    def policy_tag(self) -> bytes:
        return b"unavailable-v1"

    def probe(self, *, budget: Budget) -> _ProbeFailure | None:
        budget.check()
        return _ProcessSandboxUnavailable(
            "OS sandbox runner is unavailable; pass allow_unsandboxed=True only for local dev"
        )

    def run(self, _spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        budget.check()
        return _ProcessSandboxUnavailable(
            "OS sandbox runner is unavailable; pass allow_unsandboxed=True only for local dev"
        )


_UNAVAILABLE_RUNNER: Final[_UnavailableSandboxRunner] = _UnavailableSandboxRunner()


def map_process_outcome(
    outcome: _ProcessOutcome,
    *,
    non_zero: Rejected | Incomplete,
    spawn_error_cause: str = "spawn_error",
) -> Rejected | Incomplete | None:
    """Maps a ``_ProcessOutcome`` to ``None`` on exit 0 or a typed failure outcome."""
    match outcome:
        case _ProcessExited(returncode=0):
            return None
        case _ProcessExited():
            return non_zero
        case _ProcessTimedOut():
            return Incomplete("timeout")
        case _ProcessOutputExceeded():
            return Incomplete("output_limit")
        case _ProcessMemoryExceeded():
            return Incomplete("memory_limit")
        case _ProcessFileSizeExceeded():
            return Incomplete("file_size_limit")
        case _ProcessSignaled():
            return Incomplete("process_killed")
        case _ProcessSandboxUnavailable():
            return Incomplete("sandbox_unavailable")
        case _ProcessSpawnError():
            return Incomplete(spawn_error_cause)
        case _:
            assert_never(outcome)


def build_clean_env(
    *,
    lean_path: str,
    home_dir: Path,
    tmp_dir: Path,
    shared_lib_dir: Path | None = None,
    path_env: str = "/usr/bin:/bin",
) -> dict[str, str]:
    """Constructs a minimal allowlisted subprocess environment."""
    env: dict[str, str] = {
        "LEAN_PATH": lean_path,
        "HOME": str(home_dir),
        "TMPDIR": str(tmp_dir),
        "PATH": path_env,
    }
    if shared_lib_dir is not None:
        lib_str = str(shared_lib_dir)
        env["DYLD_LIBRARY_PATH"] = lib_str
        env["LD_LIBRARY_PATH"] = lib_str
    return env
