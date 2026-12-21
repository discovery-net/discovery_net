"""Public configuration dataclasses for ``LeanArtifactChecker``."""

import math
import os
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

from ._paths import is_clean_text, normalize_toolchain_version

_MIN_REC_DEPTH: Final[int] = 64
_MIN_PIDS: Final[int] = 4

DEFAULT_MATHLIB_VERSION: Final[str] = "4.36.0"
_SUPPORTED_MATHLIB_VERSIONS: Final[frozenset[str]] = frozenset({DEFAULT_MATHLIB_VERSION})
DEFAULT_MEMORY_MAX_BYTES: Final[int] = 2 * 1024 * 1024 * 1024
DEFAULT_MAX_TMPFS_BYTES: Final[int] = 256 * 1024 * 1024
DEFAULT_MAX_PIDS: Final[int] = 64
DEFAULT_MAX_FILE_SIZE_BYTES: Final[int] = 64 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class SandboxConfig:
    """Machine-local OS confinement limits for untrusted Lean subprocesses.

    None of these operational ceilings affect ``policy_fingerprint`` (only the
    active confinement runner's ``policy_tag`` enters the fingerprint).

    Attributes:
        memory_max_bytes: Maximum memory in bytes enforced via Linux cgroup v2
            ``memory.max`` or macOS process-group RSS polling.
        max_tmpfs_bytes: Total tmpfs memory ceiling in bytes divided across
            ephemeral Linux ``bwrap`` tmpfs mounts (``/tmp``, ``home``, ``tmp``).
        max_pids: Maximum concurrent PIDs enforced via Linux cgroup v2
            ``pids.max`` (must be at least 4 because ``bwrap --unshare-pid``
            uses 3 tasks before Lean spawns threads).
        max_file_size_bytes: Per-file write ceiling in bytes enforced via
            ``prlimit --fsize`` / POSIX ``RLIMIT_FSIZE`` (caps each individual
            file; callers raising ``max_olean_bytes`` above this ceiling must
            raise both).
        cgroup_root: Delegated Linux cgroup v2 directory (constructor accepts
            ``Path | str | None`` and coerces to ``Path``; ``dataclasses.replace``
            expects canonical ``Path | None`` under static typing). When ``None``,
            reads ``DISCOVERY_NET_CGROUP_ROOT``. Required on Linux when
            ``allow_unsandboxed=False`` (execution fails closed if unset,
            invalid, or not a mounted cgroup v2 directory); ignored on macOS.
    """

    memory_max_bytes: int = DEFAULT_MEMORY_MAX_BYTES
    max_tmpfs_bytes: int = DEFAULT_MAX_TMPFS_BYTES
    max_pids: int = DEFAULT_MAX_PIDS
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES
    cgroup_root: Path | None = None

    if TYPE_CHECKING:

        def __init__(
            self,
            memory_max_bytes: int = DEFAULT_MEMORY_MAX_BYTES,
            max_tmpfs_bytes: int = DEFAULT_MAX_TMPFS_BYTES,
            max_pids: int = DEFAULT_MAX_PIDS,
            max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES,
            cgroup_root: Path | str | None = None,
        ) -> None: ...

    def __post_init__(self) -> None:
        for name, value in (
            ("memory_max_bytes", self.memory_max_bytes),
            ("max_tmpfs_bytes", self.max_tmpfs_bytes),
            ("max_file_size_bytes", self.max_file_size_bytes),
        ):
            if isinstance(value, bool) or value <= 0:
                raise ValueError(f"{name} must be a positive int")
        if isinstance(self.max_pids, bool) or self.max_pids < _MIN_PIDS:
            raise ValueError(f"max_pids must be an int >= {_MIN_PIDS}")
        raw_cgroup: Path | str | None = self.cgroup_root
        if raw_cgroup is None:
            return
        raw_text = raw_cgroup if isinstance(raw_cgroup, str) else str(raw_cgroup)
        if not is_clean_text(raw_text):
            raise ValueError("cgroup_root must be a non-blank valid UTF-8 path without NUL bytes")
        if isinstance(raw_cgroup, str):
            object.__setattr__(self, "cgroup_root", Path(raw_cgroup))


_DEFAULT_SANDBOX: Final[SandboxConfig] = SandboxConfig()


@dataclass(frozen=True, slots=True)
class LeanCheckerConfig:
    """Configuration for ``LeanArtifactChecker``.

    Captures both semantic verification policy (which contributes to
    ``policy_fingerprint``) and machine-local execution limits (which do not).
    ``allow_unsandboxed`` defaults to ``False`` so callers select the host OS
    sandbox runner and fail closed when no working confinement is available.
    Setting ``allow_unsandboxed=True`` unconditionally disables OS sandboxing.

    Attributes:
        lean_binary: Path or executable name of the ``lean`` binary (constructor
            accepts ``str | Path`` and coerces to ``str``; ``dataclasses.replace``
            expects canonical ``str`` under static typing).
        allow_unsandboxed: Opt-in flag that unconditionally bypasses OS
            sandboxing and runs bounded unsandboxed subprocesses (even if
            ``bwrap`` or ``sandbox-exec`` is installed). Intended for local
            development and tests only; changes ``policy_fingerprint``.
        timeout_seconds: Per-subprocess wall-clock cap in seconds.
        max_output_bytes: Maximum combined stdout+stderr bytes read from a
            single subprocess before terminating its process group.
        max_olean_bytes: Maximum allowed size in bytes of a single ``.olean``
            or sidecar file.
        max_bundle_bytes: Maximum allowed total serialized ``Bundle`` size in
            bytes.
        max_heartbeats: Lean compiler heartbeat limit applied per module.
        max_rec_depth: Lean compiler recursion depth limit applied per module.
        sandbox: Machine-local OS confinement resource limits.
        mathlib_root: Optional local pinned Mathlib checkout root (constructor
            accepts ``Path | str | None`` and coerces to ``Path``;
            ``dataclasses.replace`` expects canonical ``Path | None`` under
            static typing); validated lazily under ``Budget`` (zero filesystem
            I/O at construction).
        mathlib_version: Lean version whose pinned Mathlib spec enters
            ``policy_fingerprint`` when ``mathlib_root`` is set (defaults to
            ``DEFAULT_MATHLIB_VERSION``).
    """

    lean_binary: str = "lean"
    allow_unsandboxed: bool = False
    timeout_seconds: float = 60.0
    max_output_bytes: int = 4 * 1024 * 1024
    max_olean_bytes: int = 64 * 1024 * 1024
    max_bundle_bytes: int = 128 * 1024 * 1024
    max_heartbeats: int = 200_000_000
    max_rec_depth: int = 1024
    sandbox: SandboxConfig = _DEFAULT_SANDBOX
    mathlib_root: Path | None = None
    mathlib_version: str = DEFAULT_MATHLIB_VERSION

    if TYPE_CHECKING:

        def __init__(
            self,
            lean_binary: str | Path = "lean",
            allow_unsandboxed: bool = False,
            timeout_seconds: float = 60.0,
            max_output_bytes: int = 4 * 1024 * 1024,
            max_olean_bytes: int = 64 * 1024 * 1024,
            max_bundle_bytes: int = 128 * 1024 * 1024,
            max_heartbeats: int = 200_000_000,
            max_rec_depth: int = 1024,
            sandbox: SandboxConfig = _DEFAULT_SANDBOX,
            mathlib_root: Path | str | None = None,
            mathlib_version: str = DEFAULT_MATHLIB_VERSION,
        ) -> None: ...

    def _validate_mathlib_fields(self) -> None:
        norm = normalize_toolchain_version(self.mathlib_version)
        if (
            not is_clean_text(self.mathlib_version)
            or "\n" in self.mathlib_version
            or "\r" in self.mathlib_version
            or not norm
        ):
            raise ValueError("mathlib_version must be a non-blank single-line Lean version")
        raw_root: Path | str | None = self.mathlib_root
        if raw_root is None:
            return
        if norm not in _SUPPORTED_MATHLIB_VERSIONS:
            raise ValueError(f"unsupported mathlib_version: {self.mathlib_version!r}")
        raw_mathlib = raw_root if isinstance(raw_root, str) else str(raw_root)
        if (
            not is_clean_text(raw_mathlib)
            or os.pathsep in raw_mathlib
            or "\n" in raw_mathlib
            or "\r" in raw_mathlib
        ):
            raise ValueError(
                "mathlib_root must be a non-blank single-line UTF-8 path without NUL or pathsep"
            )
        if isinstance(raw_root, str):
            object.__setattr__(self, "mathlib_root", Path(raw_root))

    def __post_init__(self) -> None:
        raw_binary: str | Path = self.lean_binary
        if isinstance(raw_binary, Path):
            raw_binary = os.fspath(raw_binary)
            object.__setattr__(self, "lean_binary", raw_binary)
        if not is_clean_text(raw_binary):
            raise ValueError("lean_binary must be a non-blank valid UTF-8 path without NUL bytes")
        self._validate_mathlib_fields()
        if (
            isinstance(self.timeout_seconds, bool)
            or not math.isfinite(self.timeout_seconds)
            or self.timeout_seconds <= 0.0
        ):
            raise ValueError("timeout_seconds must be a finite positive number")
        object.__setattr__(self, "timeout_seconds", float(self.timeout_seconds))
        for name, value in (
            ("max_output_bytes", self.max_output_bytes),
            ("max_olean_bytes", self.max_olean_bytes),
            ("max_bundle_bytes", self.max_bundle_bytes),
            ("max_heartbeats", self.max_heartbeats),
        ):
            if isinstance(value, bool) or value <= 0:
                raise ValueError(f"{name} must be a positive int")
        if isinstance(self.max_rec_depth, bool) or self.max_rec_depth < _MIN_REC_DEPTH:
            raise ValueError(f"max_rec_depth must be an int >= {_MIN_REC_DEPTH}")
        if self.max_olean_bytes > self.max_bundle_bytes:
            raise ValueError("max_olean_bytes must be <= max_bundle_bytes")


_DEFAULT_CONFIG: Final[LeanCheckerConfig] = LeanCheckerConfig()
