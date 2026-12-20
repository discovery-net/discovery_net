"""Lean 4 artifact checker backend for ``verification_v2``.

Abstracts all Lean toolchain discovery, source compilation, binary bundle
validation, process confinement, and independent kernel replay behind
``checking.backends.ArtifactChecker``.

Callers and core packages must not import Lean internals directly; only trusted
application wiring constructs and injects ``LeanArtifactChecker``. A compiler
exit code alone never establishes a ``Checked`` result without independent
kernel replay, and execution fails closed unless an OS sandbox runner is
configured or ``allow_unsandboxed=True`` is explicitly requested for local
development or tests.
"""

from dataclasses import dataclass
from types import TracebackType
from typing import Self

from ..budget import Budget
from ..checking.backends import Bundle, CheckRequest, CompileResult, ReplayResult

__all__ = [
    "LeanArtifactChecker",
    "LeanCheckerConfig",
]

@dataclass(frozen=True, slots=True)
class LeanCheckerConfig:
    """Configuration for ``LeanArtifactChecker``.

    Captures both semantic verification policy (which contributes to
    ``policy_fingerprint``) and machine-local execution limits (which do not).
    ``allow_unsandboxed`` defaults to ``False`` so callers fail closed until an
    OS sandbox runner is installed or unsandboxed local execution is explicitly
    opted into.

    Attributes:
        lean_binary: Path or executable name of the ``lean`` binary.
        allow_unsandboxed: Opt-in flag allowing bounded unsandboxed subprocess
            execution when no OS sandbox runner is installed.
        timeout_seconds: Per-subprocess wall-clock cap in seconds.
        max_output_bytes: Maximum combined stdout+stderr bytes read from a
            single subprocess before terminating its process group.
        max_olean_bytes: Maximum allowed size in bytes of a single ``.olean``
            or sidecar file.
        max_bundle_bytes: Maximum allowed total serialized ``Bundle`` size in
            bytes.
        max_heartbeats: Lean compiler heartbeat limit applied per module.
        max_rec_depth: Lean compiler recursion depth limit applied per module.
    """

    lean_binary: str = "lean"
    allow_unsandboxed: bool = False
    timeout_seconds: float = 60.0
    max_output_bytes: int = 4 * 1024 * 1024
    max_olean_bytes: int = 64 * 1024 * 1024
    max_bundle_bytes: int = 128 * 1024 * 1024
    max_heartbeats: int = 200_000_000
    max_rec_depth: int = 1024

class LeanArtifactChecker:
    """``ArtifactChecker`` backed by Lean 4 compilation and kernel replay.

    Constructs without spawning subprocesses; Lean toolchain discovery and
    kernel-checker compilation happen lazily inside budgeted calls. Use as a
    context manager or call ``close()`` to clean up cached checker build
    artifacts deterministically.
    """

    def __init__(self, config: LeanCheckerConfig = ...) -> None: ...
    @property
    def policy_fingerprint(self) -> bytes:
        """Return the static 32-byte digest of semantic checker policy."""
        ...

    def compile_and_check(
        self,
        request: CheckRequest,
        *,
        budget: Budget,
    ) -> CompileResult:
        """Compile sources, validate outputs, and independently kernel-check."""
        ...

    def replay(
        self,
        request: CheckRequest,
        bundle: Bundle,
        *,
        budget: Budget,
    ) -> ReplayResult:
        """Independently kernel-check a stored bundle with zero compilation."""
        ...

    def close(self) -> None:
        """Release any temporary checker build directory owned by this checker."""
        ...

    def __enter__(self) -> Self: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None: ...
