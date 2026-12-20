"""Public configuration dataclass for ``LeanArtifactChecker``."""

import math
from dataclasses import dataclass
from typing import Final

from ._paths import is_clean_text

_MIN_REC_DEPTH: Final[int] = 64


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

    def __post_init__(self) -> None:
        if not is_clean_text(self.lean_binary):
            raise ValueError("lean_binary must be a non-blank valid UTF-8 path without NUL bytes")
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
