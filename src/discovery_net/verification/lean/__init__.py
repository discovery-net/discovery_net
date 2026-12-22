"""Lean 4 artifact checker backend for ``verification``.

Abstracts all Lean toolchain discovery, source compilation, binary bundle
validation, OS process confinement, and independent kernel replay behind
``checking.backends.ArtifactChecker``.

Callers and core packages must not import Lean internals directly; only trusted
application wiring constructs and injects ``LeanArtifactChecker``. A compiler
exit code alone never establishes a ``Checked`` result without independent
kernel replay, and execution fails closed unless a host OS sandbox runner passes
probing or ``allow_unsandboxed=True`` is explicitly requested for local
development or tests.
"""

from ._checker import LeanArtifactChecker
from ._config import DEFAULT_MATHLIB_VERSION, LeanCheckerConfig, SandboxConfig
from ._elan import build_discovery_env

__all__ = [
    "DEFAULT_MATHLIB_VERSION",
    "LeanArtifactChecker",
    "LeanCheckerConfig",
    "SandboxConfig",
    "build_discovery_env",
]
