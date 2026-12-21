"""Static pinned Mathlib specifications keyed by Lean toolchain version.

Pure zero-I/O leaf owning the canonical Mathlib release pin table shared by
``_config``, ``_mathlib``, and ``_toolchain``.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from ._paths import normalize_toolchain_version

DEFAULT_MATHLIB_VERSION: Final[str] = "4.36.0"


@dataclass(frozen=True, slots=True)
class PinnedMathlibSpec:
    """Pinned Git revision and deterministic reserved module roots for one Lean version."""

    revision: str
    reserved_roots: frozenset[str]


MATHLIB_SPECS: Final[dict[str, PinnedMathlibSpec]] = {
    DEFAULT_MATHLIB_VERSION: PinnedMathlibSpec(
        revision="fc4f59e577feb1a4956671bc04ac18aaaf8cd842",
        reserved_roots=frozenset(
            {
                # mathlib4@fc4f59e5 lakefile.lean lean_libs:
                "mathlib",
                "cache",
                "mathlibtest",
                "archive",
                "counterexamples",
                "wanted",
                "docs",
                # Pinned Lake dependency lean_libs (incl. roots differing from manifest names):
                "batteries",
                "batteriestest",
                "qq",
                "quote4",
                "qqtest",
                "aesop",
                "aesoptest",
                "proofwidgets",
                "importgraph",
                "importgraphlake",
                "importgraphtest",
                "leansearchclient",
                "leansearchclienttest",
                "plausible",
                "plausibletest",
                "cli",
                "clitest",
                "test",
            }
        ),
    ),
}


def resolve_mathlib_spec(
    version: str, specs: Mapping[str, PinnedMathlibSpec] = MATHLIB_SPECS
) -> tuple[str, PinnedMathlibSpec]:
    """Resolves a Lean version string to its normalized key and ``PinnedMathlibSpec``."""
    norm = normalize_toolchain_version(version)
    spec = specs.get(norm)
    if spec is None:
        raise ValueError(f"unsupported mathlib_version: {version!r}")
    return norm, spec
