"""Shared pinned Lean probe and skip marker for live tests."""

import pytest

from tools.lean_toolchain import find_lean_436

LEAN_436_BIN = find_lean_436()
requires_lean_436 = pytest.mark.skipif(
    LEAN_436_BIN is None, reason="Pinned Lean 4.36.0 toolchain not installed"
)
