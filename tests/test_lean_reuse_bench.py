"""Measurement checks for the live Lean benchmark that need no Lean installation."""

from dataclasses import replace

import pytest

from benchmarks._lean_incremental import DEPENDENCY, PROOF, IncrementalSample
from benchmarks._lean_probes import MODULE, _proof
from benchmarks.lean_reuse_bench import _check_incremental


def test_import_control_changes_only_one_line() -> None:
    plain = _proof(1, False)
    imported = _proof(1, True)
    source = plain.compilation_order[0]
    with_import = imported.compilation_order[0]
    assert with_import == replace(source, content=f"import {MODULE}\n".encode() + source.content)
    assert imported.artifact == replace(plain.artifact, sources=(with_import,))
    assert _proof(2, True).compilation_order != imported.compilation_order


def test_edited_draft_must_recompile_the_right_artifact() -> None:
    def sample(store: str, stage: str, *compiled: str) -> IncrementalSample:
        return IncrementalSample(store, stage, 100.0, compiled, (), 80.0)

    rows = [
        sample("memory", "initial", DEPENDENCY, PROOF),
        sample("memory", "unchanged", DEPENDENCY, PROOF),
        sample("memory", "edited", DEPENDENCY, PROOF),
        sample("disk", "initial", DEPENDENCY, PROOF),
        sample("disk", "unchanged"),
    ]
    _check_incremental([*rows, sample("disk", "edited", PROOF)])
    with pytest.raises(ValueError, match="disk/edited"):
        _check_incremental([*rows, sample("disk", "edited", DEPENDENCY)])
