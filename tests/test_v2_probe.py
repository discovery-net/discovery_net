"""Check the developer probe's fixed inputs, output inventory and opt-in Lean experiment."""

import os
import subprocess
import sys

import pytest

from tools.verification_v2_probe.__main__ import _diagnostics, _parts

_COMMAND = [sys.executable, "-m", "tools.verification_v2_probe"]


def test_probe_rejects_submission_arguments() -> None:
    """Keep the fixed probe separate from any user-facing submission interface."""
    result = subprocess.run([*_COMMAND, "Other.lean"], capture_output=True, timeout=10)
    assert result.returncode != 0
    assert b"accepts no arguments" in result.stderr


def test_probe_output_inventory() -> None:
    """Require every named part and stage only the Lean object files."""
    ordinary = {"Sealed.olean"}
    parts = ordinary | {"Sealed.olean.server", "Sealed.olean.private"}
    emitted = parts | {"Sealed.ir", "Sealed.ir.sig"}
    assert _parts("Sealed", ordinary, multipart=False) == ordinary
    assert _parts("Sealed", emitted, multipart=True) == parts
    for part in parts:
        with pytest.raises(RuntimeError, match="unexpected fixture output"):
            _parts("Sealed", emitted - {part}, multipart=True)
    with pytest.raises(RuntimeError, match="unexpected fixture output"):
        _parts("Sealed", emitted, multipart=False)


def test_probe_diagnostics_are_bounded() -> None:
    """Propagate failed processes even when their logs mimic a completed experiment."""
    with pytest.raises(RuntimeError, match="exited"):
        _diagnostics(1, b"Fixed examples complete.")
    with pytest.raises(RuntimeError, match="large"):
        _diagnostics(0, b"x" * 65537)


@pytest.mark.skipif(
    os.getenv("DISCOVERY_NET_RUN_V2_PROBE") != "1",
    reason="set DISCOVERY_NET_RUN_V2_PROBE=1 on a trusted checkout with Lean 4.36.0",
)
def test_probe_live() -> None:
    """Check observations for both layouts, including the partial replay counterexample."""
    output = subprocess.check_output(_COMMAND, text=True, timeout=75)
    assert "ordinary/Witnesses declarations=#[6]" in output
    assert "multipart/Witnesses declarations=#[5, 5, 6]" in output
    assert output.count("One declaration replayed") == 2
    assert output.count("via_succ reaches #[succ_nonzero]") == 2
    assert output.count("direct reaches #[]") == 2
    assert output.count("zero_refutes reaches #[]") == 2
    assert output.count("Target-local name excluded from comparison.") == 2
    assert "Fixed reconstruction matched 51840 bytes" in output
    assert "General module coverage remains unsupported." in output
