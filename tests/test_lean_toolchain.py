"""Exercise pinned toolchain lookup independently of the host's Lean installation."""

from pathlib import Path

import pytest

from tools.lean_toolchain import find_lean_436


def _fake_lean(path: Path, version: str = "4.36.0") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'#!/bin/sh\necho "Lean (version {version}, test)"\n')
    path.chmod(0o755)


def test_pinned_lean_precedence_and_exact_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    override = tmp_path / "override"
    installed = tmp_path / ".elan/toolchains/leanprover--lean4---v4.36.0/bin/lean"
    on_path = tmp_path / "bin/lean"
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PATH", str(on_path.parent))
    monkeypatch.setenv("DISCOVERY_NET_LEAN_436", str(override))
    for binary in override, installed, on_path:
        _fake_lean(binary)
    assert find_lean_436() == str(override)
    _fake_lean(override, "4.36.0-rc1")
    assert find_lean_436() == str(installed)
    _fake_lean(installed, "4.36.01")
    assert find_lean_436() == str(on_path)
    _fake_lean(on_path, "14.36.0")
    assert find_lean_436() is None


def test_never_probe_elan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shim = tmp_path / ".elan/bin/lean"
    alias = tmp_path / "lean"
    _fake_lean(shim)
    alias.symlink_to(shim)
    monkeypatch.delenv("ELAN_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("DISCOVERY_NET_LEAN_436", str(shim))
    assert find_lean_436() is None
    alias.unlink()
    alias.hardlink_to(shim)
    assert find_lean_436() is None
