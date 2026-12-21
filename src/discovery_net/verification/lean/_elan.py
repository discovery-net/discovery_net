"""Elan discovery environment builder for local Lean toolchain probing."""

import os
import tomllib
from pathlib import Path
from typing import Final

from ._runner import build_clean_env

_ELAN_SETTINGS_MAX_BYTES: Final[int] = 64 * 1024


def _resolve_elan_home() -> str | None:
    env_elan = os.environ.get("ELAN_HOME", "").strip()
    if env_elan:
        try:
            candidate = Path(env_elan).resolve()
        except (OSError, RuntimeError):
            return None
        return str(candidate) if candidate.is_dir() else env_elan
    try:
        candidate = (Path.home() / ".elan").resolve()
    except (OSError, RuntimeError):
        return None
    return str(candidate) if candidate.is_dir() else None


def _resolve_elan_toolchain(elan_home: str | None) -> str | None:
    env_tc = os.environ.get("ELAN_TOOLCHAIN", "").strip()
    if env_tc or elan_home is None:
        return env_tc or None
    settings = Path(elan_home) / "settings.toml"
    try:
        if not settings.is_file() or settings.stat().st_size > _ELAN_SETTINGS_MAX_BYTES:
            return None
        parsed = tomllib.loads(settings.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None
    default_tc: object = parsed.get("default_toolchain")
    # lint-reason: untrusted TOML boundary
    return default_tc.strip() if isinstance(default_tc, str) and default_tc.strip() else None


def build_discovery_env(cwd: Path) -> dict[str, str]:
    """Builds a clean offline environment for probing the host ``lean`` executable."""
    env = build_clean_env(
        lean_path="",
        home_dir=cwd,
        tmp_dir=cwd,
        path_env=os.environ.get("PATH", "/usr/bin:/bin"),
    )
    env["ELAN_OFFLINE"] = "1"
    elan_home = _resolve_elan_home()
    if elan_home is not None:
        env["ELAN_HOME"] = elan_home
    # Pin ELAN_TOOLCHAIN from settings.toml to prevent upward traversal to /tmp/lean-toolchain.
    elan_tc = _resolve_elan_toolchain(elan_home)
    if elan_tc is not None:
        env["ELAN_TOOLCHAIN"] = elan_tc
    return env
