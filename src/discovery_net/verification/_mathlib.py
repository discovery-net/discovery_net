"""Resolve the verifier's operator-provisioned Mathlib build, without running Lake."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Final

# One immutable Mathlib revision per signed Lean version. Never follow a moving tag.
MATHLIB_REVISIONS: Final = {"4.36.0": "fc4f59e577feb1a4956671bc04ac18aaaf8cd842"}


@dataclass(frozen=True, slots=True)
class MathlibInstallation:
    """Validated pinned Mathlib library directories, reserved roots, and digest."""

    libraries: tuple[Path, ...] = ()
    reserved_roots: frozenset[str] = frozenset()
    fingerprint: str | None = None

    @property
    def is_configured(self) -> bool:
        """Return whether pinned Mathlib libraries are enabled."""
        return bool(self.libraries)

    @property
    def effective_digest(self) -> str | None:
        """Return a path-independent semantic digest for configured Mathlib, or `None`."""
        if not self.is_configured:
            return None
        if self.fingerprint is not None:
            return self.fingerprint
        canonical = json.dumps(sorted(self.reserved_roots), separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


EMPTY_MATHLIB: Final = MathlibInstallation()


def _check_revision(checkout: Path, expected: str) -> None:
    if not (checkout / ".git").exists():
        raise ValueError(f"missing Mathlib checkout: {checkout}")
    revision = subprocess.check_output(
        ("git", "rev-parse", "--verify", "HEAD"), cwd=checkout, text=True, timeout=10
    ).strip()
    if revision != expected:
        raise ValueError(f"expected {checkout.name} at {expected}, found {revision}")
    diff = subprocess.run(("git", "diff", "--quiet", "HEAD", "--"), cwd=checkout, timeout=10)
    if diff.returncode == 1:
        raise ValueError(f"tracked files differ from the pinned revision in {checkout}")
    diff.check_returncode()


def _collect_library_roots(library: Path, roots: set[str]) -> None:
    if library.resolve(strict=True) != library:
        raise ValueError(f"expected a local Mathlib build directory: {library}")
    for entry in library.iterdir():
        if entry.is_dir() or entry.suffix == ".olean":
            roots.add(entry.stem.casefold())


def load_mathlib(root: Path, lean_version: str) -> MathlibInstallation:
    """Check source pins. The operator trusts the compiled cache just like the Lean sysroot."""
    revision = MATHLIB_REVISIONS.get(lean_version)
    if revision is None:
        raise ValueError(f"no pinned Mathlib for Lean {lean_version}")
    root = root.resolve(strict=True)
    if os.pathsep in str(root):
        raise ValueError("Mathlib root contains a search path separator")
    _check_revision(root, revision)
    manifest = json.loads((root / "lake-manifest.json").read_text(encoding="utf-8"))
    build_dir = Path(".lake/build/lib/lean")
    libraries = [root / build_dir]
    if not (libraries[0] / "Mathlib").is_dir():
        raise ValueError("missing compiled Mathlib modules, run lake exe cache get")
    verified_packages: list[tuple[str, str]] = []
    for package in manifest["packages"]:
        checkout = root / ".lake/packages" / package["name"]
        library = checkout / build_dir
        # A partial Mathlib cache only populates the packages used by the requested modules.
        if library.is_dir():
            _check_revision(checkout, package["rev"])
            libraries.append(library)
            verified_packages.append((str(package["name"]), str(package["rev"])))
    roots: set[str] = set()
    for library in libraries:
        _collect_library_roots(library, roots)
    fingerprint = hashlib.sha256(
        json.dumps(
            {"mathlib": revision, "packages": sorted(verified_packages)},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    return MathlibInstallation(tuple(libraries), frozenset(roots), fingerprint)
