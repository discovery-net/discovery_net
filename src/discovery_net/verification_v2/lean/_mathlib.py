"""Pinned Mathlib checkout validation and unspoofable partial-cache detection.

Validates an operator-provisioned local Mathlib checkout and its populated Lake
dependency checkouts against exact pinned Git revisions under a ``Budget`` using
hardened bounded ``git`` subprocesses, and detects missing partial-cache
``.olean`` files unspoofably against the pinned source tree.
"""

import json
import os
import re
import shutil
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal, Protocol

from ..budget import Budget
from ..models import Incomplete, Source
from ._exec import execute_bounded_process
from ._lean_headers import extract_mathlib_imports as extract_mathlib_imports
from ._paths import (
    MAX_MANIFEST_BYTES,
    folded_module_name,
    has_valid_module_segments,
    is_clean_text,
    module_to_rel_path,
    parse_bounded_json_int,
)
from ._runner import _HostCommandSpec, _ProcessExited, _ProcessOutcome, _ProcessTimedOut
from ._workspace import _UntrustedFileError, read_untrusted_file_nofollow

type _MathlibCause = Literal["mathlib_unavailable", "timeout"]

MATHLIB_REVISIONS: Final[dict[str, str]] = {
    "4.36.0": "fc4f59e577feb1a4956671bc04ac18aaaf8cd842",
}

_GIT_TIMEOUT_SECONDS: Final[float] = 10.0
_GIT_MAX_OUTPUT_BYTES: Final[int] = 64 * 1024
_REV_LEN: Final[int] = 40
_HEX_CHARS: Final[frozenset[str]] = frozenset("0123456789abcdef")
_BUILD_SUBDIR: Final[Path] = Path(".lake/build/lib/lean")
_PACKAGES_SUBDIR: Final[Path] = Path(".lake/packages")
_GIT_BASE_FLAGS: Final[tuple[str, ...]] = (
    "--no-optional-locks",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "diff.external=",
    "-c",
    "core.pager=cat",
)
_MISSING_MOD_RE: Final = re.compile(
    r"of module (Mathlib(?:\.[^\W\d][\w']*)*)(?=\s|$)"
    r"|unknown module prefix '(Mathlib(?:\.[^\W\d][\w']*?)*)'"
)


class _MathlibError(Exception):
    """Raised when pinned Mathlib checkout validation fails or times out."""

    __slots__ = ("cacheable", "cause")

    def __init__(self, cause: _MathlibCause, *, cacheable: bool = True) -> None:
        self.cause: _MathlibCause = cause
        self.cacheable: bool = cacheable
        super().__init__(cause)


class _HostCommandRunner(Protocol):
    """Protocol matching ``_HostProcessRunner`` for bounded host ``git`` calls."""

    def run(self, spec: _HostCommandSpec, *, budget: Budget) -> _ProcessOutcome: ...


@dataclass(frozen=True, slots=True)
class MathlibInstallation:
    """Validated pinned Mathlib checkout, library search dirs, and reserved roots."""

    root: Path
    libraries: tuple[Path, ...]
    reserved_roots: frozenset[str]

    def has_source_without_olean(self, module: str) -> bool:
        """Returns whether ``module`` is a pinned Mathlib source missing its ``.olean``."""
        if (
            not (module == "Mathlib" or module.startswith("Mathlib."))
            or not has_valid_module_segments(module)
            or not self.libraries
        ):
            return False
        rel_lean = module_to_rel_path(module, ".lean")
        if not (self.root / rel_lean).is_file() or not _exact_file_exists(self.root, rel_lean):
            return False
        return not _exact_file_exists(self.libraries[0], module_to_rel_path(module, ".olean"))


def _exact_entry(directory: Path, name: str, *, expect_dir: bool) -> bool:
    try:
        with os.scandir(directory) as entries:
            hit = next((entry for entry in entries if entry.name == name), None)
    except OSError:
        return False
    if hit is None or hit.is_symlink():
        return False
    return hit.is_dir(follow_symlinks=False) if expect_dir else hit.is_file(follow_symlinks=False)


def _exact_file_exists(base: Path, rel: Path) -> bool:
    cur = base
    for part in rel.parts[:-1]:
        if not _exact_entry(cur, part, expect_dir=True):
            return False
        cur = cur / part
    return _exact_entry(cur, rel.parts[-1], expect_dir=False)


def _require_local_dir(path: Path) -> Path:
    if path.is_symlink() or os.pathsep in str(path):
        raise _MathlibError("mathlib_unavailable")
    try:
        resolved = path.resolve(strict=True)
    except OSError as err:
        raise _MathlibError("mathlib_unavailable") from err
    if not resolved.is_dir() or resolved != path:
        raise _MathlibError("mathlib_unavailable")
    return resolved


def _run_git(
    checkout: Path,
    subargs: tuple[str, ...],
    *,
    git_bin: str,
    runner: _HostCommandRunner | None,
    budget: Budget,
) -> bytes:
    budget.check()
    git_dir = str(Path(git_bin).parent)
    path_env = "/usr/bin:/bin" if git_dir in {"/usr/bin", "/bin"} else f"{git_dir}:/usr/bin:/bin"
    env = {
        "PATH": path_env,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
    }
    spec = _HostCommandSpec(
        args=(git_bin, *_GIT_BASE_FLAGS, *subargs),
        cwd=checkout,
        env=env,
        timeout_seconds=min(_GIT_TIMEOUT_SECONDS, budget.seconds_remaining),
        max_output_bytes=_GIT_MAX_OUTPUT_BYTES,
    )
    outcome = (
        runner.run(spec, budget=budget)
        if runner is not None
        else execute_bounded_process(spec, budget=budget)
    )
    match outcome:
        case _ProcessExited(returncode=0, stdout=stdout):
            return stdout
        case _ProcessExited():
            raise _MathlibError("mathlib_unavailable")
        case _ProcessTimedOut():
            raise _MathlibError("timeout", cacheable=False)
        case _:
            raise _MathlibError("mathlib_unavailable", cacheable=False)


def _verify_git_checkout(
    checkout: Path,
    expected_rev: str,
    *,
    git_bin: str,
    runner: _HostCommandRunner | None,
    budget: Budget,
) -> None:
    _require_local_dir(checkout)
    git_dir = checkout / ".git"
    if git_dir.is_symlink() or not git_dir.is_dir():
        raise _MathlibError("mathlib_unavailable")
    out = _run_git(
        checkout, ("rev-parse", "--verify", "HEAD"), git_bin=git_bin, runner=runner, budget=budget
    )
    try:
        actual = out.decode("ascii").strip()
    except UnicodeDecodeError as err:
        raise _MathlibError("mathlib_unavailable") from err
    if actual != expected_rev:
        raise _MathlibError("mathlib_unavailable")
    _run_git(
        checkout,
        ("diff", "--no-ext-diff", "--no-textconv", "--quiet", "HEAD", "--"),
        git_bin=git_bin,
        runner=runner,
        budget=budget,
    )


def _parse_package_entry(item: dict[str, object]) -> tuple[str, str]:
    name: object = item.get("name")
    rev: object = item.get("rev")
    if not isinstance(name, str) or not isinstance(rev, str):
        raise _MathlibError("mathlib_unavailable")
    bad_name = (
        not is_clean_text(name)
        or name != name.strip()
        or name in {".", ".."}
        or any(sep in name for sep in ("/", "\\", os.pathsep, "\n", "\r"))
    )
    if bad_name or len(rev) != _REV_LEN or any(ch not in _HEX_CHARS for ch in rev):
        raise _MathlibError("mathlib_unavailable")
    return name, rev


def _parse_lake_manifest(root: Path, budget: Budget) -> tuple[tuple[str, str], ...]:
    try:
        raw = read_untrusted_file_nofollow(
            root / "lake-manifest.json", root_dir=root, max_bytes=MAX_MANIFEST_BYTES, budget=budget
        )
        parsed: object = json.loads(raw.decode("utf-8"), parse_int=parse_bounded_json_int)
    except (
        _UntrustedFileError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ) as err:
        raise _MathlibError("mathlib_unavailable") from err
    if not isinstance(parsed, dict):
        raise _MathlibError("mathlib_unavailable")
    packages_dir: object = parsed.get("packagesDir")
    packages: object = parsed.get("packages")
    if (packages_dir is not None and packages_dir != ".lake/packages") or not isinstance(
        packages, list
    ):
        raise _MathlibError("mathlib_unavailable")
    result: list[tuple[str, str]] = []
    seen_names: set[str] = set()
    for item in packages:
        budget.charge(1)
        if not isinstance(item, dict):
            raise _MathlibError("mathlib_unavailable")
        name, rev = _parse_package_entry(item)
        if name in seen_names:
            raise _MathlibError("mathlib_unavailable")
        seen_names.add(name)
        result.append((name, rev))
    return tuple(result)


def _load_package_libraries(
    resolved_root: Path,
    manifest_packages: tuple[tuple[str, str], ...],
    *,
    git_bin: str,
    runner: _HostCommandRunner | None,
    budget: Budget,
) -> tuple[list[Path], set[str]]:
    packages_root = resolved_root / _PACKAGES_SUBDIR
    if packages_root.is_symlink():
        raise _MathlibError("mathlib_unavailable")
    libraries: list[Path] = []
    roots: set[str] = set()
    for pkg_name, pkg_rev in manifest_packages:
        roots.add(folded_module_name(pkg_name))
        pkg_checkout = packages_root / pkg_name
        pkg_lib = pkg_checkout / _BUILD_SUBDIR
        if pkg_checkout.is_symlink() or pkg_lib.is_symlink():
            raise _MathlibError("mathlib_unavailable")
        if not pkg_lib.is_dir():
            continue
        _require_local_dir(packages_root)
        if not _require_local_dir(pkg_checkout).is_relative_to(packages_root) or (
            not _require_local_dir(pkg_lib).is_relative_to(pkg_checkout)
        ):
            raise _MathlibError("mathlib_unavailable")
        _verify_git_checkout(pkg_checkout, pkg_rev, git_bin=git_bin, runner=runner, budget=budget)
        libraries.append(pkg_lib)
    return libraries, roots


def _scan_one_library_roots(lib: Path, roots: set[str], budget: Budget) -> None:
    try:
        entries = list(lib.iterdir())
    except OSError as err:
        raise _MathlibError("mathlib_unavailable") from err
    for entry in entries:
        budget.charge(1)
        if entry.is_dir():
            roots.add(folded_module_name(entry.name))
        elif entry.suffix == ".olean":
            roots.add(folded_module_name(entry.stem))


def load_mathlib(
    root: Path,
    lean_version: str,
    *,
    budget: Budget,
    runner: _HostCommandRunner | None = None,
    revisions: Mapping[str, str] = MATHLIB_REVISIONS,
) -> MathlibInstallation:
    """Validates a pinned local Mathlib checkout and its populated Lake packages."""
    budget.check()
    expected = revisions.get(lean_version)
    if expected is None or len(expected) != _REV_LEN or any(c not in _HEX_CHARS for c in expected):
        raise _MathlibError("mathlib_unavailable")
    git_raw = shutil.which("git")
    if git_raw is None or root.is_symlink():
        raise _MathlibError("mathlib_unavailable")
    try:
        git_bin = str(Path(git_raw).resolve(strict=True))
        resolved = root.resolve(strict=True)
    except OSError as err:
        raise _MathlibError("mathlib_unavailable") from err
    if not resolved.is_dir() or os.pathsep in str(resolved):
        raise _MathlibError("mathlib_unavailable")
    _verify_git_checkout(resolved, expected, git_bin=git_bin, runner=runner, budget=budget)
    manifest_packages = _parse_lake_manifest(resolved, budget)
    mathlib_lib = _require_local_dir(resolved / _BUILD_SUBDIR)
    _require_local_dir(mathlib_lib / "Mathlib")
    pkg_libs, roots = _load_package_libraries(
        resolved, manifest_packages, git_bin=git_bin, runner=runner, budget=budget
    )
    libraries = [mathlib_lib, *pkg_libs]
    for lib in libraries:
        _scan_one_library_roots(lib, roots, budget)
    return MathlibInstallation(resolved, tuple(libraries), frozenset(roots))


def check_mathlib_availability(
    sources: tuple[Source, ...], mathlib: MathlibInstallation | None, *, budget: Budget
) -> Incomplete | None:
    """Returns ``Incomplete('mathlib_unavailable')`` when imported Mathlib modules are absent."""
    imported = extract_mathlib_imports(sources, budget=budget)
    if not imported:
        return None
    if mathlib is None or any(mathlib.has_source_without_olean(mod) for mod in imported):
        return Incomplete("mathlib_unavailable")
    return None


def missing_cached_mathlib_in_reason(reason: str, mathlib: MathlibInstallation | None) -> bool:
    """Verifies against disk whether a checker import error reflects an uncached Mathlib module."""
    if mathlib is None or not reason.startswith("failed to import trusted modules:"):
        return False
    return any(
        mathlib.has_source_without_olean(match.group(1) or match.group(2))
        for match in _MISSING_MOD_RE.finditer(reason)
    )
