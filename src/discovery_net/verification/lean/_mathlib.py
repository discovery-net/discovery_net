"""Pinned Mathlib checkout validation and unspoofable partial-cache detection.

Validates an operator-provisioned local Mathlib checkout and its populated Lake
dependency checkouts against exact pinned Git revisions under a ``Budget`` using
hardened bounded ``git`` subprocesses, provides deterministic pinned
``reserved_roots`` per Lean version (never scanning local build directories),
and detects missing direct or transitive partial-cache ``.olean`` files
unspoofably against pinned library sources.
"""

import json
import os
import re
import shutil
import threading
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal

from .._lean_syntax import HeaderError, extract_imports
from ..budget import Budget
from ..models import Incomplete, Source
from ._exec import _DEFAULT_HOST_RUNNER
from ._paths import (
    MAX_MANIFEST_BYTES,
    folded_module_name,
    has_valid_module_segments,
    is_clean_text,
    module_to_rel_path,
    normalize_toolchain_version,
    parse_bounded_json_int,
)
from ._runner import (
    _HostCommandRunner,
    _HostCommandSpec,
    _ProcessExited,
    _ProcessTimedOut,
)
from ._workspace import _UntrustedFileError, read_untrusted_file_nofollow

type _MathlibCause = Literal["mathlib_unavailable", "timeout"]


@dataclass(frozen=True, slots=True)
class PinnedMathlibSpec:
    """Pinned Git revision and deterministic reserved module roots for one Lean version."""

    revision: str
    reserved_roots: frozenset[str]


MATHLIB_SPECS: Final[dict[str, PinnedMathlibSpec]] = {
    "4.36.0": PinnedMathlibSpec(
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
    r"of module ([^\W\d][\w']*(?:\.[^\W\d][\w']*)*)(?=\s|$)"
    r"|unknown module prefix '([^\W\d][\w']*(?:\.[^\W\d][\w']*)*)'"
)


class _MathlibError(Exception):
    """Raised when pinned Mathlib checkout validation fails or times out."""

    __slots__ = ("cacheable", "cause")

    def __init__(self, cause: _MathlibCause, *, cacheable: bool = True) -> None:
        self.cause: _MathlibCause = cause
        self.cacheable: bool = cacheable
        super().__init__(cause)


class _MathlibImportMemo:
    """Thread-safe memo of immutable header imports from Git-verified library sources."""

    __slots__ = ("_cache", "_lock")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[str, ...]] = {}

    def get(self, module: str) -> tuple[str, ...] | None:
        with self._lock:
            return self._cache.get(module)

    def put(self, module: str, imports: tuple[str, ...]) -> None:
        with self._lock:
            self._cache[module] = imports


@dataclass(frozen=True, slots=True)
class _GitVerifier:
    """Runs hardened bounded ``git`` verification commands against local checkouts."""

    git_bin: str
    runner: _HostCommandRunner
    budget: Budget

    def run(self, checkout: Path, subargs: tuple[str, ...]) -> bytes:
        self.budget.check()
        git_dir = str(Path(self.git_bin).parent)
        path_env = (
            "/usr/bin:/bin" if git_dir in {"/usr/bin", "/bin"} else f"{git_dir}:/usr/bin:/bin"
        )
        env = {
            "PATH": path_env,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
        }
        spec = _HostCommandSpec(
            args=(self.git_bin, *_GIT_BASE_FLAGS, *subargs),
            cwd=checkout,
            env=env,
            timeout_seconds=min(_GIT_TIMEOUT_SECONDS, self.budget.seconds_remaining),
            max_output_bytes=_GIT_MAX_OUTPUT_BYTES,
        )
        outcome = self.runner.run(spec, budget=self.budget)
        match outcome:
            case _ProcessExited(returncode=0, stdout=stdout):
                return stdout
            case _ProcessExited():
                raise _MathlibError("mathlib_unavailable")
            case _ProcessTimedOut():
                raise _MathlibError("timeout", cacheable=False)
            case _:
                raise _MathlibError("mathlib_unavailable", cacheable=False)

    def verify_checkout(self, checkout: Path, expected_rev: str) -> None:
        _require_local_dir(checkout)
        git_dir = checkout / ".git"
        if git_dir.is_symlink() or not git_dir.is_dir():
            raise _MathlibError("mathlib_unavailable")
        out = self.run(checkout, ("rev-parse", "--verify", "HEAD"))
        try:
            actual = out.decode("ascii").strip()
        except UnicodeDecodeError as err:
            raise _MathlibError("mathlib_unavailable") from err
        if actual != expected_rev:
            raise _MathlibError("mathlib_unavailable")
        self.run(checkout, ("diff", "--no-ext-diff", "--no-textconv", "--quiet", "HEAD", "--"))


@dataclass(frozen=True, slots=True)
class MathlibInstallation:
    """Validated pinned Mathlib checkout, library search dirs, and reserved roots."""

    root: Path
    libraries: tuple[Path, ...]
    reserved_roots: frozenset[str]
    package_dirs: tuple[tuple[str, Path, Path], ...] = ()
    _memo: _MathlibImportMemo = field(
        default_factory=_MathlibImportMemo, repr=False, compare=False, hash=False
    )

    def _locate_package(self, module: str) -> tuple[Path, Path] | None:
        if not has_valid_module_segments(module):
            return None
        root_key = folded_module_name(module.partition(".")[0])
        for pkg_root, src_dir, lib_dir in self.package_dirs:
            if pkg_root == root_key:
                return src_dir, lib_dir
        if root_key == "mathlib" and self.libraries:
            return self.root, self.libraries[0]
        return None

    def has_source_without_olean(self, module: str) -> bool:
        """Returns whether ``module`` is a pinned library module missing its ``.olean``."""
        located = self._locate_package(module)
        if located is None:
            return False
        src_dir, lib_dir = located
        if not src_dir.is_dir():
            return True
        rel_lean = module_to_rel_path(module, ".lean")
        rel_olean = module_to_rel_path(module, ".olean")
        if (src_dir / rel_lean).is_file() and _exact_file_exists(src_dir, rel_lean):
            return not _exact_file_exists(lib_dir, rel_olean)
        return (
            len(rel_lean.parts) == 1
            and not lib_dir.is_dir()
            and _exact_entry(src_dir, module, expect_dir=True)
        )

    def direct_pinned_imports(self, module: str, *, budget: Budget) -> tuple[str, ...] | None:
        """Reads and memoizes direct pinned-library imports from ``module``'s ``.lean`` header."""
        cached = self._memo.get(module)
        if cached is not None:
            return cached
        located = self._locate_package(module)
        if located is None or not located[0].is_dir():
            return None
        src_dir = located[0]
        rel_lean = module_to_rel_path(module, ".lean")
        if not (src_dir / rel_lean).is_file() or not _exact_file_exists(src_dir, rel_lean):
            return None
        try:
            raw = read_untrusted_file_nofollow(
                src_dir / rel_lean, root_dir=src_dir, max_bytes=MAX_MANIFEST_BYTES, budget=budget
            )
        except _UntrustedFileError:
            return None
        imports = extract_all_imports(Source(rel_lean.as_posix(), raw), budget=budget)
        pinned = tuple(dep for dep in imports if self._locate_package(dep) is not None)
        self._memo.put(module, pinned)
        return pinned


def resolve_mathlib_spec(
    version: str, specs: Mapping[str, PinnedMathlibSpec] = MATHLIB_SPECS
) -> tuple[str, PinnedMathlibSpec]:
    """Resolves a Lean version string to its normalized key and ``PinnedMathlibSpec``."""
    norm = normalize_toolchain_version(version)
    spec = specs.get(norm)
    if spec is None:
        raise ValueError(f"unsupported mathlib_version: {version!r}")
    return norm, spec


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
    verifier: _GitVerifier,
) -> tuple[list[Path], set[str], list[tuple[str, Path, Path]]]:
    packages_root = resolved_root / _PACKAGES_SUBDIR
    if packages_root.is_symlink():
        raise _MathlibError("mathlib_unavailable")
    libraries: list[Path] = []
    roots: set[str] = set()
    pkg_dirs: list[tuple[str, Path, Path]] = []
    for pkg_name, pkg_rev in manifest_packages:
        folded = folded_module_name(pkg_name)
        roots.add(folded)
        pkg_checkout = packages_root / pkg_name
        pkg_lib = pkg_checkout / _BUILD_SUBDIR
        if pkg_checkout.is_symlink() or pkg_lib.is_symlink():
            raise _MathlibError("mathlib_unavailable")
        pkg_dirs.append((folded, pkg_checkout, pkg_lib))
        if not pkg_lib.is_dir():
            continue
        _require_local_dir(packages_root)
        if not _require_local_dir(pkg_checkout).is_relative_to(packages_root) or (
            not _require_local_dir(pkg_lib).is_relative_to(pkg_checkout)
        ):
            raise _MathlibError("mathlib_unavailable")
        verifier.verify_checkout(pkg_checkout, pkg_rev)
        libraries.append(pkg_lib)
    return libraries, roots, pkg_dirs


def load_mathlib(
    root: Path,
    lean_version: str,
    *,
    budget: Budget,
    runner: _HostCommandRunner = _DEFAULT_HOST_RUNNER,
    specs: Mapping[str, PinnedMathlibSpec] = MATHLIB_SPECS,
) -> MathlibInstallation:
    """Validates a pinned local Mathlib checkout and its populated Lake packages."""
    budget.check()
    try:
        _norm, spec = resolve_mathlib_spec(lean_version, specs)
    except ValueError as err:
        raise _MathlibError("mathlib_unavailable") from err
    if len(spec.revision) != _REV_LEN or any(c not in _HEX_CHARS for c in spec.revision):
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
    verifier = _GitVerifier(git_bin=git_bin, runner=runner, budget=budget)
    verifier.verify_checkout(resolved, spec.revision)
    manifest_packages = _parse_lake_manifest(resolved, budget)
    mathlib_lib = _require_local_dir(resolved / _BUILD_SUBDIR)
    _require_local_dir(mathlib_lib / "Mathlib")
    pkg_libs, pkg_roots, pkg_dirs = _load_package_libraries(resolved, manifest_packages, verifier)
    return MathlibInstallation(
        root=resolved,
        libraries=(mathlib_lib, *pkg_libs),
        reserved_roots=spec.reserved_roots | pkg_roots,
        package_dirs=(("mathlib", resolved, mathlib_lib), *pkg_dirs),
    )


def _has_missing_transitive_olean(
    roots: tuple[str, ...], mathlib: MathlibInstallation, budget: Budget
) -> bool:
    visited: set[str] = set()
    queue: deque[str] = deque(roots)
    while queue:
        mod = queue.popleft()
        if mod in visited:
            continue
        visited.add(mod)
        budget.charge(1)
        if mathlib.has_source_without_olean(mod):
            return True
        deps = mathlib.direct_pinned_imports(mod, budget=budget)
        if deps is not None:
            queue.extend(dep for dep in deps if dep not in visited)
    return False


def extract_all_imports(source: Source, *, budget: Budget) -> tuple[str, ...]:
    """Extracts unique ordered module names imported in one Lean 4.36 source header."""
    try:
        return extract_imports(source, budget=budget)
    except HeaderError:
        return ()


def extract_mathlib_imports(sources: tuple[Source, ...], *, budget: Budget) -> tuple[str, ...]:
    """Extracts unique ordered ``Mathlib`` / ``Mathlib.*`` imports from Lean 4.36 headers."""
    found: dict[str, None] = {}
    for src in sources:
        found.update(
            dict.fromkeys(
                mod
                for mod in extract_all_imports(src, budget=budget)
                if mod == "Mathlib" or mod.startswith("Mathlib.")
            )
        )
    return tuple(found)


def check_mathlib_availability(
    sources: tuple[Source, ...], mathlib: MathlibInstallation | None, *, budget: Budget
) -> Incomplete | None:
    """Returns ``Incomplete('mathlib_unavailable')`` when imported Mathlib modules are absent."""
    imported = extract_mathlib_imports(sources, budget=budget)
    if not imported:
        return None
    if mathlib is None or _has_missing_transitive_olean(imported, mathlib, budget):
        return Incomplete("mathlib_unavailable")
    return None


def missing_cached_mathlib_in_reason(reason: str, mathlib: MathlibInstallation | None) -> bool:
    """Verifies against disk whether a checker import error reflects an uncached library module."""
    if mathlib is None or not reason.startswith("failed to import trusted modules:"):
        return False
    return any(
        mathlib.has_source_without_olean(match.group(1) or match.group(2))
        for match in _MISSING_MOD_RE.finditer(reason)
    )
