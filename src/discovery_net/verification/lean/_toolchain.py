"""Static checker policy fingerprinting and lazy Lean 4 toolchain/checker management.

Computes ``policy_fingerprint`` purely from static semantic parameters (zero
subprocesses), discovers local Lean 4 toolchain paths lazily under a ``Budget``
(caching negative ``toolchain_unavailable`` failures), builds
``_discovery_verify.lean`` once into an owned read-only ``0o700`` directory
(native binary via ``leanc`` with ``lean --run`` fallback), and cleans it up
deterministically via ``close()`` or ``weakref.finalize``.
"""

import contextlib
import hashlib
import os
import re
import struct
import threading
import weakref
from collections.abc import Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Final, Protocol

from ..budget import Budget
from ..models import Incomplete
from ._checker_cache import (
    CheckerBuildMode,
    CheckerCacheKeyInput,
    compute_checker_cache_key,
    load_cached_checker,
    prepare_checker_cache_root,
    write_checker_manifest,
)
from ._config import LeanCheckerConfig
from ._elan import build_discovery_env
from ._exec import _DEFAULT_HOST_RUNNER
from ._mathlib import MathlibInstallation, _MathlibError, load_mathlib
from ._mathlib_specs import MATHLIB_SPECS, PinnedMathlibSpec, resolve_mathlib_spec
from ._paths import BUNDLE_MAGIC
from ._paths import normalize_toolchain_version as normalize_toolchain_version
from ._runner import (
    _HostCommandRunner,
    _HostCommandSpec,
    _ProcessExited,
    _ProcessOutcome,
    _ProcessSpawnError,
    _ProcessTimedOut,
    build_clean_env,
    map_process_outcome,
)
from ._workspace import (
    cleanup_owned_dir,
    make_private_dir,
    make_private_tempdir,
    set_tree_readonly,
    write_new_file,
)

_SEMANTIC_FLAGS: Final[tuple[str, ...]] = (
    "--threads=1",
    "-D",
    "autoImplicit=false",
    "-D",
    "relaxedAutoImplicit=false",
)
_STANDARD_AXIOMS: Final[tuple[str, ...]] = ("Classical.choice", "Quot.sound", "propext")
_FORBIDDEN_EXTENSIONS: Final[tuple[str, ...]] = (
    "Lean.Compiler.CSimp.ext",
    "Lean.Compiler.implementedByAttr",
    "Lean.builtinInitAttr",
    "Lean.externAttr",
    "Lean.regularInitAttr",
)
_CHECKER_MODULE_PATH: Final[str] = "DiscoveryVerify/Checker.lean"
_CHECKER_RUNNER_SOURCE: Final[bytes] = (
    b"import DiscoveryVerify.Checker\n\n"
    b"def main (args : List String) : IO Unit :=\n"
    b"  DiscoveryVerify.runChecker args\n"
)
_NATIVE_MAIN_SUFFIX: Final[bytes] = (
    b"\ndef main (args : List String) : IO Unit := DiscoveryVerify.runChecker args\n"
)
_LEAN_VERSION_RE: Final = re.compile(r"version\s+(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)")
_QUERY_TIMEOUT_SECONDS: Final[float] = 15.0
_MIN_BUILD_TIMEOUT_SECONDS: Final[float] = 60.0
_MIN_BUILD_OUTPUT_BYTES: Final[int] = 4 * 1024 * 1024


class _ToolchainError(Exception):
    """Raised when local Lean toolchain discovery or checker compilation fails."""

    __slots__ = ("cause", "detail")

    def __init__(self, cause: str, *, detail: str = "") -> None:
        self.cause = cause
        self.detail = detail
        super().__init__(cause)


@dataclass(frozen=True, slots=True)
class _DiscoveredLean:
    """Resolved paths and semantic version of a local Lean 4 installation."""

    version: str
    sysroot: Path
    libdir: Path
    lean_exe: str


@dataclass(frozen=True, slots=True)
class _ToolchainInfo:
    """Resolved local Lean 4 installation paired with its compiled kernel checker."""

    lean: _DiscoveredLean
    checker_dir: Path
    checker_runner: Path
    checker_executable: Path | None
    mathlib: MathlibInstallation | None = None

    @property
    def library_paths(self) -> tuple[Path, ...]:
        return () if self.mathlib is None else self.mathlib.libraries

    @property
    def reserved_roots(self) -> frozenset[str]:
        return frozenset() if self.mathlib is None else self.mathlib.reserved_roots


def load_checker_source() -> bytes:
    """Reads the bundled ``_discovery_verify.lean`` source bytes via package resources."""
    pkg = __package__ or "discovery_net.verification.lean"
    return resources.files(pkg).joinpath("_discovery_verify.lean").read_bytes()


class _Hasher(Protocol):
    def update(self, _data: bytes) -> None: ...


def _hash_bytes(hasher: _Hasher, data: bytes) -> None:
    hasher.update(struct.pack("!Q", len(data)))
    hasher.update(data)


def _hash_strings(hasher: _Hasher, items: tuple[str, ...]) -> None:
    hasher.update(struct.pack("!I", len(items)))
    for item in items:
        _hash_bytes(hasher, item.encode("utf-8"))


def compute_policy_fingerprint(
    config: LeanCheckerConfig,
    *,
    checker_source: bytes,
    runner_policy_tag: bytes,
    mathlib_specs: Mapping[str, PinnedMathlibSpec] = MATHLIB_SPECS,
) -> bytes:
    """Computes the static 32-byte digest of semantic checker policy (zero subprocesses)."""
    hasher = hashlib.sha256(b"dn-lean-policy-v1\x00")
    _hash_bytes(hasher, BUNDLE_MAGIC)
    _hash_bytes(hasher, checker_source)
    _hash_strings(hasher, _SEMANTIC_FLAGS)
    hasher.update(struct.pack("!QQ", config.max_heartbeats, config.max_rec_depth))
    _hash_strings(hasher, _STANDARD_AXIOMS)
    _hash_strings(hasher, _FORBIDDEN_EXTENSIONS)
    _hash_bytes(hasher, runner_policy_tag)
    if config.mathlib_root is None:
        hasher.update(b"\x00")
    else:
        norm_ver, spec = resolve_mathlib_spec(config.mathlib_version, mathlib_specs)
        hasher.update(b"\x01")
        _hash_bytes(hasher, norm_ver.encode("utf-8"))
        _hash_bytes(hasher, spec.revision.encode("utf-8"))
        _hash_strings(hasher, tuple(sorted(spec.reserved_roots)))
    return hasher.digest()


def _is_noexec_mount(path: Path) -> bool:
    """Returns whether ``path`` resides on a filesystem mounted with ``ST_NOEXEC``."""
    st_noexec: int = getattr(os, "ST_NOEXEC", 0)
    if not st_noexec:
        return False
    try:
        return bool(os.statvfs(path).f_flag & st_noexec)
    except OSError:
        return False


def _outcome_detail(outcome: _ProcessOutcome, label: str) -> str:
    prefix = f"{label}: " if label else ""
    if isinstance(outcome, _ProcessSpawnError):
        return f"{prefix}{outcome.detail}"
    if isinstance(outcome, _ProcessExited):
        stderr = outcome.stderr.decode("utf-8", errors="replace").strip()
        suffix = f" ({stderr[:160]})" if stderr else ""
        return f"{prefix}exited with code {outcome.returncode}{suffix}"
    return f"{prefix}{type(outcome).__name__}"


def _outcome_stdout(outcome: _ProcessOutcome, *, fail_cause: str, label: str = "") -> bytes:
    failed = map_process_outcome(
        outcome,
        non_zero=Incomplete(fail_cause),
        spawn_error_cause="toolchain_unavailable",
    )
    if failed is not None:
        raise _ToolchainError(failed.cause, detail=_outcome_detail(outcome, label))
    assert isinstance(outcome, _ProcessExited)
    return outcome.stdout


def _check_mathlib_version_match(lean_version: str, expected_version: str) -> None:
    if normalize_toolchain_version(lean_version) != normalize_toolchain_version(expected_version):
        detail = f"Lean {lean_version!r} does not match mathlib_version {expected_version!r}"
        raise _ToolchainError("mathlib_unavailable", detail=detail)


class _ToolchainManager:
    """Thread-safe lazy Lean 4 toolchain discoverer and single-build checker cache."""

    __slots__ = (
        "__weakref__",
        "_checker_source",
        "_closed",
        "_config",
        "_discovered",
        "_discovery_unavailable",
        "_finalizer",
        "_info",
        "_lock",
        "_mathlib_unavailable",
        "_runner",
        "_workspace_base",
    )

    def __init__(
        self,
        config: LeanCheckerConfig,
        *,
        checker_source: bytes,
        workspace_base: Path | None = None,
        preconfigured: _ToolchainInfo | None = None,
    ) -> None:
        self._config = config
        self._checker_source = checker_source
        self._workspace_base = workspace_base
        self._runner: _HostCommandRunner = _DEFAULT_HOST_RUNNER
        self._lock = threading.Lock()
        self._discovered: _DiscoveredLean | None = (
            preconfigured.lean if preconfigured is not None else None
        )
        self._discovery_unavailable = False
        self._mathlib_unavailable = False
        self._info: _ToolchainInfo | None = preconfigured
        self._finalizer: weakref.finalize[[Path], _ToolchainManager] | None = None
        self._closed = False

    def ensure(self, budget: Budget) -> _ToolchainInfo:
        """Returns cached toolchain info, discovering and building the checker once lazily."""
        with self._lock:
            if self._closed:
                raise RuntimeError("LeanArtifactChecker is closed")
            if self._info is not None:
                return self._info
            lean = self._ensure_discovered(budget)
            mathlib = self._ensure_mathlib(lean.version, budget)
            checker_dir, checker_runner, exe = self._build_checker_dir(lean, budget)
            info = _ToolchainInfo(
                lean=lean,
                checker_dir=checker_dir,
                checker_runner=checker_runner,
                checker_executable=exe,
                mathlib=mathlib,
            )
            self._info = info
            return info

    def _ensure_mathlib(self, lean_version: str, budget: Budget) -> MathlibInstallation | None:
        mathlib_root = self._config.mathlib_root
        if mathlib_root is None:
            return None
        _check_mathlib_version_match(lean_version, self._config.mathlib_version)
        if self._mathlib_unavailable:
            detail = f"pinned Mathlib checkout unavailable at {mathlib_root}"
            raise _ToolchainError("mathlib_unavailable", detail=detail)
        try:
            return load_mathlib(mathlib_root, lean_version, budget=budget, runner=self._runner)
        except _MathlibError as err:
            if err.cause == "mathlib_unavailable" and err.cacheable:
                self._mathlib_unavailable = True
            detail = f"pinned Mathlib validation failed at {mathlib_root}"
            raise _ToolchainError(err.cause, detail=detail) from err

    def close(self) -> None:
        """Idempotently removes any owned checker build directory and marks manager closed."""
        with self._lock:
            self._closed = True
            self._info = None
            finalizer = self._finalizer
            self._finalizer = None
        if finalizer is not None:
            finalizer()

    def _query_lean(self, flag: str, cwd: Path, budget: Budget) -> str:
        spec = _HostCommandSpec(
            args=(self._config.lean_binary, flag),
            cwd=cwd,
            env=build_discovery_env(cwd),
            timeout_seconds=min(self._config.timeout_seconds, _QUERY_TIMEOUT_SECONDS),
            max_output_bytes=max(self._config.max_output_bytes, _MIN_BUILD_OUTPUT_BYTES),
        )
        out = _outcome_stdout(
            self._runner.run(spec, budget=budget),
            fail_cause="toolchain_unavailable",
            label=f"{self._config.lean_binary} {flag}",
        )
        return out.decode("utf-8", errors="replace").strip()

    def _ensure_discovered(self, budget: Budget) -> _DiscoveredLean:
        if self._discovered is not None:
            return self._discovered
        if self._discovery_unavailable:
            detail = f"lean_binary={self._config.lean_binary!r} unavailable (cached)"
            raise _ToolchainError("toolchain_unavailable", detail=detail)
        query_cwd = make_private_tempdir("dn_v2_probe_", base_dir=self._workspace_base)
        try:
            version_out = self._query_lean("--version", query_cwd, budget)
            match = _LEAN_VERSION_RE.search(version_out)
            if match is None:
                detail = f"unrecognized --version output from {self._config.lean_binary!r}"
                raise _ToolchainError("toolchain_unavailable", detail=detail)
            sysroot = Path(self._query_lean("--print-prefix", query_cwd, budget)).resolve()
            libdir = Path(self._query_lean("--print-libdir", query_cwd, budget)).resolve()
        except _ToolchainError as err:
            if err.cause == "toolchain_unavailable":
                self._discovery_unavailable = True
            raise
        finally:
            cleanup_owned_dir(query_cwd)
        direct_lean = sysroot / "bin" / "lean"
        lean_exe = str(direct_lean) if direct_lean.is_file() else self._config.lean_binary
        self._discovered = _DiscoveredLean(match.group(1), sysroot, libdir, lean_exe)
        return self._discovered

    def _run_build_step(
        self, args: tuple[str, ...], cwd: Path, env: dict[str, str], budget: Budget
    ) -> None:
        spec = _HostCommandSpec(
            args=args,
            cwd=cwd,
            env=env,
            timeout_seconds=max(self._config.timeout_seconds, _MIN_BUILD_TIMEOUT_SECONDS),
            max_output_bytes=max(self._config.max_output_bytes, _MIN_BUILD_OUTPUT_BYTES),
        )
        _outcome_stdout(self._runner.run(spec, budget=budget), fail_cause="checker_build_failed")

    def _verify_native_executable(
        self, checker_dir: Path, exe_path: Path, lean: _DiscoveredLean, budget: Budget
    ) -> bool:
        if not exe_path.is_file() or not os.access(exe_path, os.X_OK):
            return False
        if _is_noexec_mount(checker_dir):
            return False
        env = build_clean_env(
            lean_path=str(lean.libdir),
            home_dir=checker_dir / "home",
            tmp_dir=checker_dir / "tmp",
            shared_lib_dir=lean.libdir,
        )
        spec = _HostCommandSpec(
            args=(str(exe_path),),
            cwd=checker_dir,
            env=env,
            timeout_seconds=min(self._config.timeout_seconds, _QUERY_TIMEOUT_SECONDS),
            max_output_bytes=max(self._config.max_output_bytes, _MIN_BUILD_OUTPUT_BYTES),
        )
        outcome = self._runner.run(spec, budget=budget)
        if isinstance(outcome, _ProcessTimedOut):
            raise _ToolchainError("timeout")
        return isinstance(outcome, _ProcessExited) and outcome.returncode == 0

    def _try_native_build(
        self, checker_dir: Path, lean: _DiscoveredLean, budget: Budget
    ) -> Path | None:
        leanc_path = lean.sysroot / "bin" / "leanc"
        if not leanc_path.is_file() or _is_noexec_mount(checker_dir):
            return None
        native_src = checker_dir / "DiscoveryVerify" / "NativeMain.lean"
        write_new_file(native_src, self._checker_source + _NATIVE_MAIN_SUFFIX)
        c_file, exe_path = checker_dir / "Checker.c", checker_dir / "discovery_verify_checker"
        env = build_clean_env(
            lean_path=str(lean.libdir),
            home_dir=checker_dir / "home",
            tmp_dir=checker_dir / "tmp",
            path_env=f"{lean.sysroot / 'bin'}:/usr/bin:/bin",
        )
        c_args = (lean.lean_exe, f"--root={checker_dir}", "-c", str(c_file), str(native_src))
        link_args = (
            str(leanc_path),
            "-O2",
            "-o",
            str(exe_path),
            str(c_file),
            f"-Wl,-rpath,{lean.libdir}",
            "-lleanshared",
        )
        try:
            self._run_build_step(c_args, checker_dir, env, budget)
            self._run_build_step(link_args, checker_dir, env, budget)
        except _ToolchainError as err:
            if err.cause == "timeout":
                raise
            return None
        if not self._verify_native_executable(checker_dir, exe_path, lean, budget):
            with contextlib.suppress(OSError):
                exe_path.unlink()
            return None
        return exe_path

    def _compile_checker_in_dir(
        self, checker_dir: Path, lean: _DiscoveredLean, budget: Budget
    ) -> tuple[Path, Path | None]:
        for sub in ("home", "tmp"):
            make_private_dir(checker_dir / sub)
        checker_src = checker_dir / _CHECKER_MODULE_PATH
        checker_runner = checker_dir / "RunChecker.lean"
        write_new_file(checker_src, self._checker_source)
        write_new_file(checker_runner, _CHECKER_RUNNER_SOURCE)
        exe = self._try_native_build(checker_dir, lean, budget)
        if exe is None:
            env = build_clean_env(
                lean_path=str(lean.libdir),
                home_dir=checker_dir / "home",
                tmp_dir=checker_dir / "tmp",
            )
            olean = checker_src.with_suffix(".olean")
            cmd = (lean.lean_exe, f"--root={checker_dir}", "-o", str(olean), str(checker_src))
            self._run_build_step(cmd, checker_dir, env, budget)
        return checker_runner, exe

    def _build_ephemeral_checker_dir(
        self, lean: _DiscoveredLean, budget: Budget
    ) -> tuple[Path, Path, Path | None]:
        checker_dir = make_private_tempdir("dn_v2_checker_", base_dir=self._workspace_base)
        try:
            checker_runner, exe = self._compile_checker_in_dir(checker_dir, lean, budget)
        except BaseException:
            cleanup_owned_dir(checker_dir)
            raise
        set_tree_readonly(checker_dir, preserve_executable=True)
        self._finalizer = weakref.finalize(self, cleanup_owned_dir, checker_dir)
        return checker_dir, checker_runner, exe

    def _compile_and_commit_cached_checker(
        self,
        cache_root: Path,
        entry_dir: Path,
        cache_key: str,
        lean: _DiscoveredLean,
        budget: Budget,
    ) -> tuple[Path, Path, Path | None]:
        staging = make_private_tempdir("dn_v2_checker_tmp_", base_dir=cache_root)
        try:
            checker_runner, exe = self._compile_checker_in_dir(staging, lean, budget)
        except BaseException:
            cleanup_owned_dir(staging)
            raise
        mode: CheckerBuildMode = "native" if exe is not None else "interpreted"
        manifest_ok = write_checker_manifest(staging, cache_key, mode=mode)
        set_tree_readonly(staging, preserve_executable=True)
        if not manifest_ok:
            self._finalizer = weakref.finalize(self, cleanup_owned_dir, staging)
            return staging, checker_runner, exe
        # macOS APFS requires owner write permission on a directory to rename it.
        os.chmod(staging, 0o700)
        try:
            os.rename(staging, entry_dir)
        except OSError:
            cleanup_owned_dir(staging)
            winner = load_cached_checker(entry_dir, cache_key, is_noexec_mount=_is_noexec_mount)
            if winner is not None:
                return winner.checker_dir, winner.checker_runner, winner.checker_executable
            return self._build_ephemeral_checker_dir(lean, budget)
        with contextlib.suppress(OSError):
            os.chmod(entry_dir, 0o555)
        committed_exe = entry_dir / exe.name if exe is not None else None
        return entry_dir, entry_dir / "RunChecker.lean", committed_exe

    def _build_checker_dir(
        self, lean: _DiscoveredLean, budget: Budget
    ) -> tuple[Path, Path, Path | None]:
        configured_cache = self._config.checker_cache_dir
        if configured_cache is None:
            return self._build_ephemeral_checker_dir(lean, budget)
        cache_root = prepare_checker_cache_root(configured_cache)
        if cache_root is None:
            return self._build_ephemeral_checker_dir(lean, budget)
        key_input = CheckerCacheKeyInput(
            lean.version,
            lean.sysroot,
            lean.libdir,
            lean.lean_exe,
            self._checker_source,
            _CHECKER_RUNNER_SOURCE,
            _NATIVE_MAIN_SUFFIX,
        )
        dirname, cache_key = compute_checker_cache_key(key_input)
        entry_dir = cache_root / dirname
        cached = load_cached_checker(entry_dir, cache_key, is_noexec_mount=_is_noexec_mount)
        if cached is not None:
            return cached.checker_dir, cached.checker_runner, cached.checker_executable
        if entry_dir.exists() or entry_dir.is_symlink():
            return self._build_ephemeral_checker_dir(lean, budget)
        return self._compile_and_commit_cached_checker(
            cache_root, entry_dir, cache_key, lean, budget
        )
