"""Static checker policy fingerprinting and lazy Lean 4 toolchain/checker management.

Computes ``policy_fingerprint`` purely from static semantic parameters (zero
subprocesses), discovers local Lean 4 toolchain paths lazily under a ``Budget``,
builds ``_discovery_verify.lean`` once into an owned read-only ``0o700``
directory (native binary via ``leanc`` with ``lean --run`` fallback), and cleans
it up deterministically via ``close()`` or ``weakref.finalize``.
"""

import hashlib
import os
import re
import shutil
import struct
import tempfile
import threading
import weakref
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol, assert_never

from ..budget import Budget
from ._bundle import BUNDLE_MAGIC
from ._runner import (
    _BoundedSubprocessRunner,
    _ProcessExited,
    _ProcessMemoryExceeded,
    _ProcessOutcome,
    _ProcessOutputExceeded,
    _ProcessSandboxUnavailable,
    _ProcessSpawnError,
    _ProcessSpec,
    _ProcessTimedOut,
    build_clean_env,
)
from ._workspace import set_tree_readonly, set_tree_writable, write_new_file

_SEMANTIC_FLAGS: Final[tuple[str, ...]] = (
    "--threads=1",
    "-D",
    "autoImplicit=false",
    "-D",
    "relaxedAutoImplicit=false",
)
_STANDARD_AXIOMS: Final[tuple[str, ...]] = (
    "Classical.choice",
    "Quot.sound",
    "propext",
)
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
_LEAN_VERSION_RE: Final = re.compile(r"version\s+(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)")
_QUERY_TIMEOUT_SECONDS: Final[float] = 15.0
_MIN_BUILD_TIMEOUT_SECONDS: Final[float] = 60.0
_MIN_BUILD_OUTPUT_BYTES: Final[int] = 4 * 1024 * 1024


class _ToolchainError(Exception):
    """Raised when local Lean toolchain discovery or checker compilation fails."""

    __slots__ = ("cause",)

    def __init__(self, cause: str) -> None:
        self.cause = cause
        super().__init__(cause)


@dataclass(frozen=True, slots=True)
class _ToolchainSpec:
    """Immutable parameters for lazy Lean toolchain discovery and checker build."""

    lean_binary: str
    timeout_seconds: float
    max_output_bytes: int
    checker_source: bytes
    workspace_base: Path | None


@dataclass(frozen=True, slots=True)
class _ToolchainInfo:
    """Resolved local Lean 4 installation and compiled kernel checker artifacts."""

    version: str
    sysroot: Path
    libdir: Path
    lean_exe: str
    checker_dir: Path
    checker_runner: Path
    checker_executable: Path | None


def load_checker_source() -> bytes:
    """Reads the bundled ``_discovery_verify.lean`` source bytes from the package tree."""
    path = Path(__file__).resolve().parents[2] / "verification" / "_discovery_verify.lean"
    return path.read_bytes()


class _Hasher(Protocol):
    def update(self, _data: bytes) -> None: ...


@dataclass(frozen=True, slots=True)
class _DiscoveredLean:
    version: str
    sysroot: Path
    libdir: Path
    lean_exe: str


def _hash_bytes(hasher: _Hasher, data: bytes) -> None:
    hasher.update(struct.pack("!Q", len(data)))
    hasher.update(data)


def _hash_strings(hasher: _Hasher, items: tuple[str, ...]) -> None:
    hasher.update(struct.pack("!I", len(items)))
    for item in items:
        _hash_bytes(hasher, item.encode("utf-8"))


def compute_policy_fingerprint(
    *,
    max_heartbeats: int,
    max_rec_depth: int,
    checker_source: bytes,
    runner_policy_tag: bytes,
) -> bytes:
    """Computes the static 32-byte digest of semantic checker policy (zero subprocesses)."""
    hasher = hashlib.sha256(b"dn-lean-policy-v1\x00")
    _hash_bytes(hasher, BUNDLE_MAGIC)
    _hash_bytes(hasher, checker_source)
    _hash_strings(hasher, _SEMANTIC_FLAGS)
    hasher.update(struct.pack("!QQ", max_heartbeats, max_rec_depth))
    _hash_strings(hasher, _STANDARD_AXIOMS)
    _hash_strings(hasher, _FORBIDDEN_EXTENSIONS)
    _hash_bytes(hasher, runner_policy_tag)
    return hasher.digest()


def normalize_toolchain_version(toolchain: str) -> str:
    """Normalizes toolchain pins like ``leanprover/lean4:v4.36.0`` to ``4.36.0``."""
    value = toolchain.strip()
    if ":" in value:
        _, _, value = value.rpartition(":")
    if value.startswith("v"):
        value = value[1:]
    return value


def _cleanup_owned_dir(path: Path) -> None:
    set_tree_writable(path)
    shutil.rmtree(path, ignore_errors=True)


def _outcome_stdout(outcome: _ProcessOutcome, *, fail_cause: str) -> bytes:
    match outcome:
        case _ProcessExited(returncode=0, stdout=stdout):
            return stdout
        case _ProcessExited():
            raise _ToolchainError(fail_cause)
        case _ProcessTimedOut():
            raise _ToolchainError("timeout")
        case _ProcessOutputExceeded():
            raise _ToolchainError("output_limit")
        case _ProcessMemoryExceeded():
            raise _ToolchainError("memory_limit")
        case _ProcessSandboxUnavailable():
            raise _ToolchainError("sandbox_unavailable")
        case _ProcessSpawnError():
            raise _ToolchainError("toolchain_unavailable")
        case _:
            assert_never(outcome)


class _ToolchainManager:
    """Thread-safe lazy Lean 4 toolchain discoverer and single-build checker cache."""

    __slots__ = ("__weakref__", "_closed", "_finalizer", "_info", "_lock", "_runner", "_spec")

    def __init__(
        self,
        spec: _ToolchainSpec,
        *,
        preconfigured: _ToolchainInfo | None = None,
    ) -> None:
        self._spec = spec
        self._runner = _BoundedSubprocessRunner()
        self._lock = threading.Lock()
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
            info = self._discover_and_build(budget)
            self._info = info
            return info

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
        env = build_clean_env(
            lean_path="",
            home_dir=cwd,
            tmp_dir=cwd,
            path_env=os.environ.get("PATH", "/usr/bin:/bin"),
        )
        spec = _ProcessSpec(
            args=(self._spec.lean_binary, flag),
            cwd=cwd,
            env=env,
            timeout_seconds=min(self._spec.timeout_seconds, _QUERY_TIMEOUT_SECONDS),
            max_output_bytes=max(self._spec.max_output_bytes, _MIN_BUILD_OUTPUT_BYTES),
        )
        out = _outcome_stdout(
            self._runner.run(spec, budget=budget),
            fail_cause="toolchain_unavailable",
        )
        return out.decode("utf-8", errors="replace").strip()

    def _run_build_step(
        self, args: tuple[str, ...], cwd: Path, env: dict[str, str], budget: Budget
    ) -> None:
        spec = _ProcessSpec(
            args=args,
            cwd=cwd,
            env=env,
            timeout_seconds=max(self._spec.timeout_seconds, _MIN_BUILD_TIMEOUT_SECONDS),
            max_output_bytes=max(self._spec.max_output_bytes, _MIN_BUILD_OUTPUT_BYTES),
        )
        _outcome_stdout(self._runner.run(spec, budget=budget), fail_cause="checker_build_failed")

    def _try_native_build(
        self, checker_dir: Path, lean: _DiscoveredLean, budget: Budget
    ) -> Path | None:
        leanc_path = lean.sysroot / "bin" / "leanc"
        if not leanc_path.is_file():
            return None
        native_src = checker_dir / "DiscoveryVerify" / "NativeMain.lean"
        native_code = (
            self._spec.checker_source
            + b"\ndef main (args : List String) : IO Unit := DiscoveryVerify.runChecker args\n"
        )
        write_new_file(native_src, native_code)
        c_file = checker_dir / "Checker.c"
        exe_path = checker_dir / "discovery_verify_checker"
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
        except _ToolchainError:
            return None
        return exe_path if exe_path.is_file() else None

    def _compile_checker_in_dir(
        self, checker_dir: Path, lean: _DiscoveredLean, budget: Budget
    ) -> tuple[Path, Path | None]:
        for sub in ("home", "tmp"):
            sub_dir = checker_dir / sub
            sub_dir.mkdir(mode=0o700)
            os.chmod(sub_dir, 0o700)
        checker_src = checker_dir / _CHECKER_MODULE_PATH
        checker_runner = checker_dir / "RunChecker.lean"
        write_new_file(checker_src, self._spec.checker_source)
        write_new_file(checker_runner, _CHECKER_RUNNER_SOURCE)
        exe = self._try_native_build(checker_dir, lean, budget)
        if exe is None:
            env = build_clean_env(
                lean_path=str(lean.libdir),
                home_dir=checker_dir / "home",
                tmp_dir=checker_dir / "tmp",
            )
            olean = checker_src.with_suffix(".olean")
            self._run_build_step(
                (lean.lean_exe, f"--root={checker_dir}", "-o", str(olean), str(checker_src)),
                checker_dir,
                env,
                budget,
            )
        return checker_runner, exe

    def _build_checker_dir(
        self, lean: _DiscoveredLean, budget: Budget
    ) -> tuple[Path, Path, Path | None]:
        raw = tempfile.mkdtemp(
            prefix="dn_v2_checker_",
            dir=str(self._spec.workspace_base) if self._spec.workspace_base is not None else None,
        )
        checker_dir = Path(raw).resolve()
        os.chmod(checker_dir, 0o700)
        try:
            checker_runner, exe = self._compile_checker_in_dir(checker_dir, lean, budget)
        except BaseException:
            _cleanup_owned_dir(checker_dir)
            raise
        set_tree_readonly(checker_dir, preserve_executable=True)
        self._finalizer = weakref.finalize(self, _cleanup_owned_dir, checker_dir)
        return checker_dir, checker_runner, exe

    def _discover_and_build(self, budget: Budget) -> _ToolchainInfo:
        query_cwd = self._spec.workspace_base or Path(tempfile.gettempdir())
        version_out = self._query_lean("--version", query_cwd, budget)
        match = _LEAN_VERSION_RE.search(version_out)
        if match is None:
            raise _ToolchainError("toolchain_unavailable")
        sysroot = Path(self._query_lean("--print-prefix", query_cwd, budget)).resolve()
        libdir = Path(self._query_lean("--print-libdir", query_cwd, budget)).resolve()
        direct_lean = sysroot / "bin" / "lean"
        lean_exe = str(direct_lean) if direct_lean.is_file() else self._spec.lean_binary
        lean = _DiscoveredLean(match.group(1), sysroot, libdir, lean_exe)
        checker_dir, checker_runner, exe = self._build_checker_dir(lean, budget)
        return _ToolchainInfo(
            version=lean.version,
            sysroot=lean.sysroot,
            libdir=lean.libdir,
            lean_exe=lean.lean_exe,
            checker_dir=checker_dir,
            checker_runner=checker_runner,
            checker_executable=exe,
        )
