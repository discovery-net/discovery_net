"""Public Lean 4 ``ArtifactChecker`` adapter and configuration.

Composes ``_bundle``, ``_runner``, ``_toolchain``, ``_workspace``, ``_closure``,
and ``_pipeline`` behind the ``checking.backends.ArtifactChecker`` contract.
"""

import math
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Final, Self

from ..budget import Budget
from ..checking.backends import Bundle, CheckRequest, CompileResult, ReplayResult
from ..models import Incomplete, Rejected
from ._bundle import BundleError, DecodedBundle, decode_bundle
from ._closure import _ClosureBuilder, _ClosureError, _ClosurePolicy, stage_bundle_module
from ._pipeline import (
    _ExecutionContext,
    _RunLimits,
    _ValidatedRequest,
    compile_sources,
    finalize_compile,
    finalize_replay,
    run_kernel_checker,
    validate_request,
)
from ._runner import _UNAVAILABLE_RUNNER, _BoundedSubprocessRunner, _ProcessRunner
from ._toolchain import (
    _ToolchainError,
    _ToolchainInfo,
    _ToolchainManager,
    _ToolchainSpec,
    compute_policy_fingerprint,
    load_checker_source,
    normalize_toolchain_version,
)
from ._workspace import _StagedClosure, _Workspace, set_tree_readonly

_MIN_REC_DEPTH: Final[int] = 64


@dataclass(frozen=True, slots=True)
class LeanCheckerConfig:
    """Configuration for ``LeanArtifactChecker``.

    Captures both semantic verification policy (which contributes to
    ``policy_fingerprint``) and machine-local execution limits (which do not).
    ``allow_unsandboxed`` defaults to ``False`` so callers fail closed until an
    OS sandbox runner is installed or unsandboxed local execution is explicitly
    opted into.

    Attributes:
        lean_binary: Path or executable name of the ``lean`` binary.
        allow_unsandboxed: Opt-in flag allowing bounded unsandboxed subprocess
            execution when no OS sandbox runner is installed.
        timeout_seconds: Per-subprocess wall-clock cap in seconds.
        max_output_bytes: Maximum combined stdout+stderr bytes read from a
            single subprocess before terminating its process group.
        max_olean_bytes: Maximum allowed size in bytes of a single ``.olean``
            or sidecar file.
        max_bundle_bytes: Maximum allowed total serialized ``Bundle`` size in
            bytes.
        max_heartbeats: Lean compiler heartbeat limit applied per module.
        max_rec_depth: Lean compiler recursion depth limit applied per module.
    """

    lean_binary: str = "lean"
    allow_unsandboxed: bool = False
    timeout_seconds: float = 60.0
    max_output_bytes: int = 4 * 1024 * 1024
    max_olean_bytes: int = 64 * 1024 * 1024
    max_bundle_bytes: int = 128 * 1024 * 1024
    max_heartbeats: int = 200_000_000
    max_rec_depth: int = 1024

    def __post_init__(self) -> None:
        if not self.lean_binary.strip() or "\x00" in self.lean_binary:
            raise ValueError("lean_binary must be a non-blank path without NUL bytes")
        if (
            isinstance(self.timeout_seconds, bool)
            or not math.isfinite(self.timeout_seconds)
            or self.timeout_seconds <= 0.0
        ):
            raise ValueError("timeout_seconds must be a finite positive number")
        object.__setattr__(self, "timeout_seconds", float(self.timeout_seconds))
        for name, value in (
            ("max_output_bytes", self.max_output_bytes),
            ("max_olean_bytes", self.max_olean_bytes),
            ("max_bundle_bytes", self.max_bundle_bytes),
            ("max_heartbeats", self.max_heartbeats),
        ):
            if isinstance(value, bool) or value <= 0:
                raise ValueError(f"{name} must be a positive int")
        if isinstance(self.max_rec_depth, bool) or self.max_rec_depth < _MIN_REC_DEPTH:
            raise ValueError(f"max_rec_depth must be an int >= {_MIN_REC_DEPTH}")
        if self.max_olean_bytes > self.max_bundle_bytes:
            raise ValueError("max_olean_bytes must be <= max_bundle_bytes")


_DEFAULT_CONFIG: Final[LeanCheckerConfig] = LeanCheckerConfig()


def _verify_bundle_metadata(
    decoded: DecodedBundle,
    validated: _ValidatedRequest,
    request: CheckRequest,
    policy_fingerprint_hex: str,
) -> Rejected | None:
    manifest = decoded.manifest
    if manifest.policy_fingerprint_hex != policy_fingerprint_hex:
        return Rejected("policy_mismatch")
    if (
        manifest.role != validated.role
        or manifest.declaration != validated.declaration
        or manifest.has_target != validated.has_target
        or manifest.toolchain != request.artifact.toolchain
        or manifest.entrypoint_module != validated.entrypoint_module
        or manifest.self_order != validated.self_order
    ):
        return Rejected("bundle_metadata_mismatch")
    req_deps = tuple(
        sorted({b.checked.instance.hex() for b in request.inputs if b.role == "dependency"})
    )
    req_assumps = tuple(
        sorted({b.checked.instance.hex() for b in request.inputs if b.role == "assumption"})
    )
    if manifest.dep_instances != req_deps or manifest.assumption_instances != req_assumps:
        return Rejected("bundle_metadata_mismatch")
    return None


def _stage_decoded_self(decoded: DecodedBundle, ws: _Workspace) -> tuple[tuple[str, Path], ...]:
    self_oleans = [
        (mod, stage_bundle_module(decoded, mod, ws.ro_self, use_sealed=False))
        for mod in decoded.manifest.self_order
    ]
    set_tree_readonly(ws.ro_self)
    return tuple(self_oleans)


class LeanArtifactChecker:
    """``ArtifactChecker`` backed by Lean 4 compilation and kernel replay.

    Constructs without spawning subprocesses; Lean toolchain discovery and
    kernel-checker compilation happen lazily inside budgeted calls. Use as a
    context manager or call ``close()`` to clean up cached checker build
    artifacts deterministically.
    """

    __slots__ = (
        "_closed",
        "_limits",
        "_policy_fingerprint",
        "_runner",
        "_toolchain",
        "_workspace_base",
    )

    def __init__(
        self,
        config: LeanCheckerConfig = _DEFAULT_CONFIG,
        *,
        _runner: _ProcessRunner | None = None,
        _workspace_base: Path | None = None,
        _toolchain_info: _ToolchainInfo | None = None,
    ) -> None:
        self._workspace_base = _workspace_base
        self._limits = _RunLimits(
            timeout_seconds=config.timeout_seconds,
            max_output_bytes=config.max_output_bytes,
            max_olean_bytes=config.max_olean_bytes,
            max_bundle_bytes=config.max_bundle_bytes,
            max_heartbeats=config.max_heartbeats,
            max_rec_depth=config.max_rec_depth,
        )
        self._runner: _ProcessRunner = (
            _runner
            if _runner is not None
            else (_BoundedSubprocessRunner() if config.allow_unsandboxed else _UNAVAILABLE_RUNNER)
        )
        checker_source = load_checker_source()
        self._policy_fingerprint = compute_policy_fingerprint(
            max_heartbeats=config.max_heartbeats,
            max_rec_depth=config.max_rec_depth,
            checker_source=checker_source,
            runner_policy_tag=self._runner.policy_tag,
        )
        self._toolchain = _ToolchainManager(
            _ToolchainSpec(
                lean_binary=config.lean_binary,
                timeout_seconds=config.timeout_seconds,
                max_output_bytes=config.max_output_bytes,
                checker_source=checker_source,
                workspace_base=_workspace_base,
            ),
            preconfigured=_toolchain_info,
        )
        self._closed = False

    @property
    def policy_fingerprint(self) -> bytes:
        """Returns the static 32-byte digest of semantic checker policy."""
        return self._policy_fingerprint

    def close(self) -> None:
        """Releases any temporary checker build directory owned by this checker."""
        self._closed = True
        self._toolchain.close()

    def __enter__(self) -> Self:
        if self._closed:
            raise RuntimeError("LeanArtifactChecker is closed")
        return self

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_val: BaseException | None,
        _exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def _begin_call(
        self, request: CheckRequest, budget: Budget
    ) -> _ValidatedRequest | Rejected | Incomplete:
        if self._closed:
            raise RuntimeError("LeanArtifactChecker is closed")
        budget.check()
        budget.charge(1)
        validated = validate_request(request)
        if isinstance(validated, Rejected):
            return validated
        if self._runner is _UNAVAILABLE_RUNNER:
            return Incomplete("sandbox_unavailable")
        return validated

    def _ensure_toolchain(
        self, artifact_toolchain: str, budget: Budget
    ) -> _ToolchainInfo | Incomplete:
        try:
            toolchain = self._toolchain.ensure(budget)
        except _ToolchainError as err:
            return Incomplete(err.cause)
        if normalize_toolchain_version(artifact_toolchain) != toolchain.version:
            return Incomplete("toolchain_mismatch")
        return toolchain

    def _stage_closure(
        self, ctx: _ExecutionContext, budget: Budget
    ) -> _StagedClosure | Rejected | Incomplete:
        policy = _ClosurePolicy(
            policy_fingerprint=self._policy_fingerprint,
            expected_toolchain=ctx.request.artifact.toolchain,
            max_bundle_bytes=self._limits.max_bundle_bytes,
            max_olean_bytes=self._limits.max_olean_bytes,
        )
        try:
            return _ClosureBuilder(policy, ctx.ws, budget).build(
                ctx.request, ctx.validated.self_order
            )
        except _ClosureError as err:
            return err.outcome

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CompileResult:
        """Compiles sources from scratch, validates outputs, and independently kernel-checks."""
        validated = self._begin_call(request, budget)
        if isinstance(validated, Rejected | Incomplete):
            return validated
        toolchain = self._ensure_toolchain(request.artifact.toolchain, budget)
        if isinstance(toolchain, Incomplete):
            return toolchain
        with _Workspace(self._workspace_base) as ws:
            ctx = _ExecutionContext(
                request, validated, toolchain, ws, self._limits, self._policy_fingerprint
            )
            closure = self._stage_closure(ctx, budget)
            if isinstance(closure, Rejected | Incomplete):
                return closure
            compiled = compile_sources(ctx, self._runner, budget)
            if isinstance(compiled, Rejected | Incomplete):
                return compiled
            checked = run_kernel_checker(ctx, closure, compiled.self_oleans, self._runner, budget)
            if isinstance(checked, Rejected | Incomplete):
                return checked
            return finalize_compile(ctx, closure, compiled, checked[0], budget)

    def replay(self, request: CheckRequest, bundle: Bundle, *, budget: Budget) -> ReplayResult:
        """Independently kernel-checks a stored bundle with zero compilation."""
        validated = self._begin_call(request, budget)
        if isinstance(validated, Rejected | Incomplete):
            return validated
        try:
            decoded = decode_bundle(
                bundle,
                max_bundle_bytes=self._limits.max_bundle_bytes,
                max_olean_bytes=self._limits.max_olean_bytes,
                budget=budget,
            )
        except BundleError as err:
            return (
                Incomplete(err.cause)
                if err.cause in {"bundle_size_limit", "olean_size_limit"}
                else Rejected("corrupt_bundle")
            )
        meta_err = _verify_bundle_metadata(
            decoded, validated, request, self._policy_fingerprint.hex()
        )
        if meta_err is not None:
            return meta_err
        toolchain = self._ensure_toolchain(request.artifact.toolchain, budget)
        if isinstance(toolchain, Incomplete):
            return toolchain
        with _Workspace(self._workspace_base) as ws:
            ctx = _ExecutionContext(
                request, validated, toolchain, ws, self._limits, self._policy_fingerprint
            )
            closure = self._stage_closure(ctx, budget)
            if isinstance(closure, Rejected | Incomplete):
                return closure
            self_oleans = _stage_decoded_self(decoded, ws)
            checked = run_kernel_checker(ctx, closure, self_oleans, self._runner, budget)
            if isinstance(checked, Rejected | Incomplete):
                return checked
            return finalize_replay(ctx, decoded, checked[0], bundle, budget)
