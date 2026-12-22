"""Public Lean 4 ``ArtifactChecker`` adapter.

Composes ``_config``, ``_bundle``, ``_runner``, ``_toolchain``, ``_workspace``,
``_protocol``, ``_closure``, ``_pipeline``, and ``_kernel`` behind the
``checking.backends.ArtifactChecker`` contract.
"""

import logging
from pathlib import Path
from types import TracebackType
from typing import Final, Self

from ..budget import Budget
from ..checking.backends import Bundle, CheckRequest, CompileResult, ReplayResult
from ..models import Incomplete, Rejected
from ._bundle import DecodedBundle, decode_bundle
from ._closure import _ClosureBuilder, _ClosureError, _ClosurePolicy, _StagedClosure
from ._config import _DEFAULT_CONFIG, LeanCheckerConfig
from ._diagnostics import sanitize_log_detail
from ._kernel import probe_dep_mathlib_availability, run_kernel_checker
from ._mathlib import check_mathlib_availability
from ._paths import BundleError, has_reserved_root
from ._pipeline import (
    _ExecutionContext,
    compile_sources,
    finalize_compile,
    finalize_replay,
    stage_decoded_self,
)
from ._request import _ValidatedRequest, validate_request, verify_bundle_metadata
from ._runner import _ProcessRunner, _ProcessTimedOut
from ._sandbox import select_default_runner
from ._toolchain import (
    _ToolchainError,
    _ToolchainInfo,
    _ToolchainManager,
    compute_policy_fingerprint,
    load_checker_source,
    normalize_toolchain_version,
)
from ._workspace import _Workspace

_LOGGER: Final[logging.Logger] = logging.getLogger(__name__)


def _warn_diagnostic(cause: str, detail: str) -> None:
    _LOGGER.warning("Lean checker %s: %s", cause, sanitize_log_detail(detail))


def _warn_toolchain_error(err: _ToolchainError) -> Incomplete:
    if err.cause in {"toolchain_unavailable", "mathlib_unavailable"}:
        _warn_diagnostic(err.cause, err.detail or err.cause)
    return Incomplete(err.cause)


def _warn_if_mathlib_unavailable(outcome: Rejected | Incomplete | None, detail: str) -> None:
    if outcome == Incomplete("mathlib_unavailable"):
        _warn_diagnostic("mathlib_unavailable", detail)


def _check_mathlib_preflight(
    validated: _ValidatedRequest,
    toolchain: _ToolchainInfo,
    request: CheckRequest,
    budget: Budget,
) -> Rejected | Incomplete | None:
    if any(has_reserved_root(mod, toolchain.reserved_roots) for mod in validated.self_order):
        return Rejected("reserved_module_shadow")
    outcome = check_mathlib_availability(
        request.compilation_order, toolchain.mathlib, budget=budget
    )
    detail = (
        "artifact imports Mathlib but mathlib_root is not configured"
        if toolchain.mathlib is None
        else f"artifact imports uncached Mathlib module(s) under {toolchain.mathlib.root}"
    )
    _warn_if_mathlib_unavailable(outcome, detail)
    return outcome


class LeanArtifactChecker:
    """``ArtifactChecker`` backed by Lean 4 compilation and kernel replay.

    Constructs without spawning subprocesses; Lean toolchain discovery and
    kernel-checker compilation happen lazily inside budgeted calls (or upfront
    via ``warm_up`` under a dedicated startup budget). Use as a context manager
    or call ``close()`` to remove the private workspace. An optional native
    build cache survives closing the checker.
    """

    __slots__ = (
        "_closed",
        "_config",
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
        self._config = config
        self._workspace_base = _workspace_base
        self._runner: _ProcessRunner = (
            _runner
            if _runner is not None
            else select_default_runner(config, workspace_base=_workspace_base)
        )
        checker_source = load_checker_source()
        self._policy_fingerprint = compute_policy_fingerprint(
            config,
            checker_source=checker_source,
            runner_policy_tag=self._runner.policy_tag,
        )
        self._toolchain = _ToolchainManager(
            config,
            checker_source=checker_source,
            workspace_base=_workspace_base,
            preconfigured=_toolchain_info,
        )
        self._closed = False

    @property
    def policy_fingerprint(self) -> bytes:
        """Returns the static 32-byte digest of semantic checker policy."""
        return self._policy_fingerprint

    def _probe_runner(self, budget: Budget) -> Incomplete | None:
        probe_err = self._runner.probe(budget=budget)
        if probe_err is None:
            return None
        if isinstance(probe_err, _ProcessTimedOut):
            return Incomplete("timeout")
        _warn_diagnostic("sandbox_unavailable", probe_err.detail)
        return Incomplete("sandbox_unavailable")

    def warm_up(self, *, budget: Budget) -> Incomplete | None:
        """Discovers the local Lean toolchain and builds the kernel checker once eagerly.

        Intended for callers running per-candidate checks under tight
        ``attempt_limits`` so one-time checker compilation runs under a startup
        budget instead of starving inside candidate checks. Idempotent once
        built.

        Returns:
            ``None`` when ready, or an ``Incomplete`` outcome if the runner or
            local toolchain is unavailable or fails to build.
        """
        if self._closed:
            raise RuntimeError("LeanArtifactChecker is closed")
        budget.check()
        budget.charge(1)
        probe_failed = self._probe_runner(budget)
        if probe_failed is not None:
            return probe_failed
        try:
            self._toolchain.ensure(budget)
        except _ToolchainError as err:
            return _warn_toolchain_error(err)
        return None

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
        validated = validate_request(request, budget=budget)
        if isinstance(validated, Rejected):
            return validated
        probe_failed = self._probe_runner(budget)
        if probe_failed is not None:
            return probe_failed
        return validated

    def _ensure_toolchain(
        self, artifact_toolchain: str, budget: Budget
    ) -> _ToolchainInfo | Incomplete:
        try:
            toolchain = self._toolchain.ensure(budget)
        except _ToolchainError as err:
            return _warn_toolchain_error(err)
        if normalize_toolchain_version(artifact_toolchain) != toolchain.lean.version:
            return Incomplete("toolchain_mismatch")
        return toolchain

    def _stage_closure(
        self, ctx: _ExecutionContext, budget: Budget
    ) -> _StagedClosure | Rejected | Incomplete:
        policy = _ClosurePolicy(
            policy_fingerprint=self._policy_fingerprint,
            expected_toolchain=ctx.request.artifact.toolchain,
            max_bundle_bytes=self._config.max_bundle_bytes,
            max_olean_bytes=self._config.max_olean_bytes,
            reserved_roots=ctx.toolchain.reserved_roots,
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
        preflight = _check_mathlib_preflight(validated, toolchain, request, budget)
        if preflight is not None:
            return preflight
        with _Workspace(self._workspace_base) as ws:
            ctx = _ExecutionContext(
                request, validated, toolchain, ws, self._config, self._policy_fingerprint
            )
            closure = self._stage_closure(ctx, budget)
            if isinstance(closure, Rejected | Incomplete):
                return closure
            compiled = compile_sources(ctx, self._runner, budget)
            if (
                compiled == Rejected("compile_failed")
                and closure.dep_oleans
                and toolchain.mathlib is not None
            ):
                probed = probe_dep_mathlib_availability(ctx, closure, self._runner, budget)
                _warn_if_mathlib_unavailable(
                    probed, f"dependency requires uncached Mathlib under {toolchain.mathlib.root}"
                )
                return probed or compiled
            if isinstance(compiled, Rejected | Incomplete):
                return compiled
            checked = run_kernel_checker(ctx, closure, compiled.self_oleans, self._runner, budget)
            if isinstance(checked, Rejected | Incomplete):
                _warn_if_mathlib_unavailable(
                    checked, "kernel checker could not load cached Mathlib module(s)"
                )
                return checked
            return finalize_compile(ctx, closure, compiled, checked[0], budget)

    def _decode_for_replay(
        self, bundle: Bundle, budget: Budget
    ) -> DecodedBundle | Rejected | Incomplete:
        try:
            return decode_bundle(
                bundle,
                max_bundle_bytes=self._config.max_bundle_bytes,
                max_olean_bytes=self._config.max_olean_bytes,
                budget=budget,
            )
        except BundleError as err:
            if err.cause in {"bundle_size_limit", "olean_size_limit"}:
                return Incomplete(err.cause)
            return Rejected("corrupt_bundle")

    def replay(self, request: CheckRequest, bundle: Bundle, *, budget: Budget) -> ReplayResult:
        """Independently kernel-checks a stored bundle with zero compilation.

        Verifies bundle integrity, metadata, bindings, sealed outputs, and
        kernel soundness; source provenance comes from ``CheckSession``'s
        ``CheckKey``.
        """
        validated = self._begin_call(request, budget)
        if isinstance(validated, Rejected | Incomplete):
            return validated
        decoded = self._decode_for_replay(bundle, budget)
        if isinstance(decoded, Rejected | Incomplete):
            return decoded
        meta_err = verify_bundle_metadata(
            decoded, validated, request, self._policy_fingerprint.hex()
        )
        if meta_err is not None:
            return meta_err
        toolchain = self._ensure_toolchain(request.artifact.toolchain, budget)
        if isinstance(toolchain, Incomplete):
            return toolchain
        preflight = _check_mathlib_preflight(validated, toolchain, request, budget)
        if preflight is not None:
            return preflight
        with _Workspace(self._workspace_base) as ws:
            ctx = _ExecutionContext(
                request, validated, toolchain, ws, self._config, self._policy_fingerprint
            )
            closure = self._stage_closure(ctx, budget)
            if isinstance(closure, Rejected | Incomplete):
                return closure
            self_oleans = stage_decoded_self(decoded, ws)
            checked = run_kernel_checker(ctx, closure, self_oleans, self._runner, budget)
            if isinstance(checked, Rejected | Incomplete):
                _warn_if_mathlib_unavailable(
                    checked, "kernel checker could not load cached Mathlib module(s) during replay"
                )
                return checked
            return finalize_replay(ctx, decoded, checked[0], bundle, budget)
