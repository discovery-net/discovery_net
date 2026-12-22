"""Trusted Lean kernel-checker invocation, response translation, and dep probing.

Builds command requests for ``_discovery_verify.lean``, executes the checker
under the configured ``_ProcessRunner`` with least-privilege mounts, translates
structured checker rejections into ``Rejected`` or unspoofable partial-cache
``Incomplete('mathlib_unavailable')`` outcomes, and provides an unspoofable
``verify_context`` fallback probe for upstream dependency bundles when
compilation fails.
"""

import json
import os
from pathlib import Path
from typing import Literal, assert_never

from ..budget import Budget, BudgetExceeded
from ..models import Incomplete, Rejected
from ._closure import _StagedClosure
from ._mathlib import MathlibInstallation, missing_cached_mathlib_in_reason
from ._paths import module_to_rel_path
from ._pipeline import _ExecutionContext, _resource_limits
from ._protocol import (
    _CheckerAccepted,
    _CheckerCommand,
    _CheckerIO,
    _CheckerRejected,
    _ContextRequest,
    _ProofRequest,
    _ProofTargetPayload,
    _StatementRequest,
    build_checker_request,
    parse_checker_response,
)
from ._runner import (
    _ProcessRunner,
    _ProcessSpec,
    _SandboxMountSpec,
    build_clean_env,
    map_process_outcome,
)
from ._toolchain import _InterpretedChecker, _NativeChecker, _ToolchainInfo
from ._workspace import make_private_dir, write_new_file


def _build_statement_command(
    io: _CheckerIO,
    ctx: _ExecutionContext,
    closure: _StagedClosure,
    self_oleans: tuple[tuple[str, Path], ...],
) -> _StatementRequest:
    val = ctx.validated
    sealed_out = ctx.ws.sealed_staging / module_to_rel_path(val.entrypoint_module, ".olean")
    make_private_dir(sealed_out.parent)
    stmt_kind: Literal["claim", "axiom"] = "axiom" if val.role == "axiom" else "claim"
    assert val.declaration is not None
    return _StatementRequest(
        io=io,
        dep_oleans=closure.dep_oleans,
        self_oleans=self_oleans,
        entrypoint_module=val.entrypoint_module,
        declaration=val.declaration,
        statement_kind=stmt_kind,
        sealed_out_path=sealed_out,
        verified_olean_dirs=(ctx.ws.ro_deps, ctx.ws.ro_self),
        allowed_assumptions=closure.allowed_assumptions,
    )


def _build_command(
    ctx: _ExecutionContext, closure: _StagedClosure, self_oleans: tuple[tuple[str, Path], ...]
) -> _CheckerCommand:
    io = _CheckerIO(
        sysroot=ctx.toolchain.lean.sysroot,
        response_path=ctx.ws.checker_work / "response.json",
        type_repr_path=ctx.ws.checker_work / "type_repr.txt",
        max_heartbeats=ctx.config.max_heartbeats,
        max_rec_depth=ctx.config.max_rec_depth,
        mathlib=ctx.toolchain.mathlib is not None,
    )
    val = ctx.validated
    if val.role == "definition":
        return _ContextRequest(io, closure.dep_oleans, self_oleans, closure.allowed_assumptions)
    if val.role in {"claim", "axiom"}:
        return _build_statement_command(io, ctx, closure, self_oleans)
    assert val.declaration is not None and val.mode is not None
    target_payload = (
        _ProofTargetPayload(
            closure.target.dep_oleans, closure.target.self_oleans, closure.target.declaration
        )
        if closure.target is not None
        else None
    )
    return _ProofRequest(
        io=io,
        dep_oleans=closure.dep_oleans,
        self_oleans=self_oleans,
        entrypoint_module=val.entrypoint_module,
        declaration=val.declaration,
        mode=val.mode,
        allowed_assumptions=closure.allowed_assumptions,
        target=target_payload,
    )


def _checker_args(tc: _ToolchainInfo, req_path: Path) -> tuple[str, ...]:
    """Selects the executable and arguments for the prepared checker."""
    match tc.checker:
        case _NativeChecker(executable):
            return (str(executable), str(req_path))
        case _InterpretedChecker(runner):
            return (tc.lean.lean_exe, "--threads=1", "--run", str(runner), str(req_path))
        case _ as unreachable:
            assert_never(unreachable)


def _checker_spec(
    tc: _ToolchainInfo, req_path: Path, ctx: _ExecutionContext, *, is_statement: bool
) -> _ProcessSpec:
    args = _checker_args(tc, req_path)
    lean_entries = (str(tc.lean.libdir), str(tc.checker_dir), *(str(p) for p in tc.library_paths))
    env = build_clean_env(
        lean_path=os.pathsep.join(lean_entries),
        home_dir=ctx.ws.home,
        tmp_dir=ctx.ws.tmp,
        shared_lib_dir=tc.lean.libdir,
    )
    rw_paths = (
        (ctx.ws.checker_work, ctx.ws.sealed_staging) if is_statement else (ctx.ws.checker_work,)
    )
    mounts = _SandboxMountSpec(
        exec_path=Path(args[0]),
        ro_paths=(
            tc.lean.sysroot,
            tc.lean.libdir,
            tc.checker_dir,
            *tc.library_paths,
            ctx.ws.ro_deps,
            ctx.ws.ro_self,
            ctx.ws.target_deps,
            ctx.ws.target_self,
        ),
        rw_paths=rw_paths,
        tmpfs_paths=(ctx.ws.home, ctx.ws.tmp),
    )
    return _ProcessSpec(args, tc.checker_dir, env, _resource_limits(ctx.config), mounts)


def _translate_checker_response(
    parsed: _CheckerAccepted | _CheckerRejected | Incomplete,
    mathlib: MathlibInstallation | None,
) -> _CheckerAccepted | Rejected | Incomplete:
    match parsed:
        case _CheckerAccepted():
            return parsed
        case Incomplete():
            return parsed
        case _CheckerRejected(code="invalid_module", reason=reason) if (
            missing_cached_mathlib_in_reason(reason, mathlib)
        ):
            return Incomplete("mathlib_unavailable")
        case _CheckerRejected(code=code):
            return Rejected(code)
        case _:
            assert_never(parsed)


def _run_checker_command(
    ctx: _ExecutionContext,
    command: _CheckerCommand,
    req_path: Path,
    runner: _ProcessRunner,
    budget: Budget,
) -> _CheckerAccepted | Rejected | Incomplete:
    write_new_file(req_path, json.dumps(build_checker_request(command)).encode("utf-8"))
    spec = _checker_spec(
        ctx.toolchain, req_path, ctx, is_statement=isinstance(command, _StatementRequest)
    )
    failed = map_process_outcome(
        runner.run(spec, budget=budget),
        non_zero=Incomplete("checker_crashed"),
    )
    if failed is not None:
        return failed
    parsed = parse_checker_response(
        command.io.response_path, root_dir=ctx.ws.checker_work, budget=budget
    )
    return _translate_checker_response(parsed, ctx.toolchain.mathlib)


def run_kernel_checker(
    ctx: _ExecutionContext,
    closure: _StagedClosure,
    self_oleans: tuple[tuple[str, Path], ...],
    runner: _ProcessRunner,
    budget: Budget,
) -> tuple[_CheckerCommand, _CheckerAccepted] | Rejected | Incomplete:
    """Invokes the trusted Lean kernel checker and strictly translates its response."""
    command = _build_command(ctx, closure, self_oleans)
    result = _run_checker_command(
        ctx, command, ctx.ws.checker_work / "request.json", runner, budget
    )
    return result if isinstance(result, Rejected | Incomplete) else (command, result)


def probe_dep_mathlib_availability(
    ctx: _ExecutionContext,
    closure: _StagedClosure,
    runner: _ProcessRunner,
    budget: Budget,
) -> Incomplete | None:
    """Probes ``closure.dep_oleans`` via ``verify_context`` after ``compile_failed``.

    Executes zero user code and inspects zero untrusted compiler stderr: if the
    trusted kernel checker fails to import a pinned Mathlib or Lake package
    ``.olean`` that is absent locally, returns ``Incomplete('mathlib_unavailable')``;
    otherwise returns ``None`` so the caller preserves ``Rejected('compile_failed')``.
    """
    if budget.seconds_remaining <= 0.0:
        return None
    io = _CheckerIO(
        sysroot=ctx.toolchain.lean.sysroot,
        response_path=ctx.ws.checker_work / "dep_probe_response.json",
        type_repr_path=ctx.ws.checker_work / "dep_probe_type.txt",
        max_heartbeats=ctx.config.max_heartbeats,
        max_rec_depth=ctx.config.max_rec_depth,
        mathlib=True,
    )
    command = _ContextRequest(io, closure.dep_oleans, (), closure.allowed_assumptions)
    try:
        result = _run_checker_command(
            ctx, command, ctx.ws.checker_work / "dep_probe_request.json", runner, budget
        )
    except BudgetExceeded:
        return None
    return result if result == Incomplete("mathlib_unavailable") else None
