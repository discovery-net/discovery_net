"""Request validation, compilation, kernel replay execution, and result assembly.

Encapsulates the stateless execution steps orchestrated by
``LeanArtifactChecker``: validating ``CheckRequest`` shapes, compiling Lean
sources in topological order with strict ``O_NOFOLLOW`` output collection,
invoking the trusted kernel checker, and encoding or re-verifying bundles.
"""

import json
import os
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Final, assert_never

from ..budget import Budget
from ..checking.backends import Bundle, CheckedBundle, CheckRequest, CompileResult, ReplayResult
from ..models import (
    Artifact,
    Axiom,
    Checked,
    Claim,
    Definition,
    Incomplete,
    Proof,
    Refutation,
    Rejected,
    Source,
)
from ._bundle import (
    ArtifactRole,
    BundleEncodeRequest,
    BundleError,
    BundleFileInput,
    BundleFileKind,
    DecodedBundle,
    ProofMode,
    compute_instance_digest,
    encode_bundle,
    folded_module_name,
    is_valid_utf8,
    module_to_rel_path,
    path_to_module,
    type_digest_prefix,
)
from ._runner import (
    _ProcessExited,
    _ProcessMemoryExceeded,
    _ProcessOutcome,
    _ProcessOutputExceeded,
    _ProcessRunner,
    _ProcessSandboxUnavailable,
    _ProcessSpawnError,
    _ProcessSpec,
    _ProcessTimedOut,
    build_clean_env,
)
from ._toolchain import _ToolchainInfo
from ._workspace import (
    _CheckerAccepted,
    _CheckerIO,
    _CheckerRequestSpec,
    _StagedClosure,
    _UntrustedFileError,
    _Workspace,
    build_checker_request,
    parse_checker_response,
    read_untrusted_file_nofollow,
    set_tree_readonly,
    stream_type_repr_digest,
    write_new_file,
)

_SIDECAR_KINDS: Final[tuple[tuple[BundleFileKind, str], ...]] = (
    ("self_server", ".olean.server"),
    ("self_private", ".olean.private"),
)


@dataclass(frozen=True, slots=True)
class _RunLimits:
    timeout_seconds: float
    max_output_bytes: int
    max_olean_bytes: int
    max_bundle_bytes: int
    max_heartbeats: int
    max_rec_depth: int


@dataclass(frozen=True, slots=True)
class _ValidatedRequest:
    role: ArtifactRole
    mode: ProofMode | None
    declaration: str | None
    has_target: bool
    entrypoint_module: str
    self_order: tuple[str, ...]
    ordered_sources: tuple[tuple[str, Source], ...]


@dataclass(frozen=True, slots=True)
class _CompileArtifactState:
    self_oleans: tuple[tuple[str, Path], ...]
    bundle_files: list[BundleFileInput]
    remaining_bytes: int


@dataclass(frozen=True, slots=True)
class _ExecutionContext:
    request: CheckRequest
    validated: _ValidatedRequest
    toolchain: _ToolchainInfo
    ws: _Workspace
    limits: _RunLimits
    policy_fingerprint: bytes


def _is_clean_text(text: str) -> bool:
    return bool(text.strip()) and "\x00" not in text and is_valid_utf8(text)


def _extract_role_info(
    artifact: Artifact,
) -> tuple[ArtifactRole, ProofMode | None, str | None, bool]:
    match artifact:
        case Definition():
            return "definition", None, None, False
        case Claim(declaration=decl):
            return "claim", None, decl, False
        case Axiom(declaration=decl):
            return "axiom", None, decl, False
        case Proof(declaration=decl, target=target):
            mode: ProofMode = "proves" if target is not None else "standalone"
            return "proof", mode, decl, target is not None
        case Refutation(declaration=decl):
            return "refutation", "refutes", decl, True
        case _:
            assert_never(artifact)


def _validate_ordered_sources(
    sources: tuple[Source, ...],
) -> tuple[tuple[tuple[str, Source], ...], tuple[str, ...]] | Rejected:
    ordered: list[tuple[str, Source]] = []
    seen_folded: set[str] = set()
    for src in sources:
        try:
            mod = path_to_module(src.path)
        except BundleError as err:
            return Rejected(err.cause)
        folded = folded_module_name(mod)
        if folded in seen_folded:
            return Rejected("module_collision")
        seen_folded.add(folded)
        ordered.append((mod, src))
    return tuple(ordered), tuple(mod for mod, _ in ordered)


def validate_request(request: CheckRequest) -> _ValidatedRequest | Rejected:
    """Validates artifact shape, source paths, entrypoint, and ``compilation_order``."""
    artifact = request.artifact
    if not _is_clean_text(artifact.toolchain) or not artifact.sources:
        return Rejected("invalid_artifact")
    if len(request.compilation_order) != len(artifact.sources) or Counter(
        request.compilation_order
    ) != Counter(artifact.sources):
        return Rejected("invalid_artifact")
    role, mode, declaration, has_target = _extract_role_info(artifact)
    if declaration is not None and not _is_clean_text(declaration):
        return Rejected("invalid_artifact")
    try:
        entrypoint_mod = path_to_module(artifact.entrypoint)
    except BundleError as err:
        return Rejected(err.cause)
    parsed = _validate_ordered_sources(request.compilation_order)
    if isinstance(parsed, Rejected):
        return parsed
    ordered, self_order = parsed
    if entrypoint_mod not in self_order:
        return Rejected("invalid_artifact")
    return _ValidatedRequest(
        role, mode, declaration, has_target, entrypoint_mod, self_order, ordered
    )


def map_process_outcome(
    outcome: _ProcessOutcome, *, non_zero: Rejected | Incomplete
) -> Rejected | Incomplete | None:
    """Maps a ``_ProcessOutcome`` to ``None`` on success or a typed failure outcome."""
    match outcome:
        case _ProcessExited(returncode=0):
            return None
        case _ProcessExited():
            return non_zero
        case _ProcessTimedOut():
            return Incomplete("timeout")
        case _ProcessOutputExceeded():
            return Incomplete("output_limit")
        case _ProcessMemoryExceeded():
            return Incomplete("memory_limit")
        case _ProcessSandboxUnavailable():
            return Incomplete("sandbox_unavailable")
        case _ProcessSpawnError():
            return Incomplete("spawn_error")
        case _:
            assert_never(outcome)


def prepare_checker_io(validated: _ValidatedRequest, ws: _Workspace) -> _CheckerIO:
    """Prepares checker response, type_repr, and optional sealed output paths."""
    sealed_out: Path | None = None
    verified_dirs: tuple[Path, ...] = ()
    if validated.role in {"claim", "axiom"}:
        sealed_out = ws.sealed_staging / module_to_rel_path(validated.entrypoint_module, ".olean")
        sealed_out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        verified_dirs = (ws.ro_deps, ws.ro_self)
    return _CheckerIO(
        response_path=ws.checker_work / "response.json",
        type_repr_path=ws.checker_work / "type_repr.txt",
        sealed_out_path=sealed_out,
        verified_olean_dirs=verified_dirs,
    )


def _collect_sidecars(
    mod: str, out_olean: Path, ctx: _ExecutionContext, rem: int, budget: Budget
) -> tuple[list[BundleFileInput], int] | Rejected | Incomplete:
    out_srv = out_olean.with_name(out_olean.name + ".server")
    out_prv = out_olean.with_name(out_olean.name + ".private")
    has_srv = out_srv.exists() or out_srv.is_symlink()
    has_prv = out_prv.exists() or out_prv.is_symlink()
    if has_srv != has_prv:
        return Rejected("invalid_module")
    if not has_srv:
        return [], rem
    items: list[BundleFileInput] = []
    for (kind, suffix), src_path in zip(_SIDECAR_KINDS, (out_srv, out_prv), strict=True):
        try:
            data = read_untrusted_file_nofollow(
                src_path,
                root_dir=ctx.ws.out,
                max_bytes=min(ctx.limits.max_olean_bytes, rem),
                budget=budget,
            )
        except _UntrustedFileError as err:
            return Incomplete(err.cause) if err.is_limit else Rejected(err.cause)
        write_new_file(ctx.ws.ro_self / module_to_rel_path(mod, suffix), data)
        items.append(BundleFileInput(kind, mod, data))
        rem -= len(data)
    return items, rem


def _collect_compiled_module(
    mod: str, ctx: _ExecutionContext, rem: int, budget: Budget
) -> tuple[list[BundleFileInput], Path, int] | Rejected | Incomplete:
    out_olean = ctx.ws.out / module_to_rel_path(mod, ".olean")
    try:
        olean_bytes = read_untrusted_file_nofollow(
            out_olean,
            root_dir=ctx.ws.out,
            max_bytes=min(ctx.limits.max_olean_bytes, rem),
            require_olean_magic=True,
            budget=budget,
        )
    except _UntrustedFileError as err:
        return Incomplete(err.cause) if err.is_limit else Rejected(err.cause)
    dest_olean = ctx.ws.ro_self / module_to_rel_path(mod, ".olean")
    write_new_file(dest_olean, olean_bytes)
    collected = [BundleFileInput("self_olean", mod, olean_bytes)]
    sidecars = _collect_sidecars(mod, out_olean, ctx, rem - len(olean_bytes), budget)
    if isinstance(sidecars, Rejected | Incomplete):
        return sidecars
    extra_items, rem_after = sidecars
    collected.extend(extra_items)
    return collected, dest_olean, rem_after


def _compile_one_source(
    mod: str, src: Source, ctx: _ExecutionContext, runner: _ProcessRunner, budget: Budget
) -> Rejected | Incomplete | None:
    out_olean = ctx.ws.out / module_to_rel_path(mod, ".olean")
    out_olean.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    cli_hb = max(1, ctx.limits.max_heartbeats // 1000)
    args = (
        ctx.toolchain.lean_exe,
        "--threads=1",
        f"--root={ctx.ws.ro_src}",
        "-D",
        "autoImplicit=false",
        "-D",
        "relaxedAutoImplicit=false",
        "-D",
        f"maxHeartbeats={cli_hb}",
        "-D",
        f"maxRecDepth={ctx.limits.max_rec_depth}",
        "-o",
        str(out_olean),
        str(ctx.ws.ro_src / src.path),
    )
    env = build_clean_env(
        lean_path=os.pathsep.join(
            (str(ctx.toolchain.libdir), str(ctx.ws.ro_deps), str(ctx.ws.out))
        ),
        home_dir=ctx.ws.home,
        tmp_dir=ctx.ws.tmp,
    )
    spec = _ProcessSpec(
        args, ctx.ws.ro_src, env, ctx.limits.timeout_seconds, ctx.limits.max_output_bytes
    )
    return map_process_outcome(runner.run(spec, budget=budget), non_zero=Rejected("compile_failed"))


def compile_sources(
    ctx: _ExecutionContext, runner: _ProcessRunner, budget: Budget
) -> _CompileArtifactState | Rejected | Incomplete:
    """Stages read-only sources, compiles each module in order, and collects ``.olean`` files."""
    for _mod, src in ctx.validated.ordered_sources:
        write_new_file(ctx.ws.ro_src / src.path, src.content)
    set_tree_readonly(ctx.ws.ro_src)
    self_oleans: list[tuple[str, Path]] = []
    bundle_files: list[BundleFileInput] = []
    rem = ctx.limits.max_bundle_bytes
    for mod, src in ctx.validated.ordered_sources:
        failed = _compile_one_source(mod, src, ctx, runner, budget)
        if failed is not None:
            return failed
        collected = _collect_compiled_module(mod, ctx, rem, budget)
        if isinstance(collected, Rejected | Incomplete):
            return collected
        mod_files, dest_olean, rem = collected
        bundle_files.extend(mod_files)
        self_oleans.append((mod, dest_olean))
    set_tree_readonly(ctx.ws.ro_self)
    return _CompileArtifactState(tuple(self_oleans), bundle_files, rem)


def _checker_spec(tc: _ToolchainInfo, req_path: Path, ctx: _ExecutionContext) -> _ProcessSpec:
    args = (
        (str(tc.checker_executable), str(req_path))
        if tc.checker_executable is not None
        else (tc.lean_exe, "--threads=1", "--run", str(tc.checker_runner), str(req_path))
    )
    env = build_clean_env(
        lean_path=os.pathsep.join((str(tc.libdir), str(tc.checker_dir))),
        home_dir=ctx.ws.home,
        tmp_dir=ctx.ws.tmp,
        shared_lib_dir=tc.libdir,
    )
    return _ProcessSpec(
        args, tc.checker_dir, env, ctx.limits.timeout_seconds, ctx.limits.max_output_bytes
    )


def run_kernel_checker(
    ctx: _ExecutionContext,
    closure: _StagedClosure,
    self_oleans: tuple[tuple[str, Path], ...],
    runner: _ProcessRunner,
    budget: Budget,
) -> tuple[_CheckerIO, _CheckerAccepted] | Rejected | Incomplete:
    """Invokes the trusted Lean kernel checker and strictly parses its response."""
    checker_io = prepare_checker_io(ctx.validated, ctx.ws)
    req_spec = _CheckerRequestSpec(
        role=ctx.validated.role,
        mode=ctx.validated.mode,
        sysroot=ctx.toolchain.sysroot,
        closure=closure,
        self_oleans=self_oleans,
        entrypoint_module=ctx.validated.entrypoint_module,
        declaration=ctx.validated.declaration,
        io=checker_io,
        max_heartbeats=ctx.limits.max_heartbeats,
        max_rec_depth=ctx.limits.max_rec_depth,
    )
    req_path = ctx.ws.checker_work / "request.json"
    write_new_file(req_path, json.dumps(build_checker_request(req_spec)).encode("utf-8"))
    failed = map_process_outcome(
        runner.run(_checker_spec(ctx.toolchain, req_path, ctx), budget=budget),
        non_zero=Incomplete("checker_crashed"),
    )
    if failed is not None:
        return failed
    parsed = parse_checker_response(
        checker_io.response_path, root_dir=ctx.ws.checker_work, budget=budget
    )
    return parsed if isinstance(parsed, Rejected | Incomplete) else (checker_io, parsed)


def _read_checked_type(
    ctx: _ExecutionContext, checker_io: _CheckerIO, budget: Budget
) -> bytes | Incomplete:
    try:
        return stream_type_repr_digest(
            checker_io.type_repr_path,
            root_dir=ctx.ws.checker_work,
            prefix=type_digest_prefix(ctx.validated.role, ctx.validated.mode),
            budget=budget,
        )
    except _UntrustedFileError as err:
        return Incomplete(err.cause if err.is_limit else "malformed_checker_response")


def _read_sealed_bytes(
    ctx: _ExecutionContext, path: Path, max_bytes: int, budget: Budget
) -> bytes | Incomplete:
    try:
        return read_untrusted_file_nofollow(
            path,
            root_dir=ctx.ws.sealed_staging,
            max_bytes=max_bytes,
            require_olean_magic=True,
            budget=budget,
        )
    except _UntrustedFileError as err:
        return Incomplete(err.cause if err.is_limit else "malformed_checker_response")


def finalize_compile(
    ctx: _ExecutionContext,
    closure: _StagedClosure,
    compiled: _CompileArtifactState,
    checker_io: _CheckerIO,
    budget: Budget,
) -> CompileResult:
    """Reads sealed statement output (if any), hashes ``type_repr``, and encodes the bundle."""
    files = list(compiled.bundle_files)
    if checker_io.sealed_out_path is not None:
        max_b = min(ctx.limits.max_olean_bytes, compiled.remaining_bytes)
        sealed = _read_sealed_bytes(ctx, checker_io.sealed_out_path, max_b, budget)
        if isinstance(sealed, Incomplete):
            return sealed
        files.append(BundleFileInput("sealed_olean", ctx.validated.entrypoint_module, sealed))
    checked_type = _read_checked_type(ctx, checker_io, budget)
    if isinstance(checked_type, Incomplete):
        return checked_type
    enc_req = BundleEncodeRequest(
        ctx.policy_fingerprint.hex(),
        ctx.validated.role,
        ctx.validated.declaration,
        ctx.validated.has_target,
        ctx.request.artifact.toolchain,
        ctx.validated.entrypoint_module,
        ctx.validated.self_order,
        closure.dep_instances,
        closure.assumption_instances,
        tuple(files),
        ctx.limits.max_bundle_bytes,
        ctx.limits.max_olean_bytes,
    )
    try:
        bundle = encode_bundle(enc_req, budget=budget)
    except BundleError as err:
        return Incomplete(err.cause) if err.cause.endswith("_limit") else Rejected(err.cause)
    instance = compute_instance_digest(ctx.policy_fingerprint, bundle, budget=budget)
    return CheckedBundle(Checked(instance=instance, checked_type=checked_type), bundle)


def finalize_replay(
    ctx: _ExecutionContext,
    decoded: DecodedBundle,
    checker_io: _CheckerIO,
    bundle: Bundle,
    budget: Budget,
) -> ReplayResult:
    """Verifies freshly sealed bytes (for statements) and computes canonical replay digests."""
    if checker_io.sealed_out_path is not None:
        sealed_entry = decoded.sealed_entry()
        if sealed_entry is None:
            return Rejected("corrupt_bundle")
        fresh = _read_sealed_bytes(
            ctx, checker_io.sealed_out_path, ctx.limits.max_olean_bytes, budget
        )
        if isinstance(fresh, Incomplete):
            return fresh
        if memoryview(fresh) != decoded.payload_view(sealed_entry):
            return Rejected("sealed_mismatch")
    checked_type = _read_checked_type(ctx, checker_io, budget)
    if isinstance(checked_type, Incomplete):
        return checked_type
    instance = compute_instance_digest(ctx.policy_fingerprint, bundle, budget=budget)
    return Checked(instance=instance, checked_type=checked_type)
