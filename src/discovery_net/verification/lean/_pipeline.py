"""Compilation, output harvesting, and result assembly for Lean checks.

Encapsulates source compilation with strict ``O_NOFOLLOW`` output collection,
zero-compile self staging, and bundle encoding or replay finalization (including
Lean 4.36 module sidecars).
"""

import os
from dataclasses import dataclass
from pathlib import Path

from ..budget import Budget
from ..checking.backends import Bundle, CheckedBundle, CheckRequest, CompileResult, ReplayResult
from ..models import Checked, Incomplete, Rejected, Source
from ._bundle import BundleFileInput, BundleMetadata, DecodedBundle, encode_bundle
from ._closure import _StagedClosure, stage_bundle_module
from ._config import LeanCheckerConfig
from ._paths import (
    SEALED_SIDECAR_SPECS,
    SELF_SIDECAR_SPECS,
    BundleError,
    BundleFileKind,
    compute_instance_digest,
    module_to_rel_path,
    type_digest_prefix,
)
from ._protocol import _CheckerCommand, _CheckerIO, _StatementRequest
from ._request import _ValidatedRequest
from ._runner import (
    _ProcessRunner,
    _ProcessSpec,
    _ResourceLimits,
    _SandboxMountSpec,
    build_clean_env,
    map_process_outcome,
)
from ._toolchain import _ToolchainInfo
from ._workspace import (
    _UntrustedFileError,
    _WorkspaceDirs,
    make_private_dir,
    read_untrusted_file_nofollow,
    set_tree_readonly,
    stream_type_repr_digest,
    write_new_file,
)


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
    ws: _WorkspaceDirs
    config: LeanCheckerConfig
    policy_fingerprint: bytes


def stage_decoded_self(decoded: DecodedBundle, ws: _WorkspaceDirs) -> tuple[tuple[str, Path], ...]:
    """Stages decoded self modules read-only into ``ws.ro_self`` for zero-compile replay."""
    self_oleans = [
        (mod, stage_bundle_module(decoded, mod, ws.ro_self, use_sealed=False))
        for mod in decoded.manifest.meta.self_order
    ]
    set_tree_readonly(ws.ro_self)
    return tuple(self_oleans)


def _read_optional_sidecars(
    olean_path: Path,
    root_dir: Path,
    specs: tuple[tuple[BundleFileKind, str], ...],
    max_bytes: int,
    budget: Budget,
) -> list[tuple[BundleFileKind, str, bytes]] | _UntrustedFileError:
    srv_path = olean_path.with_name(olean_path.name + ".server")
    prv_path = olean_path.with_name(olean_path.name + ".private")
    has_srv = srv_path.exists() or srv_path.is_symlink()
    has_prv = prv_path.exists() or prv_path.is_symlink()
    if has_srv != has_prv:
        return _UntrustedFileError("invalid_module", is_limit=False)
    if not has_srv:
        return []
    out: list[tuple[BundleFileKind, str, bytes]] = []
    rem = max_bytes
    for (kind, suffix), path in zip(specs, (srv_path, prv_path), strict=True):
        try:
            data = read_untrusted_file_nofollow(
                path,
                root_dir=root_dir,
                max_bytes=rem,
                require_olean_magic=True,
                budget=budget,
            )
        except _UntrustedFileError as err:
            return err
        out.append((kind, suffix, data))
        rem -= len(data)
    return out


def _collect_compiled_module(
    mod: str, ctx: _ExecutionContext, rem: int, budget: Budget
) -> tuple[list[BundleFileInput], Path, int] | Rejected | Incomplete:
    out_olean = ctx.ws.out / module_to_rel_path(mod, ".olean")
    try:
        olean_bytes = read_untrusted_file_nofollow(
            out_olean,
            root_dir=ctx.ws.out,
            max_bytes=min(ctx.config.max_olean_bytes, rem),
            require_olean_magic=True,
            budget=budget,
        )
    except _UntrustedFileError as err:
        return Incomplete(err.cause) if err.is_limit else Rejected(err.cause)
    dest_olean = ctx.ws.ro_self / module_to_rel_path(mod, ".olean")
    write_new_file(dest_olean, olean_bytes)
    collected = [BundleFileInput("self_olean", mod, olean_bytes)]
    rem -= len(olean_bytes)
    sidecars = _read_optional_sidecars(
        out_olean, ctx.ws.out, SELF_SIDECAR_SPECS, min(ctx.config.max_olean_bytes, rem), budget
    )
    if isinstance(sidecars, _UntrustedFileError):
        return Incomplete(sidecars.cause) if sidecars.is_limit else Rejected(sidecars.cause)
    for kind, suffix, data in sidecars:
        write_new_file(ctx.ws.ro_self / module_to_rel_path(mod, suffix), data)
        collected.append(BundleFileInput(kind, mod, data))
        rem -= len(data)
    return collected, dest_olean, rem


def _resource_limits(config: LeanCheckerConfig) -> _ResourceLimits:
    sb = config.sandbox
    return _ResourceLimits(
        timeout_seconds=config.timeout_seconds,
        max_output_bytes=config.max_output_bytes,
        memory_max_bytes=sb.memory_max_bytes,
        max_tmpfs_bytes=sb.max_tmpfs_bytes,
        max_pids=sb.max_pids,
        max_file_size_bytes=sb.max_file_size_bytes,
    )


def _compile_args(
    lean_exe: str, ro_src: Path, src_path: str, out_olean: Path, config: LeanCheckerConfig
) -> tuple[str, ...]:
    cli_hb = max(1, config.max_heartbeats // 1000)
    return (
        lean_exe,
        "--threads=1",
        f"--root={ro_src}",
        "-D",
        "autoImplicit=false",
        "-D",
        "relaxedAutoImplicit=false",
        "-D",
        f"maxHeartbeats={cli_hb}",
        "-D",
        f"maxRecDepth={config.max_rec_depth}",
        "-o",
        str(out_olean),
        str(ro_src / src_path),
    )


def _compile_one_source(
    mod: str, src: Source, ctx: _ExecutionContext, runner: _ProcessRunner, budget: Budget
) -> Rejected | Incomplete | None:
    out_olean = ctx.ws.out / module_to_rel_path(mod, ".olean")
    make_private_dir(out_olean.parent)
    lean = ctx.toolchain.lean
    lib_paths = ctx.toolchain.library_paths
    args = _compile_args(lean.lean_exe, ctx.ws.ro_src, src.path, out_olean, ctx.config)
    lean_entries = (
        str(lean.libdir),
        *(str(p) for p in lib_paths),
        str(ctx.ws.ro_deps),
        str(ctx.ws.ro_self),
    )
    env = build_clean_env(
        lean_path=os.pathsep.join(lean_entries),
        home_dir=ctx.ws.home,
        tmp_dir=ctx.ws.tmp,
    )
    mounts = _SandboxMountSpec(
        exec_path=Path(lean.lean_exe),
        ro_paths=(
            lean.sysroot,
            lean.libdir,
            *lib_paths,
            ctx.ws.ro_src,
            ctx.ws.ro_deps,
            ctx.ws.ro_self,
        ),
        rw_paths=(ctx.ws.out,),
        tmpfs_paths=(ctx.ws.home, ctx.ws.tmp),
    )
    spec = _ProcessSpec(args, ctx.ws.ro_src, env, _resource_limits(ctx.config), mounts)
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
    rem = ctx.config.max_bundle_bytes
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


def _read_checked_type(
    ctx: _ExecutionContext, io: _CheckerIO, budget: Budget
) -> bytes | Incomplete:
    try:
        return stream_type_repr_digest(
            io.type_repr_path,
            root_dir=ctx.ws.checker_work,
            prefix=type_digest_prefix(ctx.validated.role, ctx.validated.mode),
            budget=budget,
        )
    except _UntrustedFileError as err:
        return Incomplete(err.cause if err.is_limit else "malformed_checker_response")


def _harvest_sealed_files(
    ctx: _ExecutionContext, sealed_out: Path, max_total: int, budget: Budget
) -> list[tuple[BundleFileKind, bytes]] | Incomplete:
    cap = min(ctx.config.max_olean_bytes, max_total)
    try:
        main = read_untrusted_file_nofollow(
            sealed_out,
            root_dir=ctx.ws.sealed_staging,
            max_bytes=cap,
            require_olean_magic=True,
            budget=budget,
        )
    except _UntrustedFileError as err:
        return Incomplete(err.cause if err.is_limit else "malformed_checker_response")
    rem = max_total - len(main)
    sidecars = _read_optional_sidecars(
        sealed_out,
        ctx.ws.sealed_staging,
        SEALED_SIDECAR_SPECS,
        min(ctx.config.max_olean_bytes, rem),
        budget,
    )
    if isinstance(sidecars, _UntrustedFileError):
        return Incomplete(sidecars.cause if sidecars.is_limit else "malformed_checker_response")
    result: list[tuple[BundleFileKind, bytes]] = [("sealed_olean", main)]
    result.extend((kind, data) for kind, _suffix, data in sidecars)
    return result


def _bundle_metadata(ctx: _ExecutionContext, closure: _StagedClosure) -> BundleMetadata:
    val = ctx.validated
    return BundleMetadata(
        policy_fingerprint_hex=ctx.policy_fingerprint.hex(),
        role=val.role,
        declaration=val.declaration,
        has_target=val.has_target,
        toolchain=ctx.request.artifact.toolchain,
        entrypoint_module=val.entrypoint_module,
        self_order=val.self_order,
        dep_instances=closure.dep_instances,
        assumption_instances=closure.assumption_instances,
    )


def finalize_compile(
    ctx: _ExecutionContext,
    closure: _StagedClosure,
    compiled: _CompileArtifactState,
    command: _CheckerCommand,
    budget: Budget,
) -> CompileResult:
    """Reads sealed statement outputs (if any), hashes ``type_repr``, and encodes the bundle."""
    files = list(compiled.bundle_files)
    if isinstance(command, _StatementRequest):
        sealed_files = _harvest_sealed_files(
            ctx, command.sealed_out_path, compiled.remaining_bytes, budget
        )
        if isinstance(sealed_files, Incomplete):
            return sealed_files
        files.extend(
            BundleFileInput(kind, ctx.validated.entrypoint_module, data)
            for kind, data in sealed_files
        )
    checked_type = _read_checked_type(ctx, command.io, budget)
    if isinstance(checked_type, Incomplete):
        return checked_type
    try:
        bundle = encode_bundle(
            _bundle_metadata(ctx, closure),
            tuple(files),
            max_bundle_bytes=ctx.config.max_bundle_bytes,
            max_olean_bytes=ctx.config.max_olean_bytes,
            budget=budget,
        )
    except BundleError as err:
        return Incomplete(err.cause) if err.cause.endswith("_limit") else Rejected(err.cause)
    instance = compute_instance_digest(ctx.policy_fingerprint, bundle, budget=budget)
    return CheckedBundle(Checked(instance=instance, checked_type=checked_type), bundle)


def finalize_replay(
    ctx: _ExecutionContext,
    decoded: DecodedBundle,
    command: _CheckerCommand,
    bundle: Bundle,
    budget: Budget,
) -> ReplayResult:
    """Verifies freshly sealed bytes (including module sidecars) and computes replay digests."""
    if isinstance(command, _StatementRequest):
        fresh_list = _harvest_sealed_files(
            ctx, command.sealed_out_path, ctx.config.max_bundle_bytes, budget
        )
        if isinstance(fresh_list, Incomplete):
            return fresh_list
        fresh_map = dict(fresh_list)
        stored_map = {e.kind: e for e in decoded.manifest.files if e.kind.startswith("sealed_")}
        if set(fresh_map) != set(stored_map) or any(
            memoryview(data) != decoded.payload_view(stored_map[kind])
            for kind, data in fresh_map.items()
        ):
            return Rejected("sealed_mismatch")
    checked_type = _read_checked_type(ctx, command.io, budget)
    if isinstance(checked_type, Incomplete):
        return checked_type
    instance = compute_instance_digest(ctx.policy_fingerprint, bundle, budget=budget)
    return Checked(instance=instance, checked_type=checked_type)
