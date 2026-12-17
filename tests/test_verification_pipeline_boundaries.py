"""Unit tests for #130 pipeline stage separation, EvidenceIdentity, and import boundaries."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    LeanSpec,
    SourceFile,
)
from discovery_net.verification._mathlib import EMPTY_MATHLIB, MathlibInstallation
from discovery_net.verification.artifacts import (
    CompiledArtifactBundle,
    LeanModuleLayout,
    file_sha256,
    validate_artifact_integrity,
)
from discovery_net.verification.certificates import (
    FailureKind,
    OleanEntry,
    PipelineCounters,
    ResourcePolicy,
    UnverifiableError,
    VerificationStatus,
    VerifiedNode,
)
from discovery_net.verification.checker import (
    CheckerExecutionContext,
    ReplaySpec,
    replay_artifact,
)
from discovery_net.verification.lean4 import (
    LeanVerifier,
    SourceReproductionRequest,
    _MappingLookup,
    _try_reuse_cached_node,
    _VerificationSession,
    compile_and_verify_artifact,
    resolve_evidence_identity,
)
from discovery_net.verification.toolchain import ToolchainInfo
from discovery_net.verification.workspace import SessionStorageLayout


def _toolchain(
    root: Path,
    *,
    version: str = "4.36.0",
    checker_digest: str = "checker-v1",
    mathlib: MathlibInstallation = EMPTY_MATHLIB,
) -> ToolchainInfo:
    sysroot = root / "sysroot"
    return ToolchainInfo(
        version=version,
        sysroot=sysroot,
        libdir=sysroot / "lib" / "lean",
        lean_exe=str(sysroot / "bin" / "lean"),
        checker_dir=root / "checker",
        checker_runner=root / "checker" / "RunChecker.lean",
        checker_executable=root / "checker" / "discovery_verify_checker",
        mathlib=mathlib,
        checker_digest=checker_digest,
    )


def _proof_contribution(
    *,
    content: str = "theorem p : True := trivial\n",
    declaration: str = "p",
    target: ArtifactRef | None = None,
    dependencies: tuple[ArtifactRef, ...] = (),
    assumptions: tuple[ArtifactRef, ...] = (),
) -> Contribution:
    return Contribution(
        kind=ContributionKind.PROOF,
        title="Proof",
        body="proof",
        created_at=datetime(2026, 12, 17, 12, 0, tzinfo=UTC),
        files=(SourceFile(path="Pkg/Proof.lean", content=content),),
        lean=LeanSpec(
            role=LeanRole.PROOF,
            toolchain="leanprover/lean4:v4.36.0",
            entrypoint="Pkg/Proof.lean",
            declaration=declaration,
            target=target,
            dependencies=dependencies,
            assumptions=assumptions,
        ),
    )


def _statement_contribution(
    *,
    path: str = "Pkg/Stmt.lean",
    declaration: str = "stmt",
    content: str = "theorem stmt : True := by sorry\n",
) -> Contribution:
    return Contribution(
        kind=ContributionKind.CLAIM,
        title="Stmt",
        body="stmt",
        created_at=datetime(2026, 12, 17, 12, 0, tzinfo=UTC),
        files=(SourceFile(path=path, content=content),),
        lean=LeanSpec(
            role=LeanRole.STATEMENT,
            toolchain="leanprover/lean4:v4.36.0",
            entrypoint=path,
            declaration=declaration,
        ),
    )


def _make_olean(root: Path, module: str, content: bytes = b"olean") -> OleanEntry:
    layout = LeanModuleLayout.from_module_name(module)
    path = layout.olean_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return OleanEntry(
        module=module,
        path=path,
        sha256=file_sha256(path),
        size_bytes=len(content),
    )


def _imported_modules_for(import_stmt: str) -> set[str]:
    code = f"{import_stmt}\nimport sys\nfor name in sorted(sys.modules):\n    print(name)\n"
    output = subprocess.check_output([sys.executable, "-c", code], text=True)
    return {line.strip() for line in output.splitlines() if line.strip()}


def _fake_checker_response(
    args: tuple[str, ...],
    _plan: object,
    **_kwargs: object,
) -> str:
    req = json.loads(Path(args[-1]).read_text(encoding="utf-8"))
    if "sealed_out_path" in req:
        Path(req["sealed_out_path"]).write_bytes(b"sealed-stmt-olean")
    Path(req["response_path"]).write_text(
        json.dumps({"ok": True, "axioms": ["propext"]}), encoding="utf-8"
    )
    return ""


def _fake_compile_output(args: tuple[str, ...], _plan: object, **_kwargs: object) -> str:
    out_path = Path(args[args.index("-o") + 1])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(b"fresh-compiled-olean")
    return ""


def test_integrity_validation_performs_no_compilation_or_subprocess(tmp_path: Path) -> None:
    """`validate_artifact_integrity` must check files locally without Lean or compilation."""
    entry = _make_olean(tmp_path / "compiled", "Pkg.Proof")
    counters = PipelineCounters()
    with (
        patch("subprocess.Popen", side_effect=AssertionError("must not spawn subprocess")),
        patch(
            "discovery_net.verification.compiler.compile_artifact_files",
            side_effect=AssertionError("must not invoke compiler"),
        ),
    ):
        checked = validate_artifact_integrity(
            CompiledArtifactBundle(dep_oleans=(), self_oleans=(entry,)),
            counters=counters,
        )
    assert checked.self_oleans == (entry,)
    assert counters.as_dict() == {
        "closure_visits": 0,
        "session_cache_hits": 0,
        "workspace_allocations": 0,
        "compiler_invocations": 0,
        "integrity_checks": 1,
        "kernel_replays": 0,
    }


def test_independent_kernel_replay_performs_no_compilation_or_workspace_alloc(
    tmp_path: Path,
) -> None:
    """`replay_artifact` must verify integrity-checked `.olean`s without invoking the compiler."""
    storage = SessionStorageLayout(root=tmp_path / "session")
    storage.prepare()
    slot = storage.slot_for(0, "ref-stmt")
    slot.prepare()
    stmt, toolchain = _statement_contribution(), _toolchain(tmp_path)
    entry = _make_olean(slot.compiled_dir, "Pkg.Stmt", b"stmt-olean")
    counters = PipelineCounters()
    checked = validate_artifact_integrity(
        CompiledArtifactBundle(dep_oleans=(), self_oleans=(entry,)), counters=counters
    )
    identity = resolve_evidence_identity(
        stmt, dep_nodes=(), assumption_nodes=(), target_node=None, toolchain=toolchain
    )
    with (
        patch(
            "discovery_net.verification.compiler.compile_artifact_files",
            side_effect=AssertionError("replay must never compile"),
        ),
        patch(
            "discovery_net.verification.workspace.compilation_workspace",
            side_effect=AssertionError("replay must never allocate compilation workspace"),
        ),
        patch(
            "discovery_net.verification.checker.run_planned_process",
            side_effect=_fake_checker_response,
        ),
    ):
        replay_spec = ReplaySpec(
            contribution=stmt,
            transitive_assumptions=(),
            assumption_decl_names=frozenset(),
            evidence_identity=identity,
        )
        ctx = CheckerExecutionContext(
            toolchain=toolchain,
            slot=slot,
            policy=ResourcePolicy(),
            deadline=None,
            counters=counters,
        )
        node = replay_artifact(checked=checked, spec=replay_spec, context=ctx)
    assert (node.role, node.declaration, node.axioms) == (LeanRole.STATEMENT, "stmt", ("propext",))
    assert node.sealed_entrypoint_olean is not None
    assert node.sealed_entrypoint_olean.size_bytes == len(b"sealed-stmt-olean")
    assert counters.workspace_allocations == 0
    assert counters.compiler_invocations == 0
    assert counters.kernel_replays == 1


def test_explicit_source_reproduction_always_compiles_validates_and_replays(
    tmp_path: Path,
) -> None:
    """`compile_and_verify_artifact` must execute compile -> integrity -> replay from source."""
    storage = SessionStorageLayout(root=tmp_path / "session")
    storage.prepare()
    slot = storage.slot_for(0, "ref-proof")
    proof, toolchain = _proof_contribution(), _toolchain(tmp_path)
    identity = resolve_evidence_identity(
        proof, dep_nodes=(), assumption_nodes=(), target_node=None, toolchain=toolchain
    )
    counters = PipelineCounters()
    request = SourceReproductionRequest(
        contribution=proof,
        dep_nodes=(),
        assumption_nodes=(),
        target_node=None,
        slot=slot,
        toolchain=toolchain,
        policy=ResourcePolicy(allow_unsandboxed=True),
        deadline=None,
        evidence_identity=identity,
        counters=counters,
    )
    with (
        patch(
            "discovery_net.verification.compiler.run_planned_process",
            side_effect=_fake_compile_output,
        ),
        patch(
            "discovery_net.verification.checker.run_planned_process",
            side_effect=_fake_checker_response,
        ),
    ):
        node = compile_and_verify_artifact(request)
    assert node.evidence_identity == identity
    assert counters.as_dict() == {
        "closure_visits": 0,
        "session_cache_hits": 0,
        "workspace_allocations": 1,
        "compiler_invocations": 1,
        "integrity_checks": 1,
        "kernel_replays": 1,
    }


def test_evidence_identity_ignores_temp_paths_and_changes_on_semantic_updates(
    tmp_path: Path,
) -> None:
    """`EvidenceIdentity` must ignore temp paths and change when checker/Mathlib/source change."""
    proof = _proof_contribution()
    tc_a = _toolchain(tmp_path / "dir_a", checker_digest="checker-v1")
    tc_b = _toolchain(tmp_path / "dir_b", checker_digest="checker-v1")
    id_a = resolve_evidence_identity(
        proof, dep_nodes=(), assumption_nodes=(), target_node=None, toolchain=tc_a
    )
    id_b = resolve_evidence_identity(
        proof, dep_nodes=(), assumption_nodes=(), target_node=None, toolchain=tc_b
    )
    assert id_a == id_b
    assert id_a.digest() == id_b.digest()

    tc_v2 = _toolchain(tmp_path / "dir_c", checker_digest="checker-v2")
    id_v2 = resolve_evidence_identity(
        proof, dep_nodes=(), assumption_nodes=(), target_node=None, toolchain=tc_v2
    )
    assert id_v2.digest() != id_a.digest()

    mathlib = MathlibInstallation((tmp_path / "ml",), frozenset({"mathlib"}), "mathlib-rev-1")
    tc_ml = _toolchain(tmp_path / "dir_d", checker_digest="checker-v1", mathlib=mathlib)
    id_ml = resolve_evidence_identity(
        proof, dep_nodes=(), assumption_nodes=(), target_node=None, toolchain=tc_ml
    )
    assert id_ml.digest() != id_a.digest()

    edited = _proof_contribution(content="theorem p : True := by exact trivial\n")
    id_ed = resolve_evidence_identity(
        edited, dep_nodes=(), assumption_nodes=(), target_node=None, toolchain=tc_a
    )
    assert id_ed.digest() != id_a.digest()


def test_cached_node_reused_without_workspace_and_invalidated_on_checker_change(
    tmp_path: Path,
) -> None:
    """Matching EvidenceIdentity reuses node without workspace; changed checker forces rebuild."""
    proof = _proof_contribution()
    tc_v1 = _toolchain(tmp_path / "v1", checker_digest="checker-v1")
    tc_v2 = _toolchain(tmp_path / "v2", checker_digest="checker-v2")
    id_v1 = resolve_evidence_identity(
        proof, dep_nodes=(), assumption_nodes=(), target_node=None, toolchain=tc_v1
    )
    cached_node = VerifiedNode(
        LeanRole.PROOF, "p", (), (), None, (), (), frozenset(), evidence_identity=id_v1
    )
    ref_p = ArtifactRef("ref-p")
    counters = PipelineCounters()
    session = _VerificationSession(
        lookup=_MappingLookup({ref_p: proof}),
        storage=SessionStorageLayout(root=tmp_path / "session"),
        deadline=999999.0,
        proofs_by_target={},
        refutations_by_target={},
        verified_cache={ref_p: cached_node},
        result_cache={},
        statement_discharged_cache={},
        statement_refuted_cache={},
        counters=counters,
    )
    with patch(
        "discovery_net.verification.workspace.compilation_workspace",
        side_effect=AssertionError("cache hit must not allocate workspace"),
    ):
        assert _try_reuse_cached_node(ref_p, proof, session, tc_v1) is cached_node
    assert (counters.session_cache_hits, counters.workspace_allocations) == (1, 0)
    assert _try_reuse_cached_node(ref_p, proof, session, tc_v2) is None
    assert counters.session_cache_hits == 1


def test_resource_limited_attempt_does_not_poison_adequate_budget_retry() -> None:
    """A short timeout returning UNVERIFIABLE must not prevent a later adequate-budget success."""
    ref_p = ArtifactRef("ref-p")
    proof = _proof_contribution()
    contributions: dict[ArtifactRef, Contribution] = {ref_p: proof}
    ok_node = VerifiedNode(LeanRole.PROOF, "p", (), (), None, (), (), frozenset())

    with (
        LeanVerifier(timeout_seconds=1.0, allow_unsandboxed=True) as short_verifier,
        patch.object(
            LeanVerifier,
            "_compile_and_verify_node",
            side_effect=UnverifiableError("timed out", failure_kind=FailureKind.TIMEOUT),
        ),
    ):
        timed_out = short_verifier.verify(ref_p, contributions)
    assert timed_out.status is VerificationStatus.UNVERIFIABLE
    assert timed_out.failure_kind is FailureKind.TIMEOUT

    with (
        LeanVerifier(timeout_seconds=60.0, allow_unsandboxed=True) as full_verifier,
        patch.object(LeanVerifier, "_compile_and_verify_node", return_value=ok_node),
    ):
        retried = full_verifier.verify(ref_p, contributions)
    assert retried.status is VerificationStatus.VERIFIED
    assert retried.failure_kind is None


def test_verification_module_import_boundaries() -> None:
    """Artifacts/workspace stay free of subprocess/sqlite; checker never imports compiler."""
    for mod in (
        "discovery_net.verification.artifacts",
        "discovery_net.verification.workspace",
    ):
        loaded = _imported_modules_for(f"import {mod}")
        for forbidden in (
            "subprocess",
            "sqlite3",
            "discovery_net.node",
            "discovery_net.inspector",
            "discovery_net.entrypoints",
        ):
            assert not any(m == forbidden or m.startswith(f"{forbidden}.") for m in loaded), (
                f"{mod} unexpectedly imported {forbidden}"
            )

    checker_loaded = _imported_modules_for("import discovery_net.verification.checker")
    assert "discovery_net.verification.compiler" not in checker_loaded
