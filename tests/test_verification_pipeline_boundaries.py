"""Tests for clean-room Lean verification stages, complexity, reuse, and pure evaluation."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    LeanSpec,
    SourceFile,
)
from discovery_net.ledger import ArtifactLedgerEntry, ArtifactLedgerSnapshot
from discovery_net.verification._mathlib import EMPTY_MATHLIB, MathlibInstallation
from discovery_net.verification.artifacts import (
    LeanModuleLayout,
    file_sha256,
    validate_artifact_integrity,
)
from discovery_net.verification.certificates import (
    DEFAULT_COMPILER_FLAGS,
    ArtifactIntegrityError,
    AttemptRecord,
    AttemptStatus,
    CompiledBundle,
    EnvironmentFingerprint,
    EvidenceIdentity,
    FailureKind,
    LocalCertificate,
    OleanEntry,
    PipelineCounters,
    ResourcePolicy,
    UnverifiableError,
    VerificationFailure,
    VerificationStatus,
)
from discovery_net.verification.checker import CheckerExecutionContext, replay_certificate
from discovery_net.verification.evaluator import evaluate
from discovery_net.verification.evidence import (
    EvidenceStore,
    ResolvedIdentities,
    SourceBuildRequest,
    build_expected_manifest,
    compile_and_verify,
    resolve_plan_identities,
)
from discovery_net.verification.lean4 import LeanVerifier, VerifierRuntime
from discovery_net.verification.planner import (
    PlannedNode,
    VerificationPlan,
    VerificationSnapshot,
    normalize_snapshot,
    plan_closure,
)
from discovery_net.verification.toolchain import CheckerRuntime, ToolchainPaths
from discovery_net.verification.workspace import SessionStorageLayout
from discovery_net.wire import artifact_ref, sign_artifact, sign_transaction

_TEST_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))


def _env(
    *,
    lean_version: str = "4.36.0",
    checker_digest: str = "checker-v1",
    mathlib_digest: str | None = None,
    reserved_roots: frozenset[str] = frozenset(),
) -> EnvironmentFingerprint:
    return EnvironmentFingerprint(
        lean_version=lean_version,
        mathlib_digest=mathlib_digest,
        mathlib_reserved_roots=reserved_roots,
        checker_digest=checker_digest,
        compiler_flags=DEFAULT_COMPILER_FLAGS,
    )


def _toolchain(
    root: Path,
    *,
    version: str = "4.36.0",
    checker_digest: str = "checker-v1",
    mathlib: MathlibInstallation = EMPTY_MATHLIB,
) -> tuple[ToolchainPaths, CheckerRuntime, EnvironmentFingerprint]:
    sysroot = root / "sysroot"
    toolchain = ToolchainPaths(
        version=version,
        sysroot=sysroot,
        libdir=sysroot / "lib" / "lean",
        lean_exe=str(sysroot / "bin" / "lean"),
        mathlib=mathlib,
    )
    runtime = CheckerRuntime(
        checker_dir=root / "checker",
        checker_runner=root / "checker" / "RunChecker.lean",
        checker_executable=root / "checker" / "discovery_verify_checker",
        checker_digest=checker_digest,
    )
    env = _env(
        lean_version=version,
        checker_digest=checker_digest,
        mathlib_digest=mathlib.fingerprint,
        reserved_roots=mathlib.reserved_roots,
    )
    return toolchain, runtime, env


def _ref(label: str) -> ArtifactRef:
    return ArtifactRef(label)


def _contrib(
    *,
    kind: ContributionKind,
    role: LeanRole,
    path: str,
    content: str,
    declaration: str | None = None,
    target: ArtifactRef | None = None,
    dependencies: tuple[ArtifactRef, ...] = (),
    assumptions: tuple[ArtifactRef, ...] = (),
    toolchain: str = "leanprover/lean4:v4.36.0",
) -> Contribution:
    return Contribution(
        kind=kind,
        title=path,
        body="test",
        created_at=datetime(2026, 12, 17, 12, 0, tzinfo=UTC),
        files=(SourceFile(path=path, content=content),),
        lean=LeanSpec(
            role=role,
            toolchain=toolchain,
            entrypoint=path,
            declaration=declaration,
            target=target,
            dependencies=dependencies,
            assumptions=assumptions,
        ),
    )


def _stmt(
    name: str,
    *,
    kind: ContributionKind = ContributionKind.CLAIM,
    dependencies: tuple[ArtifactRef, ...] = (),
) -> Contribution:
    return _contrib(
        kind=kind,
        role=LeanRole.STATEMENT,
        path=f"Pkg/{name}.lean",
        content=f"theorem {name} : True := by sorry\n",
        declaration=name,
        dependencies=dependencies,
    )


def _proof(
    name: str,
    *,
    target: ArtifactRef | None = None,
    dependencies: tuple[ArtifactRef, ...] = (),
    assumptions: tuple[ArtifactRef, ...] = (),
    content: str | None = None,
    toolchain: str = "leanprover/lean4:v4.36.0",
) -> Contribution:
    return _contrib(
        kind=ContributionKind.PROOF,
        role=LeanRole.PROOF,
        path=f"Pkg/{name}.lean",
        content=content or f"theorem {name} : True := trivial\n",
        declaration=name,
        target=target,
        dependencies=dependencies,
        assumptions=assumptions,
        toolchain=toolchain,
    )


def _refutation(
    name: str,
    *,
    target: ArtifactRef,
    assumptions: tuple[ArtifactRef, ...] = (),
) -> Contribution:
    return _contrib(
        kind=ContributionKind.COUNTEREXAMPLE,
        role=LeanRole.REFUTATION,
        path=f"Pkg/{name}.lean",
        content=f"theorem {name} : True -> False := by sorry\n",
        declaration=name,
        target=target,
        assumptions=assumptions,
    )


def _context(
    name: str,
    *,
    dependencies: tuple[ArtifactRef, ...] = (),
) -> Contribution:
    return _contrib(
        kind=ContributionKind.DEFINITION,
        role=LeanRole.CONTEXT,
        path=f"Pkg/{name}.lean",
        content=f"def {name} : Nat := 1\n",
        dependencies=dependencies,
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


def _resolve_all(
    plan: VerificationPlan,
    env: EnvironmentFingerprint,
) -> dict[ArtifactRef, ResolvedIdentities]:
    resolved: dict[ArtifactRef, ResolvedIdentities] = {}
    resolve_plan_identities(plan, refs=plan.topo_order, env=env, resolved=resolved)
    return resolved


def _cert_for(
    snapshot: VerificationSnapshot,
    ref: ArtifactRef,
    *,
    axioms: tuple[str, ...] = (),
    transitive_assumptions: tuple[ArtifactRef, ...] | None = None,
    checker_digest: str = "checker-v1",
) -> LocalCertificate:
    contrib = snapshot.get(ref)
    assert contrib is not None and contrib.lean is not None
    spec = contrib.lean
    env = _env(checker_digest=checker_digest)
    plan = plan_closure(snapshot, ref)
    resolved = _resolve_all(plan, env)
    return LocalCertificate(
        artifact_ref=ref,
        identity=resolved[ref].evidence,
        role=spec.role,
        declaration=spec.declaration,
        target=spec.target,
        axioms=axioms,
        transitive_assumptions=(
            spec.assumptions if transitive_assumptions is None else transitive_assumptions
        ),
    )


def _fake_checker_response(
    args: tuple[str, ...],
    _plan: object,
    **_kwargs: object,
) -> str:
    req = json.loads(Path(args[-1]).read_text(encoding="utf-8"))
    if "sealed_out_path" in req:
        sealed_out = Path(req["sealed_out_path"])
        sealed_out.parent.mkdir(parents=True, exist_ok=True)
        sealed_out.write_bytes(b"sealed-stmt-olean")
    response: dict[str, object] = {"ok": True, "axioms": ["propext"]}
    if req.get("command") == "verify_and_seal_statement":
        response["declaration"] = req["declaration"]
    Path(req["response_path"]).write_text(json.dumps(response), encoding="utf-8")
    return ""


def _fake_compile_output(args: tuple[str, ...], _plan: object, **_kwargs: object) -> str:
    out_path = Path(args[args.index("-o") + 1])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(b"fresh-compiled-olean")
    return ""


def _imported_modules_for(import_stmt: str) -> set[str]:
    code = f"{import_stmt}\nimport sys\nfor name in sorted(sys.modules):\n    print(name)\n"
    output = subprocess.check_output([sys.executable, "-c", code], text=True)
    return {line.strip() for line in output.splitlines() if line.strip()}


def test_planner_handles_deep_chain_beyond_recursion_limit_and_shared_diamonds() -> None:
    """Iterative planner must handle >recursionlimit chains and diamonds in O(V + E)."""
    depth = sys.getrecursionlimit() + 150
    chain_map: dict[ArtifactRef, Contribution] = {}
    prev: ArtifactRef | None = None
    for idx in range(depth):
        ref = _ref(f"c_{idx:05d}")
        chain_map[ref] = _context(f"C{idx}", dependencies=(prev,) if prev is not None else ())
        prev = ref
    assert prev is not None

    counters = PipelineCounters()
    snapshot = normalize_snapshot(chain_map)
    plan = plan_closure(
        snapshot,
        prev,
        policy=ResourcePolicy(max_closure_nodes=depth + 10, max_closure_lean_files=depth + 10),
        counters=counters,
    )
    assert len(plan.topo_order) == depth
    assert plan.topo_order[0] == _ref("c_00000")
    assert plan.topo_order[-1] == prev
    assert counters.closure_visits == depth

    # 25-layer shared diamond: 2 + 25*2 = 52 nodes, 2^25 distinct paths -> exactly 52 visits.
    diamond: dict[ArtifactRef, Contribution] = {_ref("base"): _context("Base")}
    prev_pair: tuple[ArtifactRef, ...] = (_ref("base"),)
    for layer in range(25):
        left = _ref(f"l_{layer:02d}")
        right = _ref(f"r_{layer:02d}")
        diamond[left] = _context(f"L{layer}", dependencies=prev_pair)
        diamond[right] = _context(f"R{layer}", dependencies=prev_pair)
        prev_pair = (left, right)
    diamond[_ref("top")] = _context("Top", dependencies=prev_pair)

    diamond_counters = PipelineCounters()
    diamond_plan = plan_closure(normalize_snapshot(diamond), _ref("top"), counters=diamond_counters)
    assert len(diamond_plan.topo_order) == 52
    assert diamond_counters.closure_visits == 52


def test_planner_rejects_invalid_graph_and_caps_before_any_lean_execution() -> None:
    """Cycles, missing deps, role/namespace violations, and closure caps must fail before Lean."""
    r_a, r_b = _ref("a"), _ref("b")
    cycle_snap = normalize_snapshot(
        {
            r_a: _context("A", dependencies=(r_b,)),
            r_b: _context("B", dependencies=(r_a,)),
        }
    )
    with pytest.raises(VerificationFailure, match="cyclic"):
        plan_closure(cycle_snap, r_a)

    missing_snap = normalize_snapshot({r_a: _context("A", dependencies=(_ref("missing"),))})
    with pytest.raises(VerificationFailure, match="missing dependency"):
        plan_closure(missing_snap, r_a)

    # Role violation: CONTEXT cannot depend on STATEMENT.
    stmt_ref = _ref("stmt")
    role_snap = normalize_snapshot(
        {stmt_ref: _stmt("S"), r_a: _context("A", dependencies=(stmt_ref,))}
    )
    with pytest.raises(VerificationFailure, match="unsupported role"):
        plan_closure(role_snap, r_a)

    # Module collision + reserved Mathlib root collision.
    collide_snap = normalize_snapshot(
        {
            r_a: _context("Shared"),
            r_b: _contrib(
                kind=ContributionKind.DEFINITION,
                role=LeanRole.CONTEXT,
                path="Pkg/Shared.lean",
                content="def shared2 := 2\n",
                dependencies=(r_a,),
            ),
        }
    )
    with pytest.raises(VerificationFailure, match="collision"):
        plan_closure(collide_snap, r_b)

    mathlib_snap = normalize_snapshot(
        {
            r_a: _contrib(
                kind=ContributionKind.PROOF,
                role=LeanRole.PROOF,
                path="Mathlib/Fake.lean",
                content="theorem fake : True := trivial\n",
                declaration="fake",
            )
        }
    )
    with pytest.raises(VerificationFailure, match="reserved"):
        plan_closure(mathlib_snap, r_a, reserved_roots=frozenset({"mathlib"}))

    # Closure cap must raise UnverifiableError(CLOSURE_LIMIT) without touching Lean.
    cap_snap = normalize_snapshot({r_a: _context("A"), r_b: _context("B", dependencies=(r_a,))})
    with pytest.raises(UnverifiableError) as cap_exc:
        plan_closure(cap_snap, r_b, policy=ResourcePolicy(max_closure_nodes=1))
    assert cap_exc.value.failure_kind is FailureKind.CLOSURE_LIMIT

    # Confirm LeanVerifier rejects planning failures without spawning any subprocess.
    with (
        patch("subprocess.run", side_effect=AssertionError("must not invoke Lean")),
        patch("subprocess.Popen", side_effect=AssertionError("must not invoke Lean")),
        LeanVerifier(lean_binary="/nonexistent/lean") as verifier,
    ):
        failed = verifier.verify(r_a, missing_snap)
    assert failed.status is VerificationStatus.FAILED

    # Transactional extend: extending a valid plan with a colliding candidate must not mutate it.
    ctx_ref, s_ref, good_cand, bad_cand = _ref("ctx"), _ref("s"), _ref("good"), _ref("bad")
    ext_snap = normalize_snapshot(
        {
            ctx_ref: _context("Base"),
            s_ref: _stmt("Stmt", dependencies=(ctx_ref,)),
            good_cand: _proof("Good", target=s_ref, dependencies=(ctx_ref,)),
            bad_cand: _contrib(
                kind=ContributionKind.PROOF,
                role=LeanRole.PROOF,
                path="Pkg/Base.lean",
                content="theorem bad : True := trivial\n",
                declaration="bad",
                target=s_ref,
                dependencies=(ctx_ref,),
            ),
        }
    )
    base_plan = plan_closure(ext_snap, s_ref)
    before_order = base_plan.topo_order
    with pytest.raises(VerificationFailure, match="collision"):
        base_plan.extend(bad_cand)
    assert base_plan.topo_order == before_order
    delta = base_plan.extend(good_cand)
    assert delta == (good_cand,)
    assert base_plan.topo_order == (ctx_ref, s_ref, good_cand)


def test_validate_integrity_and_replay_certificate_work_independently(tmp_path: Path) -> None:
    """`validate_artifact_integrity` runs without Lean; `replay_certificate` never compiles."""
    ref_s = _ref("stmt-indep")
    snap = normalize_snapshot({ref_s: _stmt("IndepStmt")})
    tc, rt, env = _toolchain(tmp_path)
    plan = plan_closure(snap, ref_s)
    ids = _resolve_all(plan, env)

    storage = SessionStorageLayout(root=tmp_path / "session")
    storage.prepare()
    slot = storage.slot_for_identity(ids[ref_s].evidence.digest())
    slot.prepare()
    entry = _make_olean(slot.compiled_dir, "Pkg.IndepStmt", b"stmt-olean-bytes")
    manifest = build_expected_manifest(node=plan.node(ref_s), identities=ids[ref_s], dep_oleans=())
    counters = PipelineCounters()

    with (
        patch("subprocess.Popen", side_effect=AssertionError("integrity check must not spawn")),
        patch(
            "discovery_net.verification.compiler.compile_artifact_files",
            side_effect=AssertionError("integrity check must not compile"),
        ),
    ):
        checked = validate_artifact_integrity(
            CompiledBundle(build_digest=manifest.build_digest, dep_oleans=(), self_oleans=(entry,)),
            manifest,
            counters=counters,
        )
    assert counters.integrity_checks == 1
    assert counters.compiler_invocations == 0
    assert counters.kernel_replays == 0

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
        outcome = replay_certificate(
            checked=checked,
            context=CheckerExecutionContext(
                toolchain=tc,
                runtime=rt,
                env=env,
                slot=slot,
                policy=ResourcePolicy(),
                deadline=None,
                checker_parent_dir=storage.checker_runs_dir,
                counters=counters,
            ),
        )
    assert outcome.certificate.identity == ids[ref_s].evidence
    assert outcome.certificate.axioms == ("propext",)
    assert outcome.sealed_entrypoint is not None
    assert outcome.sealed_entrypoint.size_bytes == len(b"sealed-stmt-olean")
    assert counters.workspace_allocations == 0
    assert counters.compiler_invocations == 0
    assert counters.kernel_replays == 1


def test_complete_certificate_hit_skips_compilation_replay_workspace_and_checker_build() -> None:
    """An eligible cached certificate must require zero compile, replay, workspace, or checker."""
    ref_p = _ref("proof-hit")
    snapshot = normalize_snapshot({ref_p: _proof("Hit")})
    cert = _cert_for(snapshot, ref_p, axioms=("propext",))
    store = EvidenceStore()
    store.store_certificate(cert)
    counters = PipelineCounters()

    runtime = VerifierRuntime(
        store=store,
        counters=counters,
        identify_env=lambda: _env(),
    )
    with (
        patch("subprocess.run", side_effect=AssertionError("must not spawn subprocess")),
        patch("subprocess.Popen", side_effect=AssertionError("must not spawn subprocess")),
        LeanVerifier(lean_binary="/nonexistent/lean", runtime=runtime) as verifier,
    ):
        res = verifier.verify(ref_p, snapshot)

    assert res.status is VerificationStatus.VERIFIED
    assert res.axioms == ("propext",)
    assert counters.certificate_hits == 1
    assert counters.bundle_hits == 0
    assert counters.checker_builds == 0
    assert counters.workspace_allocations == 0
    assert counters.compiler_invocations == 0
    assert counters.integrity_checks == 0
    assert counters.kernel_replays == 0
    assert counters.pure_evaluations >= 1


def test_checker_upgrade_reuses_compiled_bundle_and_replays_without_compiling(
    tmp_path: Path,
) -> None:
    """Changing checker_digest must miss certificate, hit bundle, and replay with 0 compilation."""
    ref_p = _ref("proof-upgrade")
    snapshot = normalize_snapshot({ref_p: _proof("Upgrade")})
    tc, rt_v2, env_v2 = _toolchain(tmp_path, checker_digest="checker-v2")
    env_v1 = _env(checker_digest="checker-v1")

    plan = plan_closure(snapshot, ref_p)
    ids_v1 = _resolve_all(plan, env_v1)
    ids_v2 = _resolve_all(plan, env_v2)
    assert ids_v1[ref_p].evidence.digest() != ids_v2[ref_p].evidence.digest()
    assert ids_v1[ref_p].build_digest == ids_v2[ref_p].build_digest

    entry = _make_olean(tmp_path / "cached_compiled", "Pkg.Upgrade", b"compiled-v1")
    store = EvidenceStore()
    store.store_certificate(_cert_for(snapshot, ref_p, checker_digest="checker-v1"))
    store.store_bundle(
        CompiledBundle(
            build_digest=ids_v1[ref_p].build_digest,
            dep_oleans=(),
            self_oleans=(entry,),
        )
    )
    counters = PipelineCounters()
    runtime = VerifierRuntime(store=store, counters=counters, identify_env=lambda: env_v2)

    with (
        patch(
            "discovery_net.verification.lean4.resolve_toolchain_paths",
            return_value=tc,
        ),
        patch(
            "discovery_net.verification.lean4.build_checker_runtime",
            return_value=(rt_v2, None),
        ),
        patch(
            "discovery_net.verification.compiler.compile_artifact_files",
            side_effect=AssertionError("checker upgrade must reuse compiled bundle"),
        ),
        patch(
            "discovery_net.verification.workspace.compilation_workspace",
            side_effect=AssertionError("bundle replay must not allocate compilation workspace"),
        ),
        patch(
            "discovery_net.verification.checker.run_planned_process",
            side_effect=_fake_checker_response,
        ),
        LeanVerifier(allow_unsandboxed=True, runtime=runtime) as verifier,
    ):
        res = verifier.verify(ref_p, snapshot)

    assert res.status is VerificationStatus.VERIFIED
    assert counters.certificate_hits == 0
    assert counters.bundle_hits == 1
    assert counters.compiler_invocations == 0
    assert counters.workspace_allocations == 0
    assert counters.integrity_checks >= 1
    assert counters.kernel_replays == 1


def test_explicit_source_reproduction_bypasses_certificate_and_bundle_caches(
    tmp_path: Path,
) -> None:
    """`reproduce_from_source=True` and `compile_and_verify` must bypass all cached reuse."""
    ref_p = _ref("proof-repro")
    snapshot = normalize_snapshot({ref_p: _proof("Repro")})
    tc, rt, env = _toolchain(tmp_path)
    plan = plan_closure(snapshot, ref_p)
    ids = _resolve_all(plan, env)

    cached_entry = _make_olean(tmp_path / "cached", "Pkg.Repro", b"old-cached")
    store = EvidenceStore()
    store.store_certificate(_cert_for(snapshot, ref_p))
    store.store_bundle(
        CompiledBundle(
            build_digest=ids[ref_p].build_digest,
            dep_oleans=(),
            self_oleans=(cached_entry,),
        )
    )
    counters = PipelineCounters()
    runtime = VerifierRuntime(store=store, counters=counters, identify_env=lambda: env)

    with (
        patch("discovery_net.verification.lean4.resolve_toolchain_paths", return_value=tc),
        patch("discovery_net.verification.lean4.ensure_sandbox_probed"),
        patch("discovery_net.verification.lean4.build_checker_runtime", return_value=(rt, None)),
        patch(
            "discovery_net.verification.compiler.run_planned_process",
            side_effect=_fake_compile_output,
        ),
        patch(
            "discovery_net.verification.checker.run_planned_process",
            side_effect=_fake_checker_response,
        ),
        LeanVerifier(allow_unsandboxed=True, runtime=runtime) as verifier,
    ):
        res = verifier.verify(ref_p, snapshot, reproduce_from_source=True)

    assert res.status is VerificationStatus.VERIFIED
    assert counters.certificate_hits == 0
    assert counters.bundle_hits == 0
    assert counters.workspace_allocations == 1
    assert counters.compiler_invocations == 1
    assert counters.integrity_checks == 1
    assert counters.kernel_replays == 1

    # Also test standalone `compile_and_verify` directly.
    storage = SessionStorageLayout(root=tmp_path / "standalone_session")
    storage.prepare()
    manifest = build_expected_manifest(node=plan.node(ref_p), identities=ids[ref_p], dep_oleans=())
    direct_counters = PipelineCounters()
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
        built = compile_and_verify(
            SourceBuildRequest(
                node=plan.node(ref_p),
                manifest=manifest,
                dep_oleans=(),
                target_checked=None,
                slot=storage.slot_for_identity(manifest.identity.digest()),
                toolchain=tc,
                runtime=rt,
                env=env,
                policy=ResourcePolicy(allow_unsandboxed=True),
                deadline=None,
                checker_parent_dir=storage.checker_runs_dir,
                counters=direct_counters,
            )
        )
    assert built.certificate.identity == ids[ref_p].evidence
    assert direct_counters.workspace_allocations == 1
    assert direct_counters.compiler_invocations == 1
    assert direct_counters.integrity_checks == 1
    assert direct_counters.kernel_replays == 1


def test_independent_replay_rejects_mismatched_manifest_target_and_checker_responses(
    tmp_path: Path,
) -> None:
    """`replay_certificate` must bind env, target manifest, and strict JSON fields without Lean."""
    ref_s, ref_p = _ref("stmt"), _ref("proof")
    snapshot = normalize_snapshot({ref_s: _stmt("S"), ref_p: _proof("P", target=ref_s)})
    tc, rt, env = _toolchain(tmp_path)
    plan = plan_closure(snapshot, ref_p)
    ids = _resolve_all(plan, env)

    s_entry = _make_olean(tmp_path / "s", "Pkg.S", b"stmt-olean")
    p_entry = _make_olean(tmp_path / "p", "Pkg.P", b"proof-olean")
    s_manifest = build_expected_manifest(
        node=plan.node(ref_s), identities=ids[ref_s], dep_oleans=()
    )
    p_manifest = build_expected_manifest(
        node=plan.node(ref_p),
        identities=ids[ref_p],
        dep_oleans=(),
        target_node=plan.node(ref_s),
        target_identities=ids[ref_s],
    )
    checked_s = validate_artifact_integrity(
        CompiledBundle(build_digest=s_manifest.build_digest, dep_oleans=(), self_oleans=(s_entry,)),
        s_manifest,
    )
    checked_p = validate_artifact_integrity(
        CompiledBundle(build_digest=p_manifest.build_digest, dep_oleans=(), self_oleans=(p_entry,)),
        p_manifest,
    )
    storage = SessionStorageLayout(root=tmp_path / "session")
    storage.prepare()
    base_ctx = CheckerExecutionContext(
        toolchain=tc,
        runtime=rt,
        env=env,
        slot=storage.slot_for_identity(p_manifest.identity.digest()),
        policy=ResourcePolicy(),
        deadline=None,
        checker_parent_dir=storage.checker_runs_dir,
    )

    # 1. Wrong environment / runtime checker_digest must be rejected before invoking checker.
    wrong_env_ctx = CheckerExecutionContext(
        toolchain=tc,
        runtime=rt,
        env=_env(checker_digest="checker-v2"),
        slot=base_ctx.slot,
        policy=ResourcePolicy(),
        deadline=None,
    )
    with pytest.raises(VerificationFailure, match="checker runtime digest"):
        replay_certificate(checked=checked_p, context=wrong_env_ctx, target_checked=checked_s)

    _, rt_v2, env_v2 = _toolchain(tmp_path / "v2", checker_digest="checker-v2")
    mismatched_manifest_ctx = CheckerExecutionContext(
        toolchain=tc,
        runtime=rt_v2,
        env=env_v2,
        slot=base_ctx.slot,
        policy=ResourcePolicy(),
        deadline=None,
    )
    with pytest.raises(VerificationFailure, match="manifest checker digest"):
        replay_certificate(
            checked=checked_p, context=mismatched_manifest_ctx, target_checked=checked_s
        )

    # 2. Missing or mismatched target_checked must be rejected.
    with pytest.raises(VerificationFailure, match="missing integrity-checked target"):
        replay_certificate(checked=checked_p, context=base_ctx, target_checked=None)
    with pytest.raises(VerificationFailure, match="target bundle artifact reference"):
        replay_certificate(checked=checked_p, context=base_ctx, target_checked=checked_p)

    # 3. Statement checker returning mismatched declaration or non-list axioms must fail closed.
    def bad_decl(args: tuple[str, ...], _plan: object, **_kwargs: object) -> str:
        req = json.loads(Path(args[-1]).read_text(encoding="utf-8"))
        Path(req["sealed_out_path"]).write_bytes(b"sealed")
        Path(req["response_path"]).write_text(
            json.dumps({"ok": True, "axioms": [], "declaration": "WRONG_DECL"}),
            encoding="utf-8",
        )
        return ""

    with (
        patch("discovery_net.verification.checker.run_planned_process", side_effect=bad_decl),
        pytest.raises(UnverifiableError, match="declaration"),
    ):
        replay_certificate(checked=checked_s, context=base_ctx)

    def bad_axioms(args: tuple[str, ...], _plan: object, **_kwargs: object) -> str:
        req = json.loads(Path(args[-1]).read_text(encoding="utf-8"))
        Path(req["response_path"]).write_text(
            json.dumps({"ok": True, "axioms": "not-a-list"}),
            encoding="utf-8",
        )
        return ""

    with (
        patch("discovery_net.verification.checker.run_planned_process", side_effect=bad_axioms),
        pytest.raises(UnverifiableError, match="axioms"),
    ):
        replay_certificate(checked=checked_p, context=base_ctx, target_checked=checked_s)


def test_damaged_cached_bundle_evicts_and_rebuilds_once_while_fresh_error_stops(
    tmp_path: Path,
) -> None:
    """Corrupt cached bundle must evict and rebuild once; fresh corrupt build must not loop."""
    ref_p = _ref("proof-corrupt")
    snapshot = normalize_snapshot({ref_p: _proof("Corrupt")})
    tc, rt, env = _toolchain(tmp_path)
    plan = plan_closure(snapshot, ref_p)
    ids = _resolve_all(plan, env)

    cached_entry = _make_olean(tmp_path / "cached", "Pkg.Corrupt", b"good-bytes")
    # Corrupt the file on disk after recording its original digest.
    cached_entry.path.write_bytes(b"TAMPERED!!")

    store = EvidenceStore()
    store.store_bundle(
        CompiledBundle(
            build_digest=ids[ref_p].build_digest,
            dep_oleans=(),
            self_oleans=(cached_entry,),
        )
    )
    counters = PipelineCounters()
    runtime = VerifierRuntime(store=store, counters=counters, identify_env=lambda: env)

    with (
        patch("discovery_net.verification.lean4.resolve_toolchain_paths", return_value=tc),
        patch("discovery_net.verification.lean4.ensure_sandbox_probed"),
        patch("discovery_net.verification.lean4.build_checker_runtime", return_value=(rt, None)),
        patch(
            "discovery_net.verification.compiler.run_planned_process",
            side_effect=_fake_compile_output,
        ),
        patch(
            "discovery_net.verification.checker.run_planned_process",
            side_effect=_fake_checker_response,
        ),
        LeanVerifier(allow_unsandboxed=True, runtime=runtime) as verifier,
    ):
        res = verifier.verify(ref_p, snapshot)

    assert res.status is VerificationStatus.VERIFIED
    assert counters.bundle_hits == 0
    assert counters.compiler_invocations == 1
    assert counters.kernel_replays == 1

    # Fresh build producing an integrity error must fail immediately (1 compile, no retry loop).
    fresh_counters = PipelineCounters()
    fresh_runtime = VerifierRuntime(counters=fresh_counters, identify_env=lambda: env)
    with (
        patch("discovery_net.verification.lean4.resolve_toolchain_paths", return_value=tc),
        patch("discovery_net.verification.lean4.ensure_sandbox_probed"),
        patch("discovery_net.verification.lean4.build_checker_runtime", return_value=(rt, None)),
        patch(
            "discovery_net.verification.compiler.run_planned_process",
            side_effect=_fake_compile_output,
        ),
        patch(
            "discovery_net.verification.evidence.validate_artifact_integrity",
            side_effect=ArtifactIntegrityError("fresh integrity mismatch"),
        ),
        LeanVerifier(allow_unsandboxed=True, runtime=fresh_runtime) as verifier2,
    ):
        failed = verifier2.verify(ref_p, snapshot)

    assert failed.status is VerificationStatus.FAILED
    assert fresh_counters.compiler_invocations == 1


def test_snapshot_replacement_invalidates_reuse_and_timeout_retry_succeeds_same_verifier() -> None:
    """Mutated content under same ArtifactRef invalidates reuse; timeout retry works on same obj."""
    ref_p = _ref("same-ref")
    snap_v1 = normalize_snapshot({ref_p: _proof("P", content="theorem P : True := trivial\n")})
    snap_v2 = normalize_snapshot(
        {ref_p: _proof("P", content="theorem P : True := by exact trivial\n")}
    )

    calls = 0
    should_timeout = True

    def fake_acquire(node: PlannedNode, identity: EvidenceIdentity) -> LocalCertificate:
        nonlocal calls
        calls += 1
        if should_timeout:
            raise UnverifiableError("timed out", failure_kind=FailureKind.TIMEOUT)
        return LocalCertificate(
            artifact_ref=node.artifact_ref,
            identity=identity,
            role=node.spec.role,
            declaration=node.spec.declaration,
            target=node.target,
            axioms=(),
            transitive_assumptions=node.transitive_assumptions,
        )

    counters = PipelineCounters()
    runtime = VerifierRuntime(
        counters=counters,
        identify_env=lambda: _env(),
        acquire_node=fake_acquire,
    )
    with LeanVerifier(runtime=runtime) as verifier:
        # 1. Timeout under short budget -> UNVERIFIABLE, not cached.
        r_timeout = verifier.verify(
            ref_p, snap_v1, resource_policy=ResourcePolicy(timeout_seconds=1.0)
        )
        assert r_timeout.status is VerificationStatus.UNVERIFIABLE
        assert r_timeout.failure_kind is FailureKind.TIMEOUT

        # 2. Retry with adequate budget on SAME verifier -> succeeds and caches.
        should_timeout = False
        r_ok = verifier.verify(ref_p, snap_v1, resource_policy=ResourcePolicy(timeout_seconds=60.0))
        assert r_ok.status is VerificationStatus.VERIFIED
        assert calls == 2

        # 3. Same snapshot again -> pure certificate hit (no acquire call).
        r_hit = verifier.verify(ref_p, snap_v1)
        assert r_hit.status is VerificationStatus.VERIFIED
        assert calls == 2
        assert counters.certificate_hits == 1

        # 4. Snapshot replacement with mutated content under SAME ref -> misses cache, re-acquires.
        r_replaced = verifier.verify(ref_p, snap_v2)
        assert r_replaced.status is VerificationStatus.VERIFIED
        assert calls == 3


def test_pure_evaluator_fixed_point_semantics_without_execution() -> None:
    """Pure `evaluate()` must handle cycles, grounding, axioms, refutations, and alternatives."""
    s_a, s_b, s_ax, s_self = _ref("s_a"), _ref("s_b"), _ref("s_ax"), _ref("s_self")
    p_ab, p_ba, p_self_dep, p_self = _ref("p_ab"), _ref("p_ba"), _ref("p_self_dep"), _ref("p_self")
    p_bad, p_ground_b = _ref("p_bad"), _ref("p_ground_b")
    p_uses_ax, r_ax = _ref("p_uses_ax"), _ref("r_ax")
    p_inconc = _ref("p_inconc")

    base_map: dict[ArtifactRef, Contribution] = {
        s_a: _stmt("A"),
        s_b: _stmt("B"),
        s_ax: _stmt("Ax", kind=ContributionKind.AXIOM),
        s_self: _stmt("Self"),
        p_ab: _proof("Pab", target=s_a, assumptions=(s_b,)),
        p_ba: _proof("Pba", target=s_b, assumptions=(s_a,)),
        p_self_dep: _proof("PselfDep", assumptions=(s_self,)),
        p_self: _proof("Pself", target=s_self, dependencies=(p_self_dep,)),
        p_bad: _proof("Pbad", target=s_b),
        p_uses_ax: _proof("PuseAx", assumptions=(s_ax,)),
        p_inconc: _proof("Pinconc", target=s_a),
    }
    snap = normalize_snapshot(base_map)
    certs = {
        ref: _cert_for(snap, ref)
        for ref in (s_a, s_b, s_ax, s_self, p_ab, p_ba, p_self_dep, p_uses_ax)
    }
    certs[p_self] = _cert_for(snap, p_self, transitive_assumptions=(s_self,))
    attempts = {
        p_bad: AttemptRecord(status=AttemptStatus.FAILED, reason="invalid tactic"),
        p_inconc: AttemptRecord(
            status=AttemptStatus.UNVERIFIABLE,
            failure_kind=FailureKind.TIMEOUT,
            reason="timed out",
        ),
    }

    with (
        patch("subprocess.run", side_effect=AssertionError("pure evaluate cannot invoke Lean")),
        patch("subprocess.Popen", side_effect=AssertionError("pure evaluate cannot invoke Lean")),
    ):
        # 1. Mutual cycle A <-> B with inconclusive candidate on A -> UNVERIFIABLE on A, open on B.
        out_a_inconc = evaluate(snap, certs, attempts, s_a)
        assert out_a_inconc.result.status is VerificationStatus.UNVERIFIABLE
        assert out_a_inconc.result.inconclusive_candidates == (p_inconc,)
        assert out_a_inconc.result.failure_kind is FailureKind.TIMEOUT

        # Without inconclusive attempt, mutual cycle A <-> B and self-cycle stay ungrounded!
        out_a_cycle = evaluate(snap, certs, {p_bad: attempts[p_bad]}, s_a)
        assert out_a_cycle.result.status is VerificationStatus.WELL_FORMED
        out_pab_cycle = evaluate(snap, certs, {p_bad: attempts[p_bad]}, p_ab)
        assert out_pab_cycle.result.status is VerificationStatus.CONDITIONAL
        assert out_pab_cycle.result.undischarged_assumptions == (s_b,)
        assert evaluate(snap, certs, {}, s_self).result.status is VerificationStatus.WELL_FORMED
        assert evaluate(snap, certs, {}, p_self).result.status is VerificationStatus.CONDITIONAL

        # 2. Explicit AXIOM stays CONDITIONAL even if a PROOF targets it; refuting it fails users.
        out_ax = evaluate(snap, certs, {}, p_uses_ax)
        assert out_ax.result.status is VerificationStatus.CONDITIONAL
        assert out_ax.result.undischarged_assumptions == (s_ax,)

        # 3. Adding independent grounding proof for B settles BOTH B and A (even over p_inconc!).
        grounded_map = dict(base_map)
        grounded_map[p_ground_b] = _proof("PgroundB", target=s_b)
        grounded_map[r_ax] = _refutation("Rax", target=s_ax)
        grounded_snap = normalize_snapshot(grounded_map)
        grounded_certs = dict(certs)
        grounded_certs[p_ground_b] = _cert_for(grounded_snap, p_ground_b)
        grounded_certs[r_ax] = _cert_for(grounded_snap, r_ax)

        out_a_grounded = evaluate(grounded_snap, grounded_certs, attempts, s_a)
        assert out_a_grounded.result.status is VerificationStatus.VERIFIED
        assert out_a_grounded.demands == ()

        out_ax_refuted = evaluate(grounded_snap, grounded_certs, {}, p_uses_ax)
        assert out_ax_refuted.result.status is VerificationStatus.FAILED
        assert out_ax_refuted.result.refuted_assumptions == (s_ax,)


def test_evidence_identity_ignores_temp_paths_and_separates_build_digest(tmp_path: Path) -> None:
    """`EvidenceIdentity` tracks checker/Mathlib/source; `build_digest` omits checker."""
    ref_p = _ref("id-proof")
    snap = normalize_snapshot({ref_p: _proof("P")})
    plan = plan_closure(snap, ref_p)

    _tc_a, _rt_a, env_a = _toolchain(tmp_path / "dir_a", checker_digest="checker-v1")
    _tc_b, _rt_b, env_b = _toolchain(tmp_path / "dir_b", checker_digest="checker-v1")
    _tc_c, _rt_c, env_v2 = _toolchain(tmp_path / "dir_c", checker_digest="checker-v2")
    mathlib = MathlibInstallation((tmp_path / "ml",), frozenset({"mathlib"}), "mathlib-rev-1")
    _tc_d, _rt_d, env_ml = _toolchain(
        tmp_path / "dir_d", checker_digest="checker-v1", mathlib=mathlib
    )

    res_a = _resolve_all(plan, env_a)
    res_b = _resolve_all(plan, env_b)
    res_v2 = _resolve_all(plan, env_v2)
    res_ml = _resolve_all(plan, env_ml)

    assert res_a[ref_p] == res_b[ref_p]
    assert res_a[ref_p].evidence.digest() != res_v2[ref_p].evidence.digest()
    assert res_a[ref_p].build_digest == res_v2[ref_p].build_digest
    assert res_a[ref_p].evidence.digest() != res_ml[ref_p].evidence.digest()
    assert res_a[ref_p].build_digest != res_ml[ref_p].build_digest


def test_ledger_snapshot_source_works_directly_with_lean_verifier() -> None:
    """`LeanVerifier.verify` must accept `ArtifactLedgerSnapshot` via `all_contributions()`."""
    proof = _proof("LedgerDirect")
    env_art = sign_artifact(chain_id="test-chain", artifact=proof, private_key=_TEST_KEY)
    tx = sign_transaction(envelopes=(env_art,), private_key=_TEST_KEY)
    ledger_snapshot = ArtifactLedgerSnapshot(
        height=1,
        entries=(ArtifactLedgerEntry(transaction=tx, height=1, transaction_index=0),),
    )
    target_ref = artifact_ref(env_art)

    runtime = VerifierRuntime(
        identify_env=lambda: _env(),
        acquire_node=lambda node, identity: LocalCertificate(
            artifact_ref=node.artifact_ref,
            identity=identity,
            role=node.spec.role,
            declaration=node.spec.declaration,
            target=node.target,
            axioms=(),
            transitive_assumptions=node.transitive_assumptions,
        ),
    )
    with LeanVerifier(runtime=runtime) as verifier:
        result = verifier.verify(target_ref, ledger_snapshot)
    assert result.status is VerificationStatus.VERIFIED
    assert result.artifact_ref == target_ref


def test_strict_module_import_boundaries() -> None:
    """Pure modules avoid OS/IO, checker avoids compiler, verification avoids upper layers."""
    pure_forbidden = (
        "subprocess",
        "sqlite3",
        "shutil",
        "tempfile",
        "discovery_net.verification.artifacts",
        "discovery_net.verification.compiler",
        "discovery_net.verification.checker",
        "discovery_net.ledger",
        "discovery_net.node",
        "discovery_net.wire",
        "discovery_net.indexing",
        "discovery_net.inspector",
        "discovery_net.entrypoints",
    )
    for mod in (
        "discovery_net.verification.planner",
        "discovery_net.verification.evaluator",
    ):
        loaded = _imported_modules_for(f"import {mod}")
        for forbidden in pure_forbidden:
            assert not any(m == forbidden or m.startswith(f"{forbidden}.") for m in loaded), (
                f"{mod} unexpectedly imported {forbidden}"
            )

    checker_loaded = _imported_modules_for("import discovery_net.verification.checker")
    assert "discovery_net.verification.compiler" not in checker_loaded

    pkg_loaded = _imported_modules_for("import discovery_net.verification")
    for forbidden in (
        "discovery_net.indexing",
        "discovery_net.ledger",
        "discovery_net.node",
        "discovery_net.wire",
        "discovery_net.inspector",
        "discovery_net.entrypoints",
        "grpc",
    ):
        assert not any(m == forbidden or m.startswith(f"{forbidden}.") for m in pkg_loaded), (
            f"discovery_net.verification unexpectedly imported {forbidden}"
        )
