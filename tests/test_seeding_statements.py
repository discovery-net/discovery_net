"""Contract, selection, LeanSpec, parity, and verification tests for statement seeding."""

import re
import subprocess
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from discovery_net.knowledge_graph import (
    MAX_CONTRIBUTION_FILES,
    MAX_CONTRIBUTION_FILES_TOTAL_BYTES,
    MAX_LEAN_DEPENDENCIES,
    MAX_LEAN_FILENAME_BYTES,
    MAX_SOURCE_FILE_PATH_BYTES,
    MAX_SOURCE_FILE_SEGMENT_BYTES,
    ArtifactRef,
    Contribution,
    ContributionKind,
    ContributionRelation,
    LeanRole,
    LeanSpec,
    RelationKind,
    SourceFile,
)
from discovery_net.node.local_artifact_ledger import ArtifactLedgerEntry, LocalArtifactLedger
from discovery_net.node.transaction_validator import TransactionCode, TransactionValidator
from discovery_net.seeding import (
    ExistingArtifacts,
    LogicalId,
    Ref,
    SeedEdge,
    SeedEdgeKind,
    SeedLeanSpec,
    SeedManifest,
    SeedNode,
    SeedPack,
    SeedSource,
    SeedSourceFile,
    SubmitCommitted,
    SubmitResult,
    apply_seed_packs,
    load_seed_pack,
    load_seed_packs,
    select_seed_packs,
)
from discovery_net.seeding.loader import _MAX_SINGLE_NODE_ENCODED_BYTES, _license_allowed
from discovery_net.seeding.models import (
    MAX_SEED_FILE_PATH_BYTES,
    MAX_SEED_FILE_SEGMENT_BYTES,
    MAX_SEED_FILES,
    MAX_SEED_FILES_TOTAL_BYTES,
    MAX_SEED_LEAN_DEPENDENCIES,
    MAX_SEED_LEAN_FILENAME_BYTES,
    RESERVED_SEED_LEAN_ROOTS,
)
from discovery_net.verification import (
    AssessmentResult,
    AssessmentStatus,
    Claim,
    Definition,
    Limits,
    LocalEngine,
    Proof,
    VerificationContext,
    VerificationRequest,
)
from discovery_net.verification import Ref as VerifyRef
from discovery_net.verification import Source as VerifySource
from discovery_net.verification._lean_syntax import RESERVED_ROOTS
from discovery_net.verification.lean import LeanArtifactChecker, LeanCheckerConfig
from discovery_net.wire.codec import (
    artifact_ref,
    decode_payload,
    decode_transaction,
    encode_transaction,
)
from discovery_net.wire.envelope import SignedEnvelope
from discovery_net.wire.signing import sign_artifact, sign_transaction
from discovery_net.wire.transaction_limits import TRANSACTION_LIMITS

_PACKS_ROOT = Path(__file__).resolve().parent.parent / "seed" / "packs"
_SOURCE = SeedSource(
    repo_url="https://github.com/google-deepmind/formal-conjectures",
    commit_sha="3858303ed9cd3f4860976abdb24055fbfd8fadd3",
    retrieved_at="2026-12-21",
)
_TOOLCHAIN = "leanprover/lean4:v4.36.0"


def _lean_436_binary() -> str | None:
    candidate = (
        Path.home() / ".elan" / "toolchains" / "leanprover--lean4---v4.36.0" / "bin" / "lean"
    )
    if not candidate.is_file():
        return None
    proc = subprocess.run(
        [str(candidate), "--version"], capture_output=True, text=True, check=False
    )
    if proc.returncode == 0 and "version 4.36.0" in proc.stdout:
        return str(candidate)
    return None


def _claim_node(
    logical_id: str,
    entrypoint: str = "Demo/Stmt.lean",
    *,
    content: str = "theorem t : True := by sorry\n",
    declaration: str = "t",
    dependencies: tuple[str, ...] = (),
    toolchain: str = _TOOLCHAIN,
) -> SeedNode:
    return SeedNode(
        logical_id=LogicalId(logical_id),
        title=f"Title for {logical_id}",
        body=f"Description.\n\nSeed ID: {logical_id}",
        kind="claim",
        files=(SeedSourceFile(path=entrypoint, content=content),),
        lean=SeedLeanSpec(
            toolchain=toolchain,
            role="statement",
            entrypoint=entrypoint,
            declaration=declaration,
            dependencies=tuple(LogicalId(dep) for dep in dependencies),
        ),
    )


def _def_node(
    logical_id: str,
    entrypoint: str = "Demo/Defs.lean",
    *,
    content: str = "def myTrue : Prop := True\n",
    dependencies: tuple[str, ...] = (),
    toolchain: str = _TOOLCHAIN,
) -> SeedNode:
    return SeedNode(
        logical_id=LogicalId(logical_id),
        title=f"Def {logical_id}",
        body=f"Context definition.\n\nSeed ID: {logical_id}",
        kind="definition",
        files=(SeedSourceFile(path=entrypoint, content=content),),
        lean=SeedLeanSpec(
            toolchain=toolchain,
            role="context",
            entrypoint=entrypoint,
            dependencies=tuple(LogicalId(dep) for dep in dependencies),
        ),
    )


def _write_pack(root: Path, pack: SeedPack) -> None:
    pack_dir = root / pack.manifest.pack_id
    pack_dir.mkdir(parents=True, exist_ok=True)
    (pack_dir / "manifest.json").write_text(
        pack.manifest.model_dump_json() + "\n", encoding="utf-8"
    )
    (pack_dir / "nodes.jsonl").write_text(
        "".join(n.model_dump_json() + "\n" for n in pack.nodes), encoding="utf-8"
    )
    (pack_dir / "edges.jsonl").write_text(
        "".join(e.model_dump_json() + "\n" for e in pack.edges), encoding="utf-8"
    )


class _RecordingTarget:
    def __init__(self, initial_nodes: dict[LogicalId, Ref] | None = None) -> None:
        self.nodes: dict[LogicalId, Ref] = dict(initial_nodes or {})
        self.edges: set[tuple[Ref, Ref, SeedEdgeKind]] = set()
        self.node_waves: list[tuple[LogicalId, ...]] = []
        self.resolve_calls = 0

    def resolve_existing(self, pack: SeedPack) -> ExistingArtifacts:
        del pack
        self.resolve_calls += 1
        return ExistingArtifacts(nodes=dict(self.nodes), edges=frozenset(self.edges))

    def submit(
        self,
        nodes: tuple[SeedNode, ...],
        edges: tuple[SeedEdge, ...],
        *,
        resolved: Mapping[LogicalId, Ref],
    ) -> SubmitResult:
        if nodes:
            self.node_waves.append(tuple(node.logical_id for node in nodes))
        created = {node.logical_id: Ref(f"ref:{node.logical_id}") for node in nodes}
        self.nodes.update(created)
        self.edges.update(
            (resolved[edge.from_id], resolved[edge.to_id], edge.kind) for edge in edges
        )
        return SubmitCommitted(
            tx_hash=f"{len(self.node_waves) + len(self.edges):064x}", node_refs=created
        )


def test_parity_with_knowledge_graph_and_verification_constants() -> None:
    assert MAX_SEED_FILES == MAX_CONTRIBUTION_FILES
    assert MAX_SEED_FILES_TOTAL_BYTES == MAX_CONTRIBUTION_FILES_TOTAL_BYTES
    assert MAX_SEED_FILE_SEGMENT_BYTES == MAX_SOURCE_FILE_SEGMENT_BYTES
    assert MAX_SEED_FILE_PATH_BYTES == MAX_SOURCE_FILE_PATH_BYTES
    assert MAX_SEED_LEAN_FILENAME_BYTES == MAX_LEAN_FILENAME_BYTES
    assert MAX_SEED_LEAN_DEPENDENCIES == MAX_LEAN_DEPENDENCIES
    assert RESERVED_SEED_LEAN_ROOTS == RESERVED_ROOTS
    assert TRANSACTION_LIMITS.maximum_encoded_bytes == _MAX_SINGLE_NODE_ENCODED_BYTES


def test_committed_fc_packs_and_mappings_load_cleanly() -> None:
    packs = load_seed_packs(
        _PACKS_ROOT,
        ("map-fc-msc2020-l1", "map-fc-sa-msc2020-l1", "map-fc-arxiv-msc2020-l1"),
    )
    by_id = {pack.manifest.pack_id: pack for pack in packs}
    assert set(by_id) == {
        "formal-conjectures",
        "formal-conjectures-cc-by-sa",
        "formal-conjectures-arxiv",
        "msc2020-l1",
        "map-fc-msc2020-l1",
        "map-fc-sa-msc2020-l1",
        "map-fc-arxiv-msc2020-l1",
    }
    assert len(by_id["formal-conjectures"].nodes) == 1844
    assert len(by_id["formal-conjectures-cc-by-sa"].nodes) == 938
    assert len(by_id["formal-conjectures-arxiv"].nodes) == 2
    assert len(by_id["map-fc-msc2020-l1"].edges) == 2366
    assert len(by_id["map-fc-sa-msc2020-l1"].edges) == 1121
    assert len(by_id["map-fc-arxiv-msc2020-l1"].edges) == 2

    fc_nodes = {n.logical_id: n for n in by_id["formal-conjectures"].nodes}
    rh = fc_nodes[LogicalId("fc:Millennium.RiemannHypothesis:RiemannHypothesis.riemannHypothesis")]
    assert rh.kind == "claim"
    assert rh.lean is not None
    assert rh.lean.toolchain == _TOOLCHAIN
    assert rh.lean.declaration == "FormalConjectures.RiemannHypothesis.riemann_hypothesis"
    assert "∀ (s : ℂ)," in rh.files[0].content  # noqa: RUF001
    assert "riemannZeta s = 0" in rh.files[0].content
    assert f"\n\nSeed ID: {rh.logical_id}" in rh.body
    assert "https://github.com/leanprover-community/riemann-hypothesis" in rh.body
    assert "This uses the `RiemannHypothesis` type from Mathlib" not in rh.body
    assert "expands the statement inline as `FormalConjectures.RiemannHypothesis." in rh.body
    assert "### Provenance" in rh.body
    assert "/blob/3858303ed9cd3f4860976abdb24055fbfd8fadd3/" in rh.body

    sa_nodes = {n.logical_id: n for n in by_id["formal-conjectures-cc-by-sa"].nodes}
    collatz = sa_nodes[
        LogicalId("fc:Wikipedia.CollatzConjecture:CollatzConjecture.collatz_conjecture")
    ]
    assert collatz.kind == "claim"
    assert "def collatzStep" in collatz.files[0].content
    assert "collatz_conjecture" in collatz.files[0].content
    assert "Consider the following operation on the natural numbers:" in collatz.body

    a158110 = sa_nodes[LogicalId("fc:OEIS.158110:OeisA158110.conjecture")]
    assert "> — Paul D. Hanna, Mar 19 2009." in a158110.body
    assert "- Paul D. Hanna" not in a158110.body
    assert "**Formal title:**" in a158110.body

    a234360 = sa_nodes[LogicalId("fc:OEIS.234360:OeisA234360.conjecture_2")]
    assert "> **Formalized negation:**" in a234360.body
    assert "[PALOMAR-2026-11-28-000005]" in a234360.body

    banned_re = re.compile(
        r"\b(?:decide\s*\+\s*kernel|Lean\.ofReduceBool|Lean\.trustCompiler|"
        r"unsafe|partial|opaque|native_decide)\b|^\s*axiom\b",
        re.M,
    )
    entrypoints: set[str] = set()
    for pid in ("formal-conjectures", "formal-conjectures-cc-by-sa", "formal-conjectures-arxiv"):
        for node in by_id[pid].nodes:
            assert node.logical_id.startswith("fc:")
            assert "$" not in node.title, node.logical_id
            assert "\\" not in node.title, node.logical_id
            assert "`" not in node.title, node.logical_id
            assert "### Provenance" in node.body, node.logical_id
            assert "at `3858303`" in node.body, node.logical_id
            assert node.lean is not None
            folded = node.lean.entrypoint.casefold()
            assert folded not in entrypoints
            entrypoints.add(folded)
            src = node.files[0].content
            assert "FormalConjecturesUtil" not in src
            assert "linter.style." not in src
            assert re.search(r"@\[[^\]]*\b(?:category|AMS|formal_proof)\b", src) is None
            code = re.sub(r"--.*", "", re.sub(r"/--?[\s\S]*?-/", "", src))
            assert banned_re.search(code) is None, node.logical_id
            assert len(re.findall(r"\bsorry\b", code)) <= 1, node.logical_id


def test_seed_lean_validation_rejects_bad_paths_and_roles() -> None:
    with pytest.raises(ValidationError, match="reserved top-level module"):
        _claim_node("fc:bad", entrypoint="Mathlib/Foo.lean")
    with pytest.raises(ValidationError, match="invalid module segment"):
        _claim_node("fc:bad", entrypoint="_root_/Foo.lean")
    with pytest.raises(ValidationError, match="must not exceed 232"):
        _claim_node("fc:bad", entrypoint=f"Demo/{'a' * 230}.lean")
    with pytest.raises(ValidationError, match="must not carry files or lean"):
        SeedNode(
            logical_id=LogicalId("msc2020:05-XX"),
            title="Area",
            body="Body",
            kind="mathematical_area",
            files=(SeedSourceFile(path="Demo/A.lean", content=""),),
        )
    with pytest.raises(ValidationError, match="must not set declaration"):
        SeedLeanSpec(
            toolchain=_TOOLCHAIN,
            role="context",
            entrypoint="Demo/Defs.lean",
            declaration="foo",
        )
    with pytest.raises(ValidationError, match="must not exceed"):
        SeedNode(
            logical_id=LogicalId("fc:big"),
            title="Big",
            body="Body\n\nSeed ID: fc:big",
            kind="claim",
            files=(
                SeedSourceFile(
                    path="Demo/Big.lean", content="a" * (MAX_SEED_FILES_TOTAL_BYTES + 1)
                ),
            ),
            lean=SeedLeanSpec(
                toolchain=_TOOLCHAIN, role="statement", entrypoint="Demo/Big.lean", declaration="t"
            ),
        )


def test_license_allowed_flat_and_fail_closed() -> None:
    assert _license_allowed("Apache-2.0 AND CC-BY-4.0", {"Apache-2.0", "CC-BY-4.0"}) is True
    assert _license_allowed("Apache-2.0 AND CC-BY-4.0", {"Apache-2.0"}) is False
    assert _license_allowed("StandardML-NJ", {"StandardML-NJ"}) is True
    for expr in (
        "",
        "   ",
        "MIT OR Apache-2.0",
        "Apache-2.0 WITH LLVM-exception",
        "(MIT)",
        "Apache-2.0 and MIT",
        "LicenseRef-custom",
    ):
        with pytest.raises(ValueError):
            _license_allowed(expr, {"MIT", "Apache-2.0"})


def test_transitive_license_error_names_offending_dependency() -> None:
    with pytest.raises(
        ValueError,
        match=r"CC-BY-NC-SA-4\.0.*msc2020-l1.*map-fc-msc2020-l1.*omit 'map-fc-msc2020-l1'",
    ):
        select_seed_packs(
            _PACKS_ROOT,
            ("map-fc-msc2020-l1",),
            allowed_licenses={"Apache-2.0", "CC-BY-4.0"},
        )

    fc_only = select_seed_packs(
        _PACKS_ROOT,
        ("formal-conjectures",),
        allowed_licenses={"Apache-2.0", "CC-BY-4.0"},
    )
    assert [p.manifest.pack_id for p in fc_only] == ["formal-conjectures"]


def test_load_seed_pack_requires_source_for_claims_and_about(tmp_path: Path) -> None:
    no_src_claim = SeedPack(
        manifest=SeedManifest(schema_version=1, pack_id="p-claim", license="Apache-2.0"),
        nodes=(_claim_node("a:stmt"),),
        edges=(),
    )
    _write_pack(tmp_path, no_src_claim)
    with pytest.raises(ValueError, match=r"requires manifest\.source"):
        load_seed_pack(tmp_path / "p-claim")

    no_src_about = SeedPack(
        manifest=SeedManifest(schema_version=1, pack_id="p-about", license="Apache-2.0"),
        nodes=(),
        edges=(SeedEdge(from_id=LogicalId("a:1"), to_id=LogicalId("a:2"), kind="about"),),
    )
    _write_pack(tmp_path, no_src_about)
    with pytest.raises(ValueError, match=r"requires manifest\.source"):
        load_seed_pack(tmp_path / "p-about")


def test_select_seed_packs_alias_priority_sticky_external_and_dep_rewrite(tmp_path: Path) -> None:
    def_a = _def_node("a:def", entrypoint="A/Defs.lean")
    def_b = _def_node("b:def", entrypoint="B/Defs.lean")
    stmt_a = _claim_node("a:stmt", entrypoint="A/Stmt.lean", dependencies=("a:def",))
    stmt_b = _claim_node("b:stmt", entrypoint="B/Stmt.lean", dependencies=("b:def",))
    pack_a = SeedPack(
        manifest=SeedManifest(
            schema_version=1, pack_id="pack-a", license="Apache-2.0", source=_SOURCE
        ),
        nodes=(def_a, stmt_a),
        edges=(),
    )
    pack_b = SeedPack(
        manifest=SeedManifest(
            schema_version=1, pack_id="pack-b", license="Apache-2.0", source=_SOURCE
        ),
        nodes=(def_b, stmt_b),
        edges=(SeedEdge(from_id=LogicalId("b:stmt"), to_id=LogicalId("a:stmt"), kind="about"),),
    )
    _write_pack(tmp_path, pack_a)
    _write_pack(tmp_path, pack_b)

    selected = select_seed_packs(
        tmp_path,
        ("pack-a", "pack-b"),
        pack_priority=("pack-b", "pack-a"),
        alias_groups=(
            (LogicalId("a:def"), LogicalId("b:def")),
            (LogicalId("a:stmt"), LogicalId("b:stmt")),
        ),
    )
    kept = {n.logical_id: n for p in selected for n in p.nodes}
    assert set(kept) == {LogicalId("b:def"), LogicalId("b:stmt")}
    assert all(not p.edges for p in selected)  # self-loop dropped after rewrite

    # Sticky external winner outside requested packs:
    _write_pack(
        tmp_path,
        SeedPack(
            manifest=SeedManifest(
                schema_version=1, pack_id="pack-only-a", license="Apache-2.0", source=_SOURCE
            ),
            nodes=(
                def_a,
                _claim_node("a:stmt2", entrypoint="A/Stmt2.lean", dependencies=("a:def",)),
            ),
            edges=(SeedEdge(from_id=LogicalId("a:stmt2"), to_id=LogicalId("a:def"), kind="about"),),
        ),
    )
    ext_selected = select_seed_packs(
        tmp_path,
        ("pack-only-a",),
        alias_groups=((LogicalId("a:def"), LogicalId("ext:def")),),
        existing_ids=(LogicalId("ext:def"),),
    )
    ext_nodes = {n.logical_id: n for p in ext_selected for n in p.nodes}
    ext_lean = ext_nodes[LogicalId("a:stmt2")].lean
    assert ext_lean is not None
    assert ext_lean.dependencies == (LogicalId("ext:def"),)

    with pytest.raises(ValueError, match="missing pack directory"):
        select_seed_packs(tmp_path, ("pack-a",), pack_priority=("no-such-pack",))
    with pytest.raises(ValueError, match="disjoint"):
        select_seed_packs(
            tmp_path,
            ("pack-a", "pack-b"),
            alias_groups=(
                (LogicalId("a:def"), LogicalId("b:def")),
                (LogicalId("b:def"), LogicalId("a:stmt")),
            ),
        )
    with pytest.raises(ValueError, match="multiple alias group members already committed"):
        select_seed_packs(
            tmp_path,
            ("pack-a", "pack-b"),
            alias_groups=((LogicalId("a:def"), LogicalId("b:def")),),
            existing_ids=(LogicalId("a:def"), LogicalId("b:def")),
        )


def test_lean_dep_waves_cycles_collisions_and_cyclic_about(tmp_path: Path) -> None:
    d1 = _def_node("p:d1", entrypoint="P/D1.lean")
    d2 = _def_node("p:d2", entrypoint="P/D2.lean", dependencies=("p:d1",))
    s1 = _claim_node("p:s1", entrypoint="P/S1.lean", dependencies=("p:d2",))
    s2 = _claim_node("p:s2", entrypoint="P/S2.lean")
    pack = SeedPack(
        manifest=SeedManifest(
            schema_version=1, pack_id="waves", license="Apache-2.0", source=_SOURCE
        ),
        nodes=(s1, d2, d1, s2),
        edges=(
            SeedEdge(from_id=LogicalId("p:s1"), to_id=LogicalId("p:s2"), kind="about"),
            SeedEdge(from_id=LogicalId("p:s2"), to_id=LogicalId("p:s1"), kind="about"),
        ),
    )
    _write_pack(tmp_path, pack)
    loaded = load_seed_packs(tmp_path, ("waves",))  # cyclic `about` passes!
    target = _RecordingTarget()
    apply_seed_packs(loaded, target)
    assert target.resolve_calls == 1
    assert target.node_waves == [
        (LogicalId("p:d1"), LogicalId("p:s2")),
        (LogicalId("p:d2"),),
        (LogicalId("p:s1"),),
    ]

    # Toolchain mismatch:
    mismatch = SeedPack(
        manifest=SeedManifest(schema_version=1, pack_id="mm", license="Apache-2.0", source=_SOURCE),
        nodes=(
            d1,
            _claim_node("p:s_bad", dependencies=("p:d1",), toolchain="leanprover/lean4:v4.35.0"),
        ),
        edges=(),
    )
    _write_pack(tmp_path, mismatch)
    with pytest.raises(ValueError, match="toolchain mismatch"):
        load_seed_packs(tmp_path, ("mm",))

    # Case-folded `.lean` path collision across dependency closure:
    collide = SeedPack(
        manifest=SeedManifest(
            schema_version=1, pack_id="col", license="Apache-2.0", source=_SOURCE
        ),
        nodes=(
            _def_node("p:dc", entrypoint="Same/File.lean"),
            _claim_node("p:sc", entrypoint="same/file.lean", dependencies=("p:dc",)),
        ),
        edges=(),
    )
    _write_pack(tmp_path, collide)
    with pytest.raises(ValueError, match="path collision"):
        load_seed_packs(tmp_path, ("col",))

    # >4 MiB single-node pre-flight guard:
    oversized = SeedNode(
        logical_id=LogicalId("p:huge"),
        title="x" * (2_200_000),
        body="Seed ID: p:huge",
        kind="mathematical_area",
    )
    huge_pack = SeedPack(
        manifest=SeedManifest(schema_version=1, pack_id="huge", license="CC0-1.0"),
        nodes=(oversized,),
        edges=(),
    )
    huge_target = _RecordingTarget()
    with pytest.raises(ValueError, match="worst-case encoded size"):
        apply_seed_packs((huge_pack,), huge_target)
    assert huge_target.node_waves == []


def test_ledger_roundtrip_and_live_lean_verification() -> None:
    chain_id = "seed-lean-test"
    key = Ed25519PrivateKey.generate()
    validator = TransactionValidator(expected_chain_id=chain_id)
    ledger = LocalArtifactLedger()
    now = datetime(2026, 12, 21, tzinfo=UTC)

    def_node = _def_node(
        "demo:defs",
        entrypoint="SeedDemo/Defs.lean",
        content="def SeedGoal : Prop := ∀ n : Nat, n + 0 = n\n",
    )
    stmt_node = _claim_node(
        "demo:goal",
        entrypoint="SeedDemo/Goal.lean",
        content="import SeedDemo.Defs\n\ntheorem seed_goal : SeedGoal := by sorry\n",
        declaration="seed_goal",
        dependencies=("demo:defs",),
    )

    def _submit_contribution(contrib: Contribution, height: int) -> ArtifactRef:
        nonlocal ledger
        env: SignedEnvelope = sign_artifact(chain_id=chain_id, artifact=contrib, private_key=key)
        encoded = encode_transaction(sign_transaction(envelopes=(env,), private_key=key))
        verdict = validator.validate(encoded, ledger)
        assert verdict.code is TransactionCode.ACCEPTED, verdict
        ledger, _ = ledger.append_transaction(
            ArtifactLedgerEntry(
                transaction=decode_transaction(encoded),
                height=height,
                transaction_index=0,
            )
        )
        return ArtifactRef(artifact_ref(env))

    def_ref = _submit_contribution(
        Contribution(
            kind=ContributionKind.DEFINITION,
            title=def_node.title,
            body=def_node.body,
            created_at=now,
            files=tuple(SourceFile(path=f.path, content=f.content) for f in def_node.files),
            lean=LeanSpec(
                toolchain=_TOOLCHAIN,
                role=LeanRole.CONTEXT,
                entrypoint=def_node.lean.entrypoint,  # type: ignore[union-attr]
            ),
        ),
        height=1,
    )
    stmt_ref = _submit_contribution(
        Contribution(
            kind=ContributionKind.CLAIM,
            title=stmt_node.title,
            body=stmt_node.body,
            created_at=now,
            files=tuple(SourceFile(path=f.path, content=f.content) for f in stmt_node.files),
            lean=LeanSpec(
                toolchain=_TOOLCHAIN,
                role=LeanRole.STATEMENT,
                entrypoint=stmt_node.lean.entrypoint,  # type: ignore[union-attr]
                declaration=stmt_node.lean.declaration,  # type: ignore[union-attr]
                dependencies=(def_ref,),
            ),
        ),
        height=2,
    )
    assert len(ledger.entries()) == 2
    decoded = decode_payload(
        ledger.entries()[1].transaction.envelopes[0].payload_type,
        ledger.entries()[1].transaction.envelopes[0].payload,
    )
    assert isinstance(decoded, Contribution) and decoded.kind is ContributionKind.CLAIM

    # Optional relation edge (`about`) round-trips cleanly:
    area_ref = _submit_contribution(
        Contribution(
            kind=ContributionKind.MATHEMATICAL_AREA,
            title="Number theory",
            body="MSC2020 classification 11-XX.",
            created_at=now,
        ),
        height=3,
    )
    rel_env = sign_artifact(
        chain_id=chain_id,
        artifact=ContributionRelation(
            from_contribution=stmt_ref,
            to_contribution=area_ref,
            kind=RelationKind.ABOUT,
            created_at=now,
        ),
        private_key=key,
    )
    rel_encoded = encode_transaction(sign_transaction(envelopes=(rel_env,), private_key=key))
    assert validator.validate(rel_encoded, ledger).code is TransactionCode.ACCEPTED

    lean_bin = _lean_436_binary()
    if lean_bin is None:
        pytest.skip("leanprover/lean4:v4.36.0 binary not installed")

    good_proof_ref = VerifyRef("proof:good")
    bad_proof_ref = VerifyRef("proof:bad")
    v_def = Definition(
        ref=VerifyRef(str(def_ref)),
        toolchain=_TOOLCHAIN,
        entrypoint="SeedDemo/Defs.lean",
        sources=(
            VerifySource(
                path="SeedDemo/Defs.lean",
                content=def_node.files[0].content.encode("utf-8"),
            ),
        ),
    )
    v_stmt = Claim(
        ref=VerifyRef(str(stmt_ref)),
        toolchain=_TOOLCHAIN,
        entrypoint="SeedDemo/Goal.lean",
        declaration="seed_goal",
        sources=(
            VerifySource(
                path="SeedDemo/Goal.lean",
                content=stmt_node.files[0].content.encode("utf-8"),
            ),
        ),
        dependencies=(VerifyRef(str(def_ref)),),
    )
    v_good = Proof(
        ref=good_proof_ref,
        toolchain=_TOOLCHAIN,
        entrypoint="SeedDemo/GoodProof.lean",
        declaration="good_goal",
        sources=(
            VerifySource(
                path="SeedDemo/GoodProof.lean",
                content=(
                    b"import SeedDemo.Defs\n\ntheorem good_goal : SeedGoal := by intro n; omega\n"
                ),
            ),
        ),
        target=VerifyRef(str(stmt_ref)),
        dependencies=(VerifyRef(str(def_ref)),),
    )
    v_bad = Proof(
        ref=bad_proof_ref,
        toolchain=_TOOLCHAIN,
        entrypoint="SeedDemo/BadProof.lean",
        declaration="bad_goal",
        sources=(
            VerifySource(
                path="SeedDemo/BadProof.lean",
                content=b"theorem bad_goal : True := trivial\n",
            ),
        ),
        target=VerifyRef(str(stmt_ref)),
    )
    ctx = VerificationContext(artifacts=(v_def, v_stmt, v_good, v_bad))
    checker = LeanArtifactChecker(LeanCheckerConfig(lean_binary=lean_bin, allow_unsandboxed=True))
    engine = LocalEngine(
        checker=checker,
        limits=Limits(work=100_000, transient_bytes=128_000_000, seconds=60.0),
    )
    with engine.operation() as verifier:
        stmt_out = verifier.verify(
            VerificationRequest(
                context=VerificationContext(artifacts=(v_def, v_stmt)),
                root=VerifyRef(str(stmt_ref)),
            )
        )
        assert isinstance(stmt_out, AssessmentResult)
        assert stmt_out.status is AssessmentStatus.WELL_FORMED
        good_out = verifier.verify(VerificationRequest(context=ctx, root=good_proof_ref))
        assert isinstance(good_out, AssessmentResult)
        assert good_out.status is AssessmentStatus.VERIFIED
        bad_out = verifier.verify(VerificationRequest(context=ctx, root=bad_proof_ref))
        assert isinstance(bad_out, AssessmentResult)
        assert bad_out.status is AssessmentStatus.FAILED
