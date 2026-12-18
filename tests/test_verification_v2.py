"""Contract checks on graph planning, inference and independent evidence stages."""

from __future__ import annotations

import hashlib
import subprocess
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    LeanSpec,
    SourceFile,
)
from discovery_net.verification_v2 import VerificationStatus
from discovery_net.verification_v2.artifacts import Bundle, Module, Part, validate_integrity
from discovery_net.verification_v2.coordinator import Coordinator
from discovery_net.verification_v2.evaluation import Evidence, evaluate
from discovery_net.verification_v2.execution import (
    ExecutionPlan,
    Installation,
    Workspace,
    workspace,
)
from discovery_net.verification_v2.files import OleanIntegrityError, read_module
from discovery_net.verification_v2.model import Certificate, Counts, Rejected
from discovery_net.verification_v2.plan import Environment, Job, Planner, Snapshot
from discovery_net.verification_v2.process import Limits

ENV = Environment("toolchain", None, "checker")
A, B, ROOT = ArtifactRef("A"), ArtifactRef("B"), ArtifactRef("Root")
TYPES = {
    LeanRole.CONTEXT: ContributionKind.DEFINITION,
    LeanRole.PROOF: ContributionKind.PROOF,
    LeanRole.STATEMENT: ContributionKind.CLAIM,
    LeanRole.REFUTATION: ContributionKind.COUNTEREXAMPLE,
}


def _item(
    name: str,
    role: LeanRole = LeanRole.CONTEXT,
    *,
    dependencies: tuple[ArtifactRef, ...] = (),
    assumptions: tuple[ArtifactRef, ...] = (),
    target: ArtifactRef | None = None,
) -> Contribution:
    path = f"{name}.lean"
    return Contribution(
        kind=TYPES[role],
        title=name,
        body="",
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        files=(SourceFile(path=path, content=""),),
        lean=LeanSpec(
            toolchain="v4.36.0",
            role=role,
            entrypoint=path,
            declaration=None if role is LeanRole.CONTEXT else name,
            dependencies=dependencies,
            assumptions=assumptions,
            target=target,
        ),
    )


def _plan(items: dict[ArtifactRef, Contribution]) -> Planner:
    return Planner(Snapshot.read(items), ENV, Counts())


def _accept(job: Job) -> Certificate:
    return Certificate(job.identity, (), job.spec.assumptions)


def test_cli_and_sdk_load_no_legacy_verifier() -> None:
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import sys
from discovery_net.entrypoints import cli
from discovery_net.verification_v2 import LeanVerifier
assert cli.LeanVerifier is LeanVerifier
assert 'discovery_net.verification' not in sys.modules
from discovery_net.verification import LeanVerifier as Compatible
assert Compatible is LeanVerifier
assert not any(m.startswith('discovery_net.verification.') for m in sys.modules)
""",
        ],
        check=True,
    )


def test_chain_deeper_than_python_stack_plans_once_then_extends() -> None:
    size = sys.getrecursionlimit() + 250
    refs = [ArtifactRef(f"M{i}") for i in range(size)]
    items = {
        ref: _item(ref, dependencies=(refs[i - 1],) if i else ()) for i, ref in enumerate(refs)
    }
    items[A] = _item("A", dependencies=(refs[-1],))
    items[B] = _item("B", dependencies=(refs[-1],))
    items[ROOT] = _item("Root", dependencies=(A, B))
    plan = _plan(items)
    assert len(plan.extend(refs[-1])) == size
    assert len(plan.extend(ROOT)) == 3
    assert plan.extend(ROOT) == ()
    assert plan.counts.vertices == size + 3
    assert plan.counts.edges == size + 3
    assert plan.jobs[A].imports[0] is plan.jobs[B].imports[0]
    assert len(plan.jobs[ROOT].import_order()) == size + 2


def test_bad_closure_never_reaches_execution_or_leaves_partial_state() -> None:
    items = {A: _item("A", dependencies=(B,)), B: _item("B", dependencies=(A,))}
    with pytest.raises(Rejected, match="cyclic"):
        Coordinator(_plan(items), lambda _: pytest.fail("ran compiler")).verify(A)
    items[A] = _item("M")
    items[B] = _item("m")
    items[ROOT] = _item("Root", dependencies=(A, B))
    plan = _plan(items)
    with pytest.raises(Rejected, match="collision"):
        plan.extend(ROOT)
    assert not plan.jobs
    assert len(plan.extend(A)) == 1


def test_identity_binds_upstream_content_and_distinguishes_build_from_certificate() -> None:
    items = {ROOT: _item("Root", dependencies=(A,)), A: _item("A")}
    original = _plan(items).extend(ROOT)[-1]
    checker = replace(ENV, checker="new")
    replay = Planner(Snapshot.read(items), checker, Counts()).extend(ROOT)[-1]
    assert original.build == replay.build and original.identity != replay.identity
    items[A] = replace(items[A], files=(SourceFile(path="A.lean", content="def f := 1"),))
    assert _plan(items).extend(ROOT)[-1].build != original.build


def test_mutual_support_requires_external_grounding_and_retracts_without_io() -> None:
    ab, ba, seed = ArtifactRef("AB"), ArtifactRef("BA"), ArtifactRef("seed")
    items = {
        A: _item("A", LeanRole.STATEMENT),
        B: _item("B", LeanRole.STATEMENT),
        ab: _item("AB", LeanRole.PROOF, target=A, assumptions=(B,)),
        ba: _item("BA", LeanRole.PROOF, target=B, assumptions=(A,)),
        ROOT: _item("Down", LeanRole.PROOF, assumptions=(A,)),
    }
    run = Coordinator(_plan(items), _accept)
    assert run.verify(ROOT).status is VerificationStatus.CONDITIONAL
    before = dict(run.certificates)
    items[seed] = _item("Seed", LeanRole.PROOF, target=B)
    grounded = Coordinator(_plan(items), _accept)
    assert grounded.verify(ROOT).status is VerificationStatus.VERIFIED
    assert grounded.certificates[ROOT] == before[ROOT]
    with patch("subprocess.Popen", side_effect=AssertionError("pure evaluation ran Lean")):
        assert (
            evaluate(ROOT, Evidence(run.plan.view, before, {})).result.status
            is VerificationStatus.CONDITIONAL
        )


def test_bad_candidate_cannot_block_an_alternative_or_introduce_foreign_evidence() -> None:
    bad, ok = ArtifactRef("bad"), ArtifactRef("ok")
    items = {
        A: _item("A", LeanRole.STATEMENT),
        bad: _item("Bad", LeanRole.PROOF, target=A, dependencies=(ArtifactRef("absent"),)),
        ok: _item("OK", LeanRole.PROOF, target=A),
    }
    run = Coordinator(_plan(items), _accept)
    assert run.verify(A).status is VerificationStatus.VERIFIED
    assert bad in run.attempts and bad not in run.certificates
    assert run.plan.counts.evaluations == 3


def test_integrity_accepts_only_the_planned_bundle_and_companions() -> None:
    job = _plan({A: _item("A")}).extend(A)[0]
    data = b"olean-test"
    part = Part(data, hashlib.sha256(data).hexdigest(), len(data))
    mod = Module("A.lean", part, (part, part))
    bundle = Bundle(job.build, (mod,))
    counts = Counts()
    assert validate_integrity(job, bundle, Limits(), counts).job is job
    for broken in (
        replace(bundle, build="foreign"),
        replace(bundle, modules=()),
        Bundle(job.build, (replace(mod, source="B.lean"),)),
        Bundle(job.build, (replace(mod, companions=(part,)),)),
        Bundle(job.build, (replace(mod, main=replace(part, data=b"olean-fake")),)),
    ):
        with pytest.raises(Rejected):
            validate_integrity(job, broken, Limits(), counts)
    assert counts.integrity_checks == 6
    assert counts.workspaces == counts.compilations == counts.replays == 0


def test_workspace_cleanup_and_grants(tmp_path: Path) -> None:
    counts = Counts()
    lean = Installation(tmp_path / "lean", tmp_path / "lib", (tmp_path / "mathlib",))
    with pytest.raises(RuntimeError, match="stop"), workspace(counts) as layout:
        compiler = ExecutionPlan.compiler(layout, lean)
        checker = ExecutionPlan.checker(layout, lean, tmp_path / "checker")
        assert layout.source in compiler.grants.readonly
        assert layout.source not in compiler.search
        assert layout.modules in compiler.search
        assert layout.modules not in checker.search
        assert layout.modules in checker.grants.readonly
        assert layout.work not in compiler.search
        raise RuntimeError("stop")
    assert not layout.root.exists()


def test_partial_setup_cleanup_and_file_containment(tmp_path: Path) -> None:
    roots: list[Path] = []

    def abort(layout: Workspace) -> None:
        roots.append(layout.root)
        raise OSError("partial")

    with (
        patch.object(Workspace, "prepare", abort),
        pytest.raises(OSError, match="partial"),
        workspace(Counts()),
    ):
        pytest.fail("failed setup yielded a workspace")
    assert roots and not roots[0].exists()
    path = tmp_path / "actual.olean"
    path.write_bytes(b"olean-data")
    link = tmp_path / "other.olean"
    link.symlink_to(path)
    with pytest.raises(OleanIntegrityError):
        read_module(tmp_path, link, 100)


def test_evaluation_and_replay_import_without_source_compiler() -> None:
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import sys
import discovery_net.verification_v2.evaluation
assert "discovery_net.verification_v2.execution" not in sys.modules
import discovery_net.verification_v2.replay
assert "discovery_net.verification_v2.compiler" not in sys.modules
assert "discovery_net.verification" not in sys.modules
""",
        ],
        check=True,
    )


def test_challenge_to_indirect_grounding_removes_its_support() -> None:
    step, seed, challenge, alternative = map(ArtifactRef, ("step", "seed", "challenge", "other"))
    items = {
        ROOT: _item("Down", LeanRole.PROOF, assumptions=(B,)),
        A: _item("A", LeanRole.STATEMENT),
        B: _item("B", LeanRole.STATEMENT),
        step: _item("Step", LeanRole.PROOF, target=B, assumptions=(A,)),
        seed: _item("Seed", LeanRole.PROOF, target=A),
    }
    assert Coordinator(_plan(items), _accept).verify(ROOT).status is VerificationStatus.VERIFIED
    # Synthetic contradictory local evidence exercises the evaluator independently of Lean.
    items[challenge] = _item("Challenge", LeanRole.REFUTATION, target=A)
    result = Coordinator(_plan(items), _accept).verify(ROOT)
    assert result.status is VerificationStatus.CONDITIONAL
    assert result.undischarged_assumptions == (B,)
    items[alternative] = _item("Other", LeanRole.PROOF, target=B)
    assert Coordinator(_plan(items), _accept).verify(ROOT).status is VerificationStatus.VERIFIED


def test_evaluator_names_goals_and_scheduler_avoids_redundant_proofs() -> None:
    items = {
        A: _item("A", LeanRole.STATEMENT),
        B: _item("B", LeanRole.PROOF, target=A),
        ROOT: _item("Other", LeanRole.PROOF, target=A),
    }
    plan = _plan(items)
    claim = plan.extend(A)[0]
    facts = {A: _accept(claim)}
    # Knowing the available alternatives is irrelevant to the inference rule.
    decision = evaluate(A, Evidence(plan.view, facts, {}))
    assert decision == evaluate(A, Evidence(replace(plan.view, witnesses={}), facts, {}))
    assert [q.goal for q in decision.questions] == [A]
    run = Coordinator(_plan(items), _accept)
    assert run.verify(A).status is VerificationStatus.VERIFIED
    assert set(run.certificates) == {A, B}
    settled = evaluate(A, Evidence(plan.view, run.certificates, {}))
    assert settled.questions[0].challenges_only
