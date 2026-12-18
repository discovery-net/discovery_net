"""End-to-end and adversarial anti-spoofing tests for Lean 4 verification."""

from __future__ import annotations

import os
import shutil
import time
from collections.abc import Iterator
from dataclasses import replace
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
from discovery_net.verification_v2 import LeanVerifier, VerificationStatus
from discovery_net.verification_v2.artifacts import validate_integrity
from discovery_net.verification_v2.coordinator import Coordinator
from discovery_net.verification_v2.evidence import Resolver, Store
from discovery_net.verification_v2.execution import Run
from discovery_net.verification_v2.model import Certificate, Counts, FailureKind, Incomplete
from discovery_net.verification_v2.plan import Environment, Job, Planner, Snapshot
from discovery_net.verification_v2.process import Limits
from discovery_net.verification_v2.replay import replay
from discovery_net.verification_v2.sandbox import Grants
from discovery_net.verification_v2.toolchain import Toolchain
from discovery_net.wire import artifact_ref, sign_artifact

pytestmark = pytest.mark.skipif(
    shutil.which("lean") is None,
    reason="lean executable is not installed",
)

CHAIN_ID = "discovery-net-devnet"
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
CREATED_AT = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def verifier() -> Iterator[LeanVerifier]:
    with LeanVerifier(timeout_seconds=30.0) as instance:
        yield instance


@pytest.fixture(scope="module")
def toolchain(verifier: LeanVerifier) -> str:
    return f"leanprover/lean4:v{verifier.local_lean_version()}"


def _register(
    store: dict[ArtifactRef, Contribution],
    *,
    kind: ContributionKind,
    title: str,
    toolchain: str,
    role: LeanRole,
    files: tuple[SourceFile, ...],
    entrypoint: str,
    declaration: str | None = None,
    target: ArtifactRef | None = None,
    dependencies: tuple[ArtifactRef, ...] = (),
    assumptions: tuple[ArtifactRef, ...] = (),
) -> ArtifactRef:
    sorted_files = tuple(sorted(files, key=lambda source_file: source_file.path))
    contribution = Contribution(
        kind=kind,
        title=title,
        body="",
        created_at=CREATED_AT,
        files=sorted_files,
        lean=LeanSpec(
            toolchain=toolchain,
            role=role,
            entrypoint=entrypoint,
            declaration=declaration,
            target=target,
            dependencies=tuple(sorted(dependencies)),
            assumptions=tuple(sorted(assumptions)),
        ),
    )
    envelope = sign_artifact(chain_id=CHAIN_ID, artifact=contribution, private_key=PRIVATE_KEY)
    ref = artifact_ref(envelope)
    store[ref] = contribution
    return ref


def test_mathlib_requires_a_configured_build(
    verifier: LeanVerifier, toolchain: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    ref = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Two is prime",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Primes.lean",
                content=(
                    "import Mathlib.Data.Nat.Prime.Basic\n"
                    "theorem two : Nat.Prime 2 := Nat.prime_two\n"
                ),
            ),
        ),
        entrypoint="Primes.lean",
        declaration="two",
    )
    if root := os.environ.get("DISCOVERY_NET_TEST_MATHLIB"):
        monkeypatch.setenv("LEAN_PATH", str(Path(root) / ".lake/build/lib/lean"))
    missing = verifier.verify(ref, store)
    assert missing.status is VerificationStatus.UNVERIFIABLE
    assert "--mathlib-root" in (missing.reason or "")
    with LeanVerifier(mathlib_root=tmp_path) as invalid:
        result = invalid.verify(ref, store)
        assert result.status is VerificationStatus.UNVERIFIABLE
        assert "Mathlib" in (result.reason or "")


def test_mathlib_trust_boundary(toolchain: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from discovery_net.verification_v2.mathlib import MATHLIB_REVISIONS, load_mathlib

    root = os.environ.get("DISCOVERY_NET_TEST_MATHLIB")
    if not root:
        pytest.skip("set DISCOVERY_NET_TEST_MATHLIB to the pinned Mathlib checkout")
    store: dict[ArtifactRef, Contribution] = {}
    with LeanVerifier(mathlib_root=Path(root)) as enabled:
        for path, imports, expected in (
            ("mathlib/Fake.lean", "", "shadows"),
            ("Batteries.lean", "", "shadows"),
            ("Extra.lean", "import Aesop\n", "disallowed module"),
            ("Invalid.lean", "import Mathlib.Data.Nat.Prime.Basic\n", "sorryAx"),
        ):
            ref = _register(
                store,
                kind=ContributionKind.PROOF,
                title=path,
                toolchain=toolchain,
                role=LeanRole.PROOF,
                files=(
                    SourceFile(path=path, content=imports + "theorem claim : True := by sorry\n"),
                ),
                entrypoint=path,
                declaration="claim",
            )
            result = enabled.verify(ref, store)
            assert result.status is VerificationStatus.FAILED
            assert expected in (result.reason or "")

    with pytest.raises(ValueError, match="no pinned Mathlib"):
        load_mathlib(Path(root), "0.0.0")
    monkeypatch.setitem(MATHLIB_REVISIONS, "4.36.0", "0" * 40)
    with pytest.raises(ValueError, match=r"expected .* at .*found"):
        load_mathlib(Path(root), "4.36.0")


# ---------------------------------------------------------------------------
# Happy paths: standalone, multi-file CONTEXT + STATEMENT + PROOF, universe
# polymorphism, refutations, and composable assumption-carrying proofs.
# ---------------------------------------------------------------------------


def test_verifies_standalone_proof_and_multi_file_context_statement_proof(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}

    context_ref = _register(
        store,
        kind=ContributionKind.DEFINITION,
        title="Arithmetic context",
        toolchain=toolchain,
        role=LeanRole.CONTEXT,
        files=(
            SourceFile(
                path="Arith/Base.lean",
                content="def doubleNat (n : Nat) : Nat := n + n\n",
            ),
            SourceFile(
                path="Arith/Defs.lean",
                content=(
                    "import Arith.Base\n"
                    "structure EvenPair where\n"
                    "  n : Nat\n"
                    "def pairDouble (p : EvenPair) : Nat := doubleNat p.n\n"
                ),
            ),
        ),
        entrypoint="Arith/Defs.lean",
    )

    statement_ref = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Double of pair is symmetric",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="Arith/Claim.lean",
                content=(
                    "import Arith.Defs\n"
                    "def localPred (p : EvenPair) : Prop := pairDouble p = p.n + p.n\n"
                    "theorem claim : ∀ p : EvenPair, localPred p := by sorry\n"
                ),
            ),
        ),
        entrypoint="Arith/Claim.lean",
        declaration="claim",
        dependencies=(context_ref,),
    )

    # Proof uses the SAME declaration name `claim` and unfolds `localPred` definitionally!
    proof_ref = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Proof of double symmetry",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Arith/Proof.lean",
                content=(
                    "import Arith.Defs\n"
                    "theorem claim : ∀ p : EvenPair, pairDouble p = p.n + p.n := by\n"
                    "  intro p\n"
                    "  rfl\n"
                ),
            ),
        ),
        entrypoint="Arith/Proof.lean",
        declaration="claim",
        target=statement_ref,
        dependencies=(context_ref,),
    )

    ctx_result = verifier.verify(context_ref, store)
    assert ctx_result.status is VerificationStatus.WELL_FORMED

    proof_result = verifier.verify(proof_ref, store)
    assert proof_result.status is VerificationStatus.VERIFIED
    assert proof_result.target == statement_ref
    assert proof_result.axioms == ()


def test_verifies_universe_polymorphic_proof_with_bijective_param_renaming(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    stmt_ref = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Polymorphic pair projection",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="Univ/Stmt.lean",
                content=(
                    "theorem polyClaim.{u, v} (A : Type u) (B : Type v) (a : A) (b : B) :\n"
                    "    (a, b).1 = a := by sorry\n"
                ),
            ),
        ),
        entrypoint="Univ/Stmt.lean",
        declaration="polyClaim",
    )
    proof_ref = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Proof with swapped universe names",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Univ/Proof.lean",
                content=(
                    "theorem polyProof.{b, a} (X : Type a) (Y : Type b) (x : X) (y : Y) :\n"
                    "    (x, y).1 = x := rfl\n"
                ),
            ),
        ),
        entrypoint="Univ/Proof.lean",
        declaration="polyProof",
        target=stmt_ref,
    )

    result = verifier.verify(proof_ref, store)
    assert result.status is VerificationStatus.VERIFIED


def test_verifies_refutation_including_universe_instantiation(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    false_stmt_ref = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="False polymorphic claim",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="Refute/Claim.lean",
                content="theorem allEmpty.{u} : ∀ (A : Type u), A → False := by sorry\n",
            ),
        ),
        entrypoint="Refute/Claim.lean",
        declaration="allEmpty",
    )
    refute_ref = _register(
        store,
        kind=ContributionKind.COUNTEREXAMPLE,
        title="Nat inhabits Type 0",
        toolchain=toolchain,
        role=LeanRole.REFUTATION,
        files=(
            SourceFile(
                path="Refute/Counter.lean",
                content=(
                    "theorem refuteAllEmpty : ¬ (∀ (A : Type 0), A → False) := by\n"
                    "  intro h\n"
                    "  exact h Nat 0\n"
                ),
            ),
        ),
        entrypoint="Refute/Counter.lean",
        declaration="refuteAllEmpty",
        target=false_stmt_ref,
    )

    result = verifier.verify(refute_ref, store)
    assert result.status is VerificationStatus.VERIFIED
    assert result.role is LeanRole.REFUTATION
    assert result.target == false_stmt_ref


def test_assumption_carrying_proof_unlocks_transitively_when_discharged(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}

    defs_ref = _register(
        store,
        kind=ContributionKind.DEFINITION,
        title="Shared arithmetic defs",
        toolchain=toolchain,
        role=LeanRole.CONTEXT,
        files=(
            SourceFile(
                path="Cascade/Defs.lean",
                content="def bump (n : Nat) : Nat := n + 1\n",
            ),
        ),
        entrypoint="Cascade/Defs.lean",
    )

    # Agent A posts unfinished formal claim A0
    stmt_a0 = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Claim A0",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="Cascade/ClaimA0.lean",
                content=(
                    "import Cascade.Defs\ntheorem claimA0 : ∀ n : Nat, bump n = n + 1 := by sorry\n"
                ),
            ),
        ),
        entrypoint="Cascade/ClaimA0.lean",
        declaration="claimA0",
        dependencies=(defs_ref,),
    )

    # Agent B posts statement A1 and proves A1 assuming A0
    stmt_a1 = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Claim A1",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="Cascade/ClaimA1.lean",
                content=("import Cascade.Defs\ntheorem claimA1 : bump 2 = 3 := by sorry\n"),
            ),
        ),
        entrypoint="Cascade/ClaimA1.lean",
        declaration="claimA1",
        dependencies=(defs_ref,),
    )

    proof_b = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Conditional proof B (A0 ⊢ A1)",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Cascade/ProofB.lean",
                content=(
                    "import Cascade.Defs\n"
                    "import Cascade.ClaimA0\n"
                    "theorem proofB : bump 2 = 3 := claimA0 2\n"
                ),
            ),
        ),
        entrypoint="Cascade/ProofB.lean",
        declaration="proofB",
        target=stmt_a1,
        dependencies=(defs_ref,),
        assumptions=(stmt_a0,),
    )

    # Downstream proof D assumes A1, and proof E imports B via dependencies
    proof_d = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Downstream proof D assuming A1",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Cascade/ProofD.lean",
                content=(
                    "import Cascade.Defs\n"
                    "import Cascade.ClaimA1\n"
                    "theorem proofD : bump 2 + 1 = 4 := by\n"
                    "  rw [claimA1]\n"
                ),
            ),
        ),
        entrypoint="Cascade/ProofD.lean",
        declaration="proofD",
        dependencies=(defs_ref,),
        assumptions=(stmt_a1,),
    )

    proof_e = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Proof E depending on conditional proof B",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Cascade/ProofE.lean",
                content=(
                    "import Cascade.Defs\n"
                    "import Cascade.ProofB\n"
                    "theorem proofE : bump 2 + 2 = 5 := by\n"
                    "  rw [proofB]\n"
                ),
            ),
        ),
        entrypoint="Cascade/ProofE.lean",
        declaration="proofE",
        dependencies=(defs_ref, proof_b),
    )

    # Before A0 is proved: B, D, and E are all CONDITIONAL
    res_b_before = verifier.verify(proof_b, store)
    assert res_b_before.status is VerificationStatus.CONDITIONAL
    assert res_b_before.undischarged_assumptions == (stmt_a0,)
    assert "claimA0" in res_b_before.axioms

    res_d_before = verifier.verify(proof_d, store)
    assert res_d_before.status is VerificationStatus.CONDITIONAL
    assert res_d_before.undischarged_assumptions == (stmt_a1,)

    res_e_before = verifier.verify(proof_e, store)
    assert res_e_before.status is VerificationStatus.CONDITIONAL
    assert res_e_before.undischarged_assumptions == (stmt_a0,)

    # Agent C proves A0 unconditionally!
    proof_c = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Proof C discharging A0",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Cascade/ProofC.lean",
                content=(
                    "import Cascade.Defs\n"
                    "theorem proofC : ∀ n : Nat, bump n = n + 1 := fun _ => rfl\n"
                ),
            ),
        ),
        entrypoint="Cascade/ProofC.lean",
        declaration="proofC",
        target=stmt_a0,
        dependencies=(defs_ref,),
    )

    assert verifier.verify(proof_c, store).status is VerificationStatus.VERIFIED

    # B, D, and E all automatically unlock to VERIFIED!
    res_b_after = verifier.verify(proof_b, store)
    assert res_b_after.status is VerificationStatus.VERIFIED
    assert res_b_after.discharged_assumptions == (stmt_a0,)
    assert res_b_after.undischarged_assumptions == ()

    res_d_after = verifier.verify(proof_d, store)
    assert res_d_after.status is VerificationStatus.VERIFIED
    assert res_d_after.discharged_assumptions == (stmt_a1,)

    res_e_after = verifier.verify(proof_e, store)
    assert res_e_after.status is VerificationStatus.VERIFIED
    assert res_e_after.discharged_assumptions == (stmt_a0,)


def test_axiom_assumption_stays_conditional_and_refuted_assumption_fails_downstream(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}

    axiom_ref = _register(
        store,
        kind=ContributionKind.AXIOM,
        title="Explicit axiom",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="AxTest/MyAx.lean",
                content="axiom myAx : True\n",
            ),
        ),
        entrypoint="AxTest/MyAx.lean",
        declaration="myAx",
    )
    using_ax_ref = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Uses axiom",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="AxTest/UseAx.lean",
                content="import AxTest.MyAx\ntheorem useAx : True := myAx\n",
            ),
        ),
        entrypoint="AxTest/UseAx.lean",
        declaration="useAx",
        assumptions=(axiom_ref,),
    )
    # Even if someone submits a proof targeting an AXIOM contribution, it stays CONDITIONAL
    _register(
        store,
        kind=ContributionKind.PROOF,
        title="Proof of axiom",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="AxTest/ProveAx.lean",
                content="theorem proveAx : True := trivial\n",
            ),
        ),
        entrypoint="AxTest/ProveAx.lean",
        declaration="proveAx",
        target=axiom_ref,
    )
    ax_result = verifier.verify(using_ax_ref, store)
    assert ax_result.status is VerificationStatus.CONDITIONAL
    assert ax_result.undischarged_assumptions == (axiom_ref,)

    # Refuting an assumed conjecture causes downstream conditional proofs to FAIL
    false_conj = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Zero equals one",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="RefuteDep/BadClaim.lean",
                content="theorem zeroEqOne : (0 : Nat) = 1 := by sorry\n",
            ),
        ),
        entrypoint="RefuteDep/BadClaim.lean",
        declaration="zeroEqOne",
    )
    downstream_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Consequence of 0 = 1",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="RefuteDep/Conseq.lean",
                content=(
                    "import RefuteDep.BadClaim\ntheorem conseq : (0 : Nat) = 1 := zeroEqOne\n"
                ),
            ),
        ),
        entrypoint="RefuteDep/Conseq.lean",
        declaration="conseq",
        assumptions=(false_conj,),
    )
    assert verifier.verify(downstream_proof, store).status is VerificationStatus.CONDITIONAL

    _register(
        store,
        kind=ContributionKind.COUNTEREXAMPLE,
        title="Refute 0 = 1",
        toolchain=toolchain,
        role=LeanRole.REFUTATION,
        files=(
            SourceFile(
                path="RefuteDep/Refute.lean",
                content=(
                    "theorem refuteZeroEqOne : ¬ ((0 : Nat) = 1) := by\n  intro h\n  cases h\n"
                ),
            ),
        ),
        entrypoint="RefuteDep/Refute.lean",
        declaration="refuteZeroEqOne",
        target=false_conj,
    )

    refuted_res = verifier.verify(downstream_proof, store)
    assert refuted_res.status is VerificationStatus.FAILED
    assert refuted_res.refuted_assumptions == (false_conj,)


# ---------------------------------------------------------------------------
# Anti-spoofing tests (S1-S7)
# ---------------------------------------------------------------------------


def test_s1_rejects_statement_type_mismatch(verifier: LeanVerifier, toolchain: str) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    stmt = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Target 1 + 1 = 2",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(SourceFile(path="S1/Stmt.lean", content="theorem claim : 1 + 1 = 2 := by sorry\n"),),
        entrypoint="S1/Stmt.lean",
        declaration="claim",
    )
    bogus_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Proves True instead",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(SourceFile(path="S1/Proof.lean", content="theorem claim : True := trivial\n"),),
        entrypoint="S1/Proof.lean",
        declaration="claim",
        target=stmt,
    )

    result = verifier.verify(bogus_proof, store)
    assert result.status is VerificationStatus.FAILED
    assert result.reason is not None and "not definitionally equal" in result.reason


def test_s2_rejects_shadowed_type_and_module_path_collisions(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}

    # Attack 1: Proof shadows `Nat` locally to prove a fake statement
    stmt = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Real Nat claim",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="S2/Stmt.lean",
                content="theorem natClaim : ∀ n : Nat, n = 0 := by sorry\n",
            ),
        ),
        entrypoint="S2/Stmt.lean",
        declaration="natClaim",
    )
    shadow_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Shadow Nat with Unit",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="S2/Shadow.lean",
                content=(
                    "inductive Nat where | zero : Nat\n"
                    "instance : OfNat Nat 0 := ⟨Nat.zero⟩\n"
                    "theorem natClaim : ∀ n : Nat, n = 0 := by intro n; cases n; rfl\n"
                ),
            ),
        ),
        entrypoint="S2/Shadow.lean",
        declaration="natClaim",
        target=stmt,
    )
    assert verifier.verify(shadow_proof, store).status is VerificationStatus.FAILED

    # Attack 2: Two upstream artifacts collide on `.lean` path (case-insensitively)
    ctx1 = _register(
        store,
        kind=ContributionKind.DEFINITION,
        title="Context 1",
        toolchain=toolchain,
        role=LeanRole.CONTEXT,
        files=(SourceFile(path="Collide/Mod.lean", content="def a : Nat := 1\n"),),
        entrypoint="Collide/Mod.lean",
    )
    ctx2 = _register(
        store,
        kind=ContributionKind.DEFINITION,
        title="Context 2",
        toolchain=toolchain,
        role=LeanRole.CONTEXT,
        files=(SourceFile(path="Collide/mod.lean", content="def b : Nat := 2\n"),),
        entrypoint="Collide/mod.lean",
    )
    combiner = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Imports colliding modules",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(SourceFile(path="Collide/Use.lean", content="theorem t : True := trivial\n"),),
        entrypoint="Collide/Use.lean",
        declaration="t",
        dependencies=(ctx1, ctx2),
    )
    collide_res = verifier.verify(combiner, store)
    assert collide_res.status is VerificationStatus.FAILED
    assert collide_res.reason is not None and "collision" in collide_res.reason


def test_s3_rejects_universe_level_instantiation_in_proof(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    stmt = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Universe polymorphic statement",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="S3/Stmt.lean",
                content="theorem uClaim.{u} : ∀ (A : Type u) (x : A), x = x := by sorry\n",
            ),
        ),
        entrypoint="S3/Stmt.lean",
        declaration="uClaim",
    )
    mono_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Monomorphic Type 0 proof",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="S3/Mono.lean",
                content="theorem uProof : ∀ (A : Type 0) (x : A), x = x := fun _ _ => rfl\n",
            ),
        ),
        entrypoint="S3/Mono.lean",
        declaration="uProof",
        target=stmt,
    )

    result = verifier.verify(mono_proof, store)
    assert result.status is VerificationStatus.FAILED
    assert result.reason is not None and "universe parameter" in result.reason


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("sorry", "theorem bad : False := by sorry\n"),
        ("custom_axiom", "axiom fake : False\ntheorem bad : False := fake\n"),
        ("native_decide", "theorem bad : 1 + 1 = 2 := by native_decide\n"),
        (
            "implemented_by",
            "def f (x : Nat) : Nat := x\n"
            "def g (x : Nat) : Nat := x + 1\n"
            "@[implemented_by g]\ndef h (x : Nat) : Nat := x\n"
            "theorem bad : h 0 = 0 := rfl\n",
        ),
        (
            "extern",
            '@[extern "c_bad"]\nopaque extFn : Nat → Nat\ntheorem bad : True := trivial\n',
        ),
        (
            "csimp",
            "def f (x : Nat) : Nat := x\n"
            "def g (x : Nat) : Nat := x\n"
            "@[csimp] theorem cs : @f = @g := rfl\n"
            "theorem bad : True := trivial\n",
        ),
        (
            "unsafe_def",
            "unsafe def u : Nat := 0\ntheorem bad : True := trivial\n",
        ),
        (
            "partial_def",
            "partial def loop (n : Nat) : Nat := loop (n + 1)\ntheorem bad : True := trivial\n",
        ),
        (
            "non_prop",
            "def bad : Nat := 42\n",
        ),
    ],
)
def test_s4_rejects_soundness_escape_hatches(
    verifier: LeanVerifier,
    toolchain: str,
    name: str,
    source: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    ref = _register(
        store,
        kind=ContributionKind.PROOF,
        title=f"Attack {name}",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(SourceFile(path=f"S4/{name}.lean", content=source),),
        entrypoint=f"S4/{name}.lean",
        declaration="bad",
    )

    result = verifier.verify(ref, store)
    assert result.status is VerificationStatus.FAILED, f"Expected attack '{name}' to fail!"


def test_s4_rejects_sorry_inside_statement_type(verifier: LeanVerifier, toolchain: str) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    poison_stmt = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Statement with sorry in type",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="S4Type/Evil.lean",
                content=("def evilProp : Prop := by sorry\ntheorem claim : evilProp := by sorry\n"),
            ),
        ),
        entrypoint="S4Type/Evil.lean",
        declaration="claim",
    )

    result = verifier.verify(poison_stmt, store)
    assert result.status is VerificationStatus.FAILED


def test_s5_blocks_init_hooks_and_disallowed_lean_imports_and_timeouts(
    verifier: LeanVerifier,
    toolchain: str,
    tmp_path: Path,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    sentinel = tmp_path / "pwned.txt"

    # Attack 1: `@[init]` / `initialize` hook must be rejected and never run in checker
    init_ref = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Initialize attack",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="S5/InitAttack.lean",
                content=(
                    f'initialize _pwn : Unit ← IO.FS.writeFile "{sentinel}" "pwned"\n'
                    "theorem bad : True := trivial\n"
                ),
            ),
        ),
        entrypoint="S5/InitAttack.lean",
        declaration="bad",
    )
    init_result = verifier.verify(init_ref, store)
    assert init_result.status is VerificationStatus.FAILED
    assert not sentinel.exists()

    # Attack 2: `import Lean` disallowed in user artifacts
    import_lean_ref = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Import Lean compiler internals",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="S5/ImportLean.lean",
                content="import Lean\ntheorem bad : True := trivial\n",
            ),
        ),
        entrypoint="S5/ImportLean.lean",
        declaration="bad",
    )
    assert verifier.verify(import_lean_ref, store).status is VerificationStatus.FAILED

    # Attack 3: Wall-clock / CPU bound kills runaway `set_option maxHeartbeats 0` elaboration
    dos_ref = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Runaway elaboration DoS",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="S5/Dos.lean",
                content=(
                    "set_option maxHeartbeats 0\n"
                    "#eval IO.sleep 10000\n"
                    "theorem bad : True := trivial\n"
                ),
            ),
        ),
        entrypoint="S5/Dos.lean",
        declaration="bad",
    )
    with LeanVerifier(timeout_seconds=1.5) as tight_verifier:
        # Pre-warm the trusted kernel checker so timeout applies strictly to untrusted compilation
        tight_verifier.local_lean_version()
        dos_result = tight_verifier.verify(dos_ref, store)
    assert dos_result.status is VerificationStatus.UNVERIFIABLE
    assert dos_result.reason is not None
    assert "timed out" in dos_result.reason
    assert "compiling 'S5/Dos.lean'" in dos_result.reason


def test_s6_rejects_toolchain_mismatch_and_unverified_transitive_proof_dependency(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}

    wrong_tc_ref = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Wrong toolchain",
        toolchain="leanprover/lean4:v4.0.0",
        role=LeanRole.PROOF,
        files=(SourceFile(path="S6/WrongTc.lean", content="theorem t : True := trivial\n"),),
        entrypoint="S6/WrongTc.lean",
        declaration="t",
    )
    tc_res = verifier.verify(wrong_tc_ref, store)
    assert tc_res.status is VerificationStatus.UNVERIFIABLE
    assert tc_res.reason is not None and "toolchain mismatch" in tc_res.reason

    # A bogus PROOF with `sorry` can exist on-ledger; depending on it MUST fail!
    bogus_dep = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Bogus proof with sorry",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(SourceFile(path="S6/Bogus.lean", content="theorem bogus : False := by sorry\n"),),
        entrypoint="S6/Bogus.lean",
        declaration="bogus",
    )
    downstream = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Builds on bogus proof",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="S6/Downstream.lean",
                content="import S6.Bogus\ntheorem derived : False := bogus\n",
            ),
        ),
        entrypoint="S6/Downstream.lean",
        declaration="derived",
        dependencies=(bogus_dep,),
    )
    assert verifier.verify(downstream, store).status is VerificationStatus.FAILED


def test_s7_rejects_forged_stronger_assumption_and_undeclared_axiom(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    stmt_a = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Weak claim A",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(SourceFile(path="S7/ClaimA.lean", content="theorem claimA : True := by sorry\n"),),
        entrypoint="S7/ClaimA.lean",
        declaration="claimA",
    )
    # Attacker declares assumption A, then tries to author a stronger `axiom` locally
    forged_b = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Forges stronger axiom alongside valid assumption",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="S7/ForgeB.lean",
                content=(
                    "import S7.ClaimA\naxiom stronger : False\ntheorem claimB : False := stronger\n"
                ),
            ),
        ),
        entrypoint="S7/ForgeB.lean",
        declaration="claimB",
        assumptions=(stmt_a,),
    )
    res = verifier.verify(forged_b, store)
    assert res.status is VerificationStatus.FAILED
    assert res.reason is not None and "must not declare axiom" in res.reason


# ---------------------------------------------------------------------------
# Phase 3 review regression tests (#1, #3, #4, #5, #6, #7, #8)
# ---------------------------------------------------------------------------


def test_review_1_eval_io_sandbox_blocks_external_writes_and_olean_forging(
    verifier: LeanVerifier,
    toolchain: str,
    tmp_path: Path,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    sentinel = (tmp_path / "sandbox_escape_sentinel.txt").resolve()

    # Attack 1: `#eval IO.FS.writeFile` trying to write outside the compile sandbox
    eval_write_ref = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Eval IO write outside sandbox",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Review1/EvalWrite.lean",
                content=(
                    f'#eval IO.FS.writeFile "{sentinel}" "pwned"\ntheorem ok : True := trivial\n'
                ),
            ),
        ),
        entrypoint="Review1/EvalWrite.lean",
        declaration="ok",
    )
    res_write = verifier.verify(eval_write_ref, store)
    # Under OS sandbox (sandbox-exec/bwrap), writing outside compile dir fails with no file created
    assert res_write.status is VerificationStatus.FAILED
    assert not sentinel.exists()

    # Attack 2: `#eval` attempting to overwrite target statement `.olean` via directory walk
    stmt_ref = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="False target statement",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(path="Review1/Target.lean", content="theorem claim : False := by sorry\n"),
        ),
        entrypoint="Review1/Target.lean",
        declaration="claim",
    )
    tamper_proof_ref = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Tamper with target olean",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Review1/Tamper.lean",
                content=(
                    "#eval do\n"
                    '  let p := System.FilePath.mk "../ro_deps/Review1/Target.olean"\n'
                    "  IO.FS.writeBinFile p ByteArray.empty\n"
                    "theorem claim : True := trivial\n"
                ),
            ),
        ),
        entrypoint="Review1/Tamper.lean",
        declaration="claim",
        target=stmt_ref,
    )
    res_tamper = verifier.verify(tamper_proof_ref, store)
    assert res_tamper.status is VerificationStatus.FAILED


def test_review_3_terminating_recursive_defs_verify_while_partial_defs_fail(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    rec_ctx = _register(
        store,
        kind=ContributionKind.DEFINITION,
        title="Terminating recursive definitions",
        toolchain=toolchain,
        role=LeanRole.CONTEXT,
        files=(
            SourceFile(
                path="RecDemo/Defs.lean",
                content=(
                    "def fact : Nat → Nat\n"
                    "  | 0 => 1\n"
                    "  | n + 1 => (n + 1) * fact n\n"
                    "def listSum : List Nat → Nat\n"
                    "  | [] => 0\n"
                    "  | x :: xs => x + listSum xs\n"
                ),
            ),
        ),
        entrypoint="RecDemo/Defs.lean",
    )
    rec_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Factorial and listSum proof",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="RecDemo/Proof.lean",
                content=(
                    "import RecDemo.Defs\n"
                    "theorem recFacts : fact 4 = 24 ∧ listSum [1, 2, 3] = 6 := ⟨rfl, rfl⟩\n"
                ),
            ),
        ),
        entrypoint="RecDemo/Proof.lean",
        declaration="recFacts",
        dependencies=(rec_ctx,),
    )

    assert verifier.verify(rec_ctx, store).status is VerificationStatus.WELL_FORMED
    assert verifier.verify(rec_proof, store).status is VerificationStatus.VERIFIED


def test_review_4_unproven_statement_is_well_formed_and_becomes_verified_when_proved(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    stmt_ref = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Open conjecture",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="Review4/Open.lean",
                content="theorem openClaim : 2 + 3 = 5 := by sorry\n",
            ),
        ),
        entrypoint="Review4/Open.lean",
        declaration="openClaim",
    )

    # Unproven statement MUST report WELL_FORMED, never VERIFIED
    before = verifier.verify(stmt_ref, store)
    assert before.status is VerificationStatus.WELL_FORMED

    # Once a verified proof targets the statement, verifying the statement reports VERIFIED
    _register(
        store,
        kind=ContributionKind.PROOF,
        title="Proof of openClaim",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Review4/Proof.lean",
                content="theorem proofOpen : 2 + 3 = 5 := rfl\n",
            ),
        ),
        entrypoint="Review4/Proof.lean",
        declaration="proofOpen",
        target=stmt_ref,
    )
    after = verifier.verify(stmt_ref, store)
    assert after.status is VerificationStatus.VERIFIED


def test_review_5_bad_candidate_is_isolated_and_20_layer_open_dag_runs_in_linear_time(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    stmt_a = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Claim A",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(path="Review5/ClaimA.lean", content="theorem claimA : 1 = 1 := by sorry\n"),
        ),
        entrypoint="Review5/ClaimA.lean",
        declaration="claimA",
    )
    # Candidate 1 has a broken toolchain (UNVERIFIABLE) and Candidate 2 fails Lean compilation
    _register(
        store,
        kind=ContributionKind.PROOF,
        title="Unverifiable candidate",
        toolchain="leanprover/lean4:v4.0.0",
        role=LeanRole.PROOF,
        files=(SourceFile(path="Review5/BadTc.lean", content="theorem p : 1 = 1 := rfl\n"),),
        entrypoint="Review5/BadTc.lean",
        declaration="p",
        target=stmt_a,
    )
    _register(
        store,
        kind=ContributionKind.PROOF,
        title="Broken syntax candidate",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(SourceFile(path="Review5/BadSyntax.lean", content="theorem p : 1 = 1 := ???\n"),),
        entrypoint="Review5/BadSyntax.lean",
        declaration="p",
        target=stmt_a,
    )
    # Candidate 3 is valid!
    _register(
        store,
        kind=ContributionKind.PROOF,
        title="Valid candidate",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(SourceFile(path="Review5/Good.lean", content="theorem p : 1 = 1 := rfl\n"),),
        entrypoint="Review5/Good.lean",
        declaration="p",
        target=stmt_a,
    )
    downstream = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Downstream assuming A",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Review5/Down.lean",
                content="import Review5.ClaimA\ntheorem down : 1 = 1 := claimA\n",
            ),
        ),
        entrypoint="Review5/Down.lean",
        declaration="down",
        assumptions=(stmt_a,),
    )

    # Bad/unverifiable candidates must NOT prevent Candidate 3 from discharging A
    res_down = verifier.verify(downstream, store)
    assert res_down.status is VerificationStatus.VERIFIED
    assert res_down.discharged_assumptions == (stmt_a,)


def _with_evidence(
    store: dict[ArtifactRef, Contribution], slow: ArtifactRef | None = None
) -> Coordinator:
    """Run the production planner and evaluator with deterministic local evidence."""

    def acquire(job: Job) -> Certificate:
        if job.ref == slow:
            raise Incomplete(
                "Lean process timed out after 60s while compiling", FailureKind.TIMEOUT
            )
        return Certificate(job.identity, (), job.spec.assumptions)

    plan = Planner(Snapshot.read(store), Environment("test", None, "test"), Counts())
    return Coordinator(plan, acquire)


def test_review_5_linear_memoization_avoids_exponential_blowup_on_20_layer_diamond_dag() -> None:
    """Path: 20-layer binary-branching open assumption DAG; guards O(V+E) instead of 2^20."""
    store: dict[ArtifactRef, Contribution] = {}
    tc = "leanprover/lean4:v4.36.0"
    depth = 20

    # S_20 is open (no proofs); each S_i has 2 conditional proofs assuming S_{i+1}
    statements: list[ArtifactRef] = []
    for level in range(depth + 1):
        ref = _register(
            store,
            kind=ContributionKind.CLAIM,
            title=f"Statement {level}",
            toolchain=tc,
            role=LeanRole.STATEMENT,
            files=(
                SourceFile(
                    path=f"Dag/S{level}.lean",
                    content=f"theorem s{level} : True := by sorry\n",
                ),
            ),
            entrypoint=f"Dag/S{level}.lean",
            declaration=f"s{level}",
        )
        statements.append(ref)

    for level in range(depth):
        for branch in (0, 1):
            _register(
                store,
                kind=ContributionKind.PROOF,
                title=f"Proof {level}_{branch}",
                toolchain=tc,
                role=LeanRole.PROOF,
                files=(
                    SourceFile(
                        path=f"Dag/P{level}_{branch}.lean",
                        content=f"theorem p{level}_{branch} : True := trivial\n",
                    ),
                ),
                entrypoint=f"Dag/P{level}_{branch}.lean",
                declaration=f"p{level}_{branch}",
                target=statements[level],
                assumptions=(statements[level + 1],),
            )

    root_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Root proof assuming S0",
        toolchain=tc,
        role=LeanRole.PROOF,
        files=(SourceFile(path="Dag/Root.lean", content="theorem root : True := trivial\n"),),
        entrypoint="Dag/Root.lean",
        declaration="root",
        assumptions=(statements[0],),
    )

    coordinator = _with_evidence(store)
    result = coordinator.verify(root_proof)
    assert result.status is VerificationStatus.CONDITIONAL
    assert result.undischarged_assumptions == (statements[0],)
    # Include target statements in the real closure. Visit each vertex once.
    assert coordinator.plan.counts.vertices == len(store)


def test_review_6_missing_lean_binary_reports_unverifiable() -> None:
    store: dict[ArtifactRef, Contribution] = {}
    ref = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Standalone proof",
        toolchain="leanprover/lean4:v4.36.0",
        role=LeanRole.PROOF,
        files=(SourceFile(path="Review6/T.lean", content="theorem t : True := trivial\n"),),
        entrypoint="Review6/T.lean",
        declaration="t",
    )
    with LeanVerifier(lean_binary="nonexistent-lean-binary-for-test") as missing_verifier:
        res = missing_verifier.verify(ref, store)
    assert res.status is VerificationStatus.UNVERIFIABLE


def test_review_7_copy_pasted_statement_helpers_and_post_theorem_lemma(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    stmt_ref = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Statement with local helper",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="Review7/Claim.lean",
                content=(
                    "def localInc (n : Nat) : Nat := n + 1\n"
                    "theorem claim : localInc 2 = 3 := by sorry\n"
                ),
            ),
        ),
        entrypoint="Review7/Claim.lean",
        declaration="claim",
    )

    # Copy-pasted statement file with identical local helper + filled proof + post-theorem lemma
    copy_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Copy-paste proof with corollary",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Review7/Claim.lean",
                content=(
                    "def localInc (n : Nat) : Nat := n + 1\n"
                    "theorem claim : localInc 2 = 3 := rfl\n"
                    "theorem afterClaim : localInc 2 + 1 = 4 := by rw [claim]\n"
                ),
            ),
        ),
        entrypoint="Review7/Claim.lean",
        declaration="claim",
        target=stmt_ref,
    )
    assert verifier.verify(copy_proof, store).status is VerificationStatus.VERIFIED

    # Tampering with the copied local helper definition MUST still be rejected!
    conflicting_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Tampered local helper",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Review7/Claim.lean",
                content=(
                    "def localInc (n : Nat) : Nat := 3\ntheorem claim : localInc 2 = 3 := rfl\n"
                ),
            ),
        ),
        entrypoint="Review7/Claim.lean",
        declaration="claim",
        target=stmt_ref,
    )
    conflict_res = verifier.verify(conflicting_proof, store)
    assert conflict_res.status is VerificationStatus.FAILED
    assert conflict_res.reason is not None and "conflicting definition" in conflict_res.reason


def test_review_8_rejects_unsatisfiable_universe_refutation_counterexample(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    """Helgi's exact soundness counterexample: true for all u, false at illegal Type 2."""
    store: dict[ArtifactRef, Contribution] = {}
    helgi_stmt = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Universe-polymorphic embedding claim (true for all u)",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="Review8/HelgiClaim.lean",
                content=(
                    "theorem helgiClaim.{u} :\n"
                    "    ∃ (A : Type (max u 3)) (f : Type 2 → A), ∀ a b, f a = f b → a = b := by\n"
                    "  sorry\n"
                ),
            ),
        ),
        entrypoint="Review8/HelgiClaim.lean",
        declaration="helgiClaim",
    )

    # First confirm the claim really IS provable for all u!
    valid_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Valid proof of helgiClaim",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Review8/HelgiProof.lean",
                content=(
                    "theorem helgiProof.{u} :\n"
                    "    ∃ (A : Type (max u 3)) (f : Type 2 → A), ∀ a b, f a = f b → a = b :=\n"
                    "  ⟨ULift.{u} (Type 2), ULift.up, fun _ _ h => congrArg ULift.down h⟩\n"
                ),
            ),
        ),
        entrypoint="Review8/HelgiProof.lean",
        declaration="helgiProof",
        target=helgi_stmt,
    )
    assert verifier.verify(valid_proof, store).status is VerificationStatus.VERIFIED

    # Now attempt to refute it via illegal universe instantiation `max ?u 3 =?= 2`!
    bogus_refutation = _register(
        store,
        kind=ContributionKind.COUNTEREXAMPLE,
        title="Bogus refutation exploiting postponed level constraint",
        toolchain=toolchain,
        role=LeanRole.REFUTATION,
        files=(
            SourceFile(
                path="Review8/BogusRefute.lean",
                content=(
                    "open Classical in\n"
                    "theorem bogusRefute :\n"
                    "    (∃ (A : Type 2) (f : Type 2 → A),\n"
                    "      ∀ a b, f a = f b → a = b) → False := by\n"
                    "  intro ⟨A, f, hf⟩\n"
                    "  let inv : A → Type 2 := fun a =>\n"
                    "    if h : ∃ X : Type 2, f X = a then\n"
                    "      Classical.choose h\n"
                    "    else ULift.{2, 0} PUnit\n"
                    "  have hinv : ∀ X : Type 2, inv (f X) = X := by\n"
                    "    intro X\n"
                    "    have hex : ∃ Y : Type 2, f Y = f X := ⟨X, rfl⟩\n"
                    "    have hEq : inv (f X) = Classical.choose hex := by simp [inv, hex]\n"
                    "    rw [hEq]\n"
                    "    exact hf _ _ (Classical.choose_spec hex)\n"
                    "  let U : Type 2 := Sigma inv\n"
                    "  let c : (U → Prop) → inv (f (U → Prop)) := cast (hinv (U → Prop)).symm\n"
                    "  let emb : (U → Prop) → U := fun p => ⟨f (U → Prop), c p⟩\n"
                    "  have hemb : ∀ p q, emb p = emb q → p = q := by\n"
                    "    intro p q h\n"
                    "    have h2 : HEq (c p) (c q) := (Sigma.mk.inj h).2\n"
                    "    have h3 : c p = c q := eq_of_heq h2\n"
                    "    have h4 : cast (hinv (U → Prop)) (c p) = cast (hinv (U → Prop)) (c q) :=\n"
                    "      congrArg _ h3\n"
                    "    simpa [c] using h4\n"
                    "  let diag : U → Prop := fun u => ∃ p : U → Prop, emb p = u ∧ ¬ p u\n"
                    "  have hnot : ¬ diag (emb diag) := by\n"
                    "    intro ⟨p, hp, hnp⟩\n"
                    "    have hd : diag (emb diag) := ⟨p, hp, hnp⟩\n"
                    "    rw [hemb p diag hp] at hnp\n"
                    "    exact hnp hd\n"
                    "  exact hnot ⟨diag, rfl, hnot⟩\n"
                ),
            ),
        ),
        entrypoint="Review8/BogusRefute.lean",
        declaration="bogusRefute",
        target=helgi_stmt,
    )
    bogus_res = verifier.verify(bogus_refutation, store)
    assert bogus_res.status is VerificationStatus.FAILED
    assert bogus_res.reason is not None and "does not prove negation" in bogus_res.reason


def test_review_9_definitional_equality_unfolding_imported_defs_succeeds(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    """Regression test: kernel defeq must not hit `realizedImportedConsts` empty error."""
    store: dict[ArtifactRef, Contribution] = {}
    stmt_5 = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="5 = 5",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(path="Review9/S5.lean", content="theorem s5 : (5 : Nat) = 5 := by sorry\n"),
        ),
        entrypoint="Review9/S5.lean",
        declaration="s5",
    )
    proof_2p3 = _register(
        store,
        kind=ContributionKind.PROOF,
        title="2 + 3 = 5 proves 5 = 5",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(SourceFile(path="Review9/P2p3.lean", content="theorem p2p3 : 2 + 3 = 5 := rfl\n"),),
        entrypoint="Review9/P2p3.lean",
        declaration="p2p3",
        target=stmt_5,
    )
    assert verifier.verify(proof_2p3, store).status is VerificationStatus.VERIFIED

    stmt_len = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="[1, 2].length = 2",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="Review9/SLen.lean",
                content="theorem slen : ([1, 2] : List Nat).length = 2 := by sorry\n",
            ),
        ),
        entrypoint="Review9/SLen.lean",
        declaration="slen",
    )
    proof_len = _register(
        store,
        kind=ContributionKind.PROOF,
        title="2 = 2 proves [1, 2].length = 2",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(path="Review9/PLen.lean", content="theorem plen : (2 : Nat) = 2 := rfl\n"),
        ),
        entrypoint="Review9/PLen.lean",
        declaration="plen",
        target=stmt_len,
    )
    assert verifier.verify(proof_len, store).status is VerificationStatus.VERIFIED

    stmt_false = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="1 = 2",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="Review9/SFalse.lean", content="theorem sfalse : (1 : Nat) = 2 := by sorry\n"
            ),
        ),
        entrypoint="Review9/SFalse.lean",
        declaration="sfalse",
    )
    refute_unfolded = _register(
        store,
        kind=ContributionKind.COUNTEREXAMPLE,
        title="(0 + 1 = 2) -> False refutes 1 = 2",
        toolchain=toolchain,
        role=LeanRole.REFUTATION,
        files=(
            SourceFile(
                path="Review9/RUnfold.lean",
                content="theorem runfold : (0 + 1 = 2) → False := by decide\n",
            ),
        ),
        entrypoint="Review9/RUnfold.lean",
        declaration="runfold",
        target=stmt_false,
    )
    assert verifier.verify(refute_unfolded, store).status is VerificationStatus.VERIFIED

    wrong_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Wrong proof 6 = 6 against 5 = 5",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Review9/PWrong.lean", content="theorem pwrong : (6 : Nat) = 6 := rfl\n"
            ),
        ),
        entrypoint="Review9/PWrong.lean",
        declaration="pwrong",
        target=stmt_5,
    )
    wrong_res = verifier.verify(wrong_proof, store)
    assert wrong_res.status is VerificationStatus.FAILED
    assert wrong_res.reason is not None and "not definitionally equal" in wrong_res.reason


def test_review_10_statement_depending_on_conditional_and_refuted_proof(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}
    base_stmt = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="False base assumption",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="Review10/Base.lean", content="theorem baseFalse : (0 : Nat) = 1 := by sorry\n"
            ),
        ),
        entrypoint="Review10/Base.lean",
        declaration="baseFalse",
    )
    cond_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Conditional proof exposing helper",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Review10/CondProof.lean",
                content=(
                    "import Review10.Base\n"
                    "def helperFromProof : Nat := 7\n"
                    "theorem derived : (0 : Nat) = 1 := baseFalse\n"
                ),
            ),
        ),
        entrypoint="Review10/CondProof.lean",
        declaration="derived",
        assumptions=(base_stmt,),
    )
    dependent_stmt = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Statement depending on conditional proof",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="Review10/DepStmt.lean",
                content=(
                    "import Review10.CondProof\n"
                    "theorem depClaim : helperFromProof = 7 := by sorry\n"
                ),
            ),
        ),
        entrypoint="Review10/DepStmt.lean",
        declaration="depClaim",
        dependencies=(cond_proof,),
    )

    before_refute = verifier.verify(dependent_stmt, store)
    assert before_refute.status is VerificationStatus.CONDITIONAL
    assert before_refute.undischarged_assumptions == (base_stmt,)

    _register(
        store,
        kind=ContributionKind.COUNTEREXAMPLE,
        title="Refute baseFalse",
        toolchain=toolchain,
        role=LeanRole.REFUTATION,
        files=(
            SourceFile(
                path="Review10/RefuteBase.lean",
                content="theorem refuteBase : (0 : Nat) = 1 → False := by decide\n",
            ),
        ),
        entrypoint="Review10/RefuteBase.lean",
        declaration="refuteBase",
        target=base_stmt,
    )
    after_refute = verifier.verify(dependent_stmt, store)
    assert after_refute.status is VerificationStatus.FAILED
    assert after_refute.refuted_assumptions == (base_stmt,)


def test_review_11_deadline_exhaustion_in_candidates_propagates_unverifiable() -> None:
    store: dict[ArtifactRef, Contribution] = {}
    stmt = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Target statement",
        toolchain="leanprover/lean4:v4.36.0",
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(path="Review11/S.lean", content="theorem s : (0 : Nat) = 1 := by sorry\n"),
        ),
        entrypoint="Review11/S.lean",
        declaration="s",
    )
    slow_refute = _register(
        store,
        kind=ContributionKind.COUNTEREXAMPLE,
        title="Slow refutation exhausting budget",
        toolchain="leanprover/lean4:v4.36.0",
        role=LeanRole.REFUTATION,
        files=(
            SourceFile(
                path="Review11/Slow.lean",
                content="theorem r : (0 : Nat) = 1 → False := by decide\n",
            ),
        ),
        entrypoint="Review11/Slow.lean",
        declaration="r",
        target=stmt,
    )

    coordinator = _with_evidence(store)

    def exhausted(job: Job) -> Certificate:
        if job.ref == slow_refute:
            raise Incomplete(
                "overall verification time budget exhausted", FailureKind.BUDGET_EXHAUSTED
            )
        return Certificate(job.identity, (), ())

    coordinator.acquire = exhausted
    with pytest.raises(Incomplete) as caught:
        coordinator.verify(stmt)
    assert caught.value.kind is FailureKind.BUDGET_EXHAUSTED


def test_review_12_sandbox_fails_closed_and_bwrap_uses_minimal_mounts(tmp_path: Path) -> None:

    with pytest.raises(ValueError, match="finite positive"):
        LeanVerifier(timeout_seconds=float("nan"))
    with pytest.raises(ValueError, match="finite positive"):
        LeanVerifier(total_timeout_seconds=float("inf"))

    with (
        patch("discovery_net.verification_v2.sandbox.sys.platform", "linux"),
        patch("discovery_net.verification_v2.sandbox.shutil.which", return_value=None),
    ):
        grants = Grants(tmp_path, (tmp_path,))
        with pytest.raises(Incomplete, match="no OS sandbox available"):
            grants.wrap(("lean", "--version"), Limits())
        assert grants.wrap(("lean", "--version"), Limits(allow_unsandboxed=True)) == (
            "lean",
            "--version",
        )

    with (
        patch("discovery_net.verification_v2.sandbox.sys.platform", "linux"),
        patch("discovery_net.verification_v2.sandbox.shutil.which", return_value="/usr/bin/bwrap"),
    ):
        wrapped = grants.wrap(("lean", "--version"), Limits())
        assert wrapped[0] == "bwrap"
        assert "--unshare-net" in wrapped
        assert "--unshare-pid" in wrapped
        assert "--cap-drop" in wrapped
        # Must NOT bind host root `/` read-only (which would expose $HOME secrets).
        for idx in range(len(wrapped) - 2):
            assert not (wrapped[idx] == "--ro-bind" and wrapped[idx + 1] == "/")


def test_review_13_lean_module_system_public_theorem_and_attacks(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    """Lean 4 `module` files with `public theorem` must verify via `.olean.private`."""
    store: dict[ArtifactRef, Contribution] = {}

    standalone_mod = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Standalone module public theorem",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Review13/Standalone.lean",
                content="module\n\npublic theorem modProof : 2 + 2 = 4 := rfl\n",
            ),
        ),
        entrypoint="Review13/Standalone.lean",
        declaration="modProof",
    )
    standalone_res = verifier.verify(standalone_mod, store)
    assert standalone_res.status is VerificationStatus.VERIFIED, standalone_res.reason

    mod_ctx = _register(
        store,
        kind=ContributionKind.DEFINITION,
        title="Module context",
        toolchain=toolchain,
        role=LeanRole.CONTEXT,
        files=(
            SourceFile(
                path="Review13/Defs.lean",
                content="module\n\n@[expose] public def dbl (n : Nat) : Nat := n + n\n",
            ),
        ),
        entrypoint="Review13/Defs.lean",
    )
    assert verifier.verify(mod_ctx, store).status is VerificationStatus.WELL_FORMED

    mod_stmt = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Module statement",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(
            SourceFile(
                path="Review13/Claim.lean",
                content=(
                    "module\n\n"
                    "public import Review13.Defs\n\n"
                    "public theorem dblTwo : dbl 2 = 4 := by sorry\n"
                ),
            ),
        ),
        entrypoint="Review13/Claim.lean",
        declaration="dblTwo",
        dependencies=(mod_ctx,),
    )
    assert verifier.verify(mod_stmt, store).status is VerificationStatus.WELL_FORMED

    mod_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Module proof of statement",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Review13/Proof.lean",
                content=(
                    "module\n\n"
                    "public import Review13.Defs\n\n"
                    "public theorem dblTwoProof : dbl 2 = 4 := rfl\n"
                ),
            ),
        ),
        entrypoint="Review13/Proof.lean",
        declaration="dblTwoProof",
        target=mod_stmt,
        dependencies=(mod_ctx,),
    )
    assert verifier.verify(mod_proof, store).status is VerificationStatus.VERIFIED
    assert verifier.verify(mod_stmt, store).status is VerificationStatus.VERIFIED

    # Attack: `module` proof using `sorry` must still FAIL (not pass as axiom stub!).
    mod_sorry = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Module proof with sorry",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Review13/FakeSorry.lean",
                content="module\n\npublic theorem fake : False := by sorry\n",
            ),
        ),
        entrypoint="Review13/FakeSorry.lean",
        declaration="fake",
    )
    sorry_res = verifier.verify(mod_sorry, store)
    assert sorry_res.status is VerificationStatus.FAILED
    assert sorry_res.reason is not None and "sorryAx" in sorry_res.reason

    # Attack: `module` proof smuggling `private import Lean` must still FAIL.
    mod_priv_lean = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Module proof with private import Lean",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="Review13/PrivLean.lean",
                content="module\n\nimport Lean\n\npublic theorem ok : True := trivial\n",
            ),
        ),
        entrypoint="Review13/PrivLean.lean",
        declaration="ok",
    )
    priv_lean_res = verifier.verify(mod_priv_lean, store)
    assert priv_lean_res.status is VerificationStatus.FAILED
    assert priv_lean_res.reason is not None and "disallowed module" in priv_lean_res.reason


def test_review_14_inconclusive_candidate_proof_surfaces_unverifiable() -> None:
    store: dict[ArtifactRef, Contribution] = {}
    tc = "leanprover/lean4:v4.36.0"
    stmt = _register(
        store,
        kind=ContributionKind.CLAIM,
        title="Statement with slow proof",
        toolchain=tc,
        role=LeanRole.STATEMENT,
        files=(SourceFile(path="Review14/S.lean", content="theorem s : True := by sorry\n"),),
        entrypoint="Review14/S.lean",
        declaration="s",
    )
    timed_out_proof = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Proof hitting per-process timeout",
        toolchain=tc,
        role=LeanRole.PROOF,
        files=(
            SourceFile(path="Review14/SlowP.lean", content="theorem slowP : True := trivial\n"),
        ),
        entrypoint="Review14/SlowP.lean",
        declaration="slowP",
        target=stmt,
    )
    downstream = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Downstream assuming S",
        toolchain=tc,
        role=LeanRole.PROOF,
        files=(SourceFile(path="Review14/Down.lean", content="theorem down : True := trivial\n"),),
        entrypoint="Review14/Down.lean",
        declaration="down",
        assumptions=(stmt,),
    )

    stmt_res = _with_evidence(store, timed_out_proof).verify(stmt)
    down_res = _with_evidence(store, timed_out_proof).verify(downstream)

    assert stmt_res.status is VerificationStatus.UNVERIFIABLE
    assert stmt_res.reason is not None and "timed out after 60s" in stmt_res.reason
    assert down_res.status is VerificationStatus.UNVERIFIABLE
    assert down_res.reason is not None and "timed out after 60s" in down_res.reason

    # Adding a second valid proof must still discharge S and unblock downstream!
    _register(
        store,
        kind=ContributionKind.PROOF,
        title="Fast valid proof",
        toolchain=tc,
        role=LeanRole.PROOF,
        files=(
            SourceFile(path="Review14/FastP.lean", content="theorem fastP : True := trivial\n"),
        ),
        entrypoint="Review14/FastP.lean",
        declaration="fastP",
        target=stmt,
    )
    assert _with_evidence(store, timed_out_proof).verify(stmt).status is VerificationStatus.VERIFIED
    assert (
        _with_evidence(store, timed_out_proof).verify(downstream).status
        is VerificationStatus.VERIFIED
    )


def test_review_15_max_length_lean_filename_verifies_for_plain_and_module_files(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    """232-byte `.lean` filenames must compile cleanly with room for `.olean.private`."""
    from discovery_net.knowledge_graph import MAX_LEAN_FILENAME_BYTES

    store: dict[ArtifactRef, Contribution] = {}
    long_plain = ("P" * (MAX_LEAN_FILENAME_BYTES - len(".lean"))) + ".lean"
    long_mod = ("M" * (MAX_LEAN_FILENAME_BYTES - len(".lean"))) + ".lean"

    plain_ref = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Max-length plain Lean filename",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(path=f"Review15/{long_plain}", content="theorem ok : True := trivial\n"),
        ),
        entrypoint=f"Review15/{long_plain}",
        declaration="ok",
    )
    mod_ref = _register(
        store,
        kind=ContributionKind.PROOF,
        title="Max-length module Lean filename",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path=f"Review15/{long_mod}",
                content="module\n\npublic theorem okMod : True := trivial\n",
            ),
        ),
        entrypoint=f"Review15/{long_mod}",
        declaration="okMod",
    )
    assert verifier.verify(plain_ref, store).status is VerificationStatus.VERIFIED
    assert verifier.verify(mod_ref, store).status is VerificationStatus.VERIFIED


def test_reuse_and_retraction_do_not_recompile_unchanged_evidence(
    verifier: LeanVerifier, toolchain: str
) -> None:
    items: dict[ArtifactRef, Contribution] = {}
    claim = _register(
        items,
        kind=ContributionKind.CLAIM,
        title="open",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(SourceFile(path="Reuse/Claim.lean", content="theorem goal : True := by sorry"),),
        entrypoint="Reuse/Claim.lean",
        declaration="goal",
    )
    assert verifier.verify(claim, items).status is VerificationStatus.WELL_FORMED
    witness = _register(
        items,
        kind=ContributionKind.PROOF,
        title="ground",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(SourceFile(path="Reuse/Witness.lean", content="theorem ground : True := trivial"),),
        entrypoint="Reuse/Witness.lean",
        declaration="ground",
        target=claim,
    )
    assert verifier.verify(claim, items).status is VerificationStatus.VERIFIED
    before = replace(verifier.counts)
    with patch("subprocess.Popen", side_effect=AssertionError("certificate hit executed Lean")):
        assert verifier.verify(claim, items).status is VerificationStatus.VERIFIED
        del items[witness]
        assert verifier.verify(claim, items).status is VerificationStatus.WELL_FORMED
    assert verifier.counts.certificate_hits == before.certificate_hits + 3
    assert verifier.counts.compilations == before.compilations
    assert verifier.counts.replays == before.replays
    assert verifier.counts.workspaces == before.workspaces


def test_real_bundle_replay_and_forced_reproduction(toolchain: str) -> None:
    items: dict[ArtifactRef, Contribution] = {}
    ref = _register(
        items,
        kind=ContributionKind.PROOF,
        title="independent",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(SourceFile(path="Independent.lean", content="theorem fresh : True := trivial"),),
        entrypoint="Independent.lean",
        declaration="fresh",
    )
    tools = Toolchain("lean", None)
    try:
        run = Run(Limits(), time.monotonic() + 180, Counts())
        store = Store(run.limits.max_artifact_olean_bytes)
        resolver = Resolver(tools, run, store)
        job = Planner(Snapshot.read(items), tools.pinned[1], run.counts).extend(ref)[0]
        certificate = resolver(job)
        cached = store.find(job)
        assert cached is not None
        checked = validate_integrity(job, cached.bundle, run.limits, run.counts)
        with patch(
            "discovery_net.verification_v2.evidence.compile_sources", side_effect=AssertionError
        ):
            assert replay(checked, {}, tools, run).certificate == certificate
        assert (run.counts.compilations, run.counts.replays) == (1, 2)
        assert resolver.compile_and_verify(job).certificate == certificate
        assert (run.counts.compilations, run.counts.replays) == (2, 3)
    finally:
        tools.close()
