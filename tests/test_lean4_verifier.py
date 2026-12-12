# End-to-end and adversarial anti-spoofing tests for Lean 4 verification.

from __future__ import annotations

import shutil
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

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
from discovery_net.verification import LeanVerifier, VerificationStatus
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
        kind=ContributionKind.CONJECTURE,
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
        kind=ContributionKind.THEOREM,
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
    assert ctx_result.status is VerificationStatus.VERIFIED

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
        kind=ContributionKind.CONJECTURE,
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
        kind=ContributionKind.THEOREM,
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
        kind=ContributionKind.CONJECTURE,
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
        kind=ContributionKind.CONJECTURE,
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
        kind=ContributionKind.LEMMA,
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
        kind=ContributionKind.PROOF_ATTEMPT,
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
        kind=ContributionKind.THEOREM,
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
        kind=ContributionKind.COROLLARY,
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
        kind=ContributionKind.THEOREM,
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
        kind=ContributionKind.THEOREM,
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
        kind=ContributionKind.THEOREM,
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
        kind=ContributionKind.CONJECTURE,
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
        kind=ContributionKind.PROOF_ATTEMPT,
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
        kind=ContributionKind.CONJECTURE,
        title="Target 1 + 1 = 2",
        toolchain=toolchain,
        role=LeanRole.STATEMENT,
        files=(SourceFile(path="S1/Stmt.lean", content="theorem claim : 1 + 1 = 2 := by sorry\n"),),
        entrypoint="S1/Stmt.lean",
        declaration="claim",
    )
    bogus_proof = _register(
        store,
        kind=ContributionKind.PROOF_ATTEMPT,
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
        kind=ContributionKind.CONJECTURE,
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
        kind=ContributionKind.PROOF_ATTEMPT,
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
        kind=ContributionKind.PROOF_ATTEMPT,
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
        kind=ContributionKind.CONJECTURE,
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
        kind=ContributionKind.PROOF_ATTEMPT,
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
        kind=ContributionKind.PROOF_ATTEMPT,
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
        kind=ContributionKind.CONJECTURE,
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
        kind=ContributionKind.PROOF_ATTEMPT,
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
        kind=ContributionKind.PROOF_ATTEMPT,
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
        kind=ContributionKind.PROOF_ATTEMPT,
        title="Runaway elaboration DoS",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(
            SourceFile(
                path="S5/Dos.lean",
                content=(
                    "set_option maxHeartbeats 0\n"
                    "def ack : Nat → Nat → Nat\n"
                    "  | 0, n => n + 1\n"
                    "  | m + 1, 0 => ack m 1\n"
                    "  | m + 1, n + 1 => ack m (ack (m + 1) n)\n"
                    "theorem bad : ack 4 2 = 0 := by decide\n"
                ),
            ),
        ),
        entrypoint="S5/Dos.lean",
        declaration="bad",
    )
    with LeanVerifier(timeout_seconds=1.5) as tight_verifier:
        dos_result = tight_verifier.verify(dos_ref, store)
    assert dos_result.status is VerificationStatus.FAILED


def test_s6_rejects_toolchain_mismatch_and_unverified_transitive_proof_dependency(
    verifier: LeanVerifier,
    toolchain: str,
) -> None:
    store: dict[ArtifactRef, Contribution] = {}

    wrong_tc_ref = _register(
        store,
        kind=ContributionKind.THEOREM,
        title="Wrong toolchain",
        toolchain="leanprover/lean4:v4.0.0",
        role=LeanRole.PROOF,
        files=(SourceFile(path="S6/WrongTc.lean", content="theorem t : True := trivial\n"),),
        entrypoint="S6/WrongTc.lean",
        declaration="t",
    )
    tc_res = verifier.verify(wrong_tc_ref, store)
    assert tc_res.status is VerificationStatus.FAILED
    assert tc_res.reason is not None and "toolchain mismatch" in tc_res.reason

    # A bogus PROOF with `sorry` can exist on-ledger; depending on it MUST fail!
    bogus_dep = _register(
        store,
        kind=ContributionKind.PROOF_ATTEMPT,
        title="Bogus proof with sorry",
        toolchain=toolchain,
        role=LeanRole.PROOF,
        files=(SourceFile(path="S6/Bogus.lean", content="theorem bogus : False := by sorry\n"),),
        entrypoint="S6/Bogus.lean",
        declaration="bogus",
    )
    downstream = _register(
        store,
        kind=ContributionKind.THEOREM,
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
        kind=ContributionKind.CONJECTURE,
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
        kind=ContributionKind.PROOF_ATTEMPT,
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
