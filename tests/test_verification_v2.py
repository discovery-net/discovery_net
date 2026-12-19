"""Exercise the standalone verifier entrypoint without an engine or a Lean installation."""

import subprocess
import sys
from pathlib import Path

import discovery_net
from discovery_net.verification_v2 import (
    Artifact,
    Kind,
    LimitExceeded,
    Ref,
    Source,
    VerificationContext,
    VerificationRequest,
    Verifier,
)


def test_request_selects_a_point_in_a_supplied_graph() -> None:
    pin = "leanprover/lean4:v4.36.0"
    statement = Source(
        "Claims/B.lean",
        "theorem succ_nonzero (n : Nat) : Nat.succ n ≠ 0 := by sorry\n".encode(),
    )
    claim = Artifact(
        ref=Ref("B"),
        kind=Kind.CLAIM,
        toolchain=pin,
        entrypoint=statement.path,
        declaration="succ_nonzero",
        sources=(statement,),
    )
    witness = Source(
        "Proofs/Eli.lean",
        "theorem independent (n : Nat) : Nat.succ n ≠ 0 := Nat.succ_ne_zero n\n".encode(),
    )
    proof = Artifact(
        ref=Ref("S"),
        kind=Kind.PROOF,
        toolchain=pin,
        entrypoint=witness.path,
        declaration="independent",
        sources=(witness,),
        target=claim.ref,
    )
    context = VerificationContext((claim, proof))
    about_claim = VerificationRequest(context=context, root=claim.ref)
    about_proof = VerificationRequest(context=context, root=proof.ref)
    alone = VerificationRequest(context=VerificationContext((claim,)), root=claim.ref)

    assert about_claim.context is about_proof.context
    assert about_claim.root == proof.target == alone.root
    assert about_proof.root != about_claim.root
    assert alone.context.artifacts == (claim,)
    assert context.artifacts == (claim, proof)


def test_entrypoint_allows_admission_failure_without_a_verdict() -> None:
    received: list[VerificationRequest] = []

    class Recorder:
        def verify(self, request: VerificationRequest) -> LimitExceeded:
            received.append(request)
            return LimitExceeded(stage="admission", cause="deadline")

    verifier: Verifier = Recorder()
    request = VerificationRequest(context=VerificationContext(()), root=Ref("B"))
    outcome = verifier.verify(request)

    assert received == [request]
    assert isinstance(outcome, LimitExceeded)
    assert outcome.stage == "admission"
    assert outcome.cause == "deadline"


def test_import_needs_only_the_standard_library() -> None:
    src = Path(__file__).parents[1] / "src"
    script = """
import sys
sys.path.insert(0, sys.argv[1])
from discovery_net.verification_v2 import VerificationRequest, Verifier
assert all(
    name == "discovery_net.verification_v2" or name.startswith("discovery_net.verification_v2.")
    for name in sys.modules if name.startswith("discovery_net.")
)
"""
    subprocess.run([sys.executable, "-I", "-S", "-c", script, str(src)], check=True)


def test_parent_preserves_graph_exports() -> None:
    from discovery_net import knowledge_graph

    expected = {
        "ArtifactRef",
        "Contribution",
        "ContributionKind",
        "ContributionRelation",
        "RelationKind",
    }
    assert set(discovery_net.__all__) == expected
    assert expected.issubset(dir(discovery_net))
    for name in expected:
        assert getattr(discovery_net, name) is getattr(knowledge_graph, name)
