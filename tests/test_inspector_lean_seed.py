"""The Inspector demo exercises real signed transactions and the local Lean verifier."""

import shutil
from contextlib import closing

import pytest

from discovery_net.inspector.lean_seed import lean_demo_service, lean_demo_snapshot
from discovery_net.inspector.seed import seed_ledger_snapshot
from discovery_net.node import (
    AppendOutcome,
    LocalArtifactLedger,
    TransactionCode,
    TransactionValidator,
)
from discovery_net.verification import LeanVerifier, VerificationStatus, snapshot_contributions
from discovery_net.wire import encode_transaction, parse_artifact_ref


def test_lean_demo_extends_the_signed_seed_with_valid_transactions() -> None:
    plain = seed_ledger_snapshot()
    snapshot = lean_demo_snapshot()
    assert snapshot == lean_demo_snapshot()
    assert snapshot.entries[: len(plain.entries)] == plain.entries
    assert snapshot.height == snapshot.entries[-1].height
    validator = TransactionValidator(expected_chain_id="discovery-net-demo")
    ledger = LocalArtifactLedger()
    for entry in snapshot.entries:
        result = validator.validate(encode_transaction(entry.transaction), ledger)
        assert result.code is TransactionCode.ACCEPTED
        ledger, outcome = ledger.append_transaction(entry)
        assert outcome is AppendOutcome.ACCEPTED


def test_lean_demo_shows_source_without_a_verdict_when_checks_are_disabled() -> None:
    with closing(lean_demo_service()) as service:
        checks = service.lean_snapshot()
        assert checks.indexed_height == service.node_snapshot().node.application_height
        assert not checks.enabled
        assert len(checks.items) == 9
        assert all(item.status is None for item in checks.items)
        dependent = next(item for item in checks.items if len(item.assumptions) == 2)
        contribution = service.contribution(parse_artifact_ref(dependent.artifact_ref))
        assert contribution is not None
        assert contribution.files[0].path == dependent.entrypoint
        assert "theorem evenSum" in contribution.files[0].content


@pytest.mark.skipif(shutil.which("lean") is None, reason="lean executable is not installed")
def test_parity_examples_show_how_new_evidence_affects_earlier_proofs() -> None:
    store = snapshot_contributions(lean_demo_snapshot())
    refs = {c.lean.declaration: ref for ref, c in store.items() if c.lean}
    with LeanVerifier() as verifier:
        if verifier.local_lean_version() != "4.36.0":
            pytest.skip("The demo pins Lean 4.36.0")
        before = {
            ref: c
            for ref, c in store.items()
            if ref not in {refs["proveDouble"], refs["oddSquare"]}
        }
        for name in ("fiveSquared", "doubleSquare"):
            assert verifier.verify(refs[name], before).status is VerificationStatus.CONDITIONAL
        results = {name: verifier.verify(ref, store) for name, ref in refs.items()}

    for name in ("doubleEven", "doubleSquare", "proveDouble", "oddSquare"):
        assert results[name].status is VerificationStatus.VERIFIED
    assert results["doubleSquare"].discharged_assumptions == (refs["doubleEven"],)
    assert results["squareEven"].status is VerificationStatus.FAILED
    assert results["fiveSquared"].status is VerificationStatus.FAILED
    assert results["fiveSquared"].refuted_assumptions == (refs["squareEven"],)
    assert results["onePair"].status is VerificationStatus.FAILED
    assert "not definitionally equal" in (results["onePair"].reason or "")
    assert results["productEven"].status is VerificationStatus.WELL_FORMED
    assert results["evenSum"].status is VerificationStatus.CONDITIONAL
    assert results["evenSum"].discharged_assumptions == (refs["doubleEven"],)
    assert results["evenSum"].undischarged_assumptions == (refs["productEven"],)
