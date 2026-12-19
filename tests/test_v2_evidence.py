"""Identity, lineage and retention checks using only synthetic execution."""

from dataclasses import replace

import pytest

from discovery_net.verification_v2.api import Engine, RunOptions, VerificationReport
from discovery_net.verification_v2.contracts import (
    Artifact,
    Discharge,
    Kind,
    Ref,
    Route,
    Source,
    VerificationContext,
    VerificationRequest,
)
from discovery_net.verification_v2.evidence import (
    Accepted,
    CheckedBinding,
    EvidenceResolver,
    Incomplete,
    Rejected,
    _input_digest,
)
from discovery_net.verification_v2.identity import artifact_digest, context_digest, selection_digest
from discovery_net.verification_v2.policy import Installation
from discovery_net.verification_v2.resources import Budget, BudgetExceeded, Limits
from discovery_net.verification_v2.storage import MemoryStore

_B = Artifact(
    ref=Ref("β"),
    kind=Kind.CLAIM,
    toolchain="leanprover/lean4:v4.36.0",
    entrypoint="B.lean",
    declaration="b",
    sources=(Source("B.lean", b"theorem b : True := by sorry\n"),),
)
_P = replace(
    _B,
    ref=Ref("P"),
    kind=Kind.PROOF,
    declaration="p",
    sources=(Source("B.lean", b"theorem p : True := True.intro\n"),),
    target=_B.ref,
)
_ROUTE = Route(
    Ref("Q"),
    (Discharge(Ref("Q"), _B.ref, _P.ref), Discharge(_P.ref, Ref("A"), Ref("S"))),
)
_SUCCESS = Accepted(b"\x11" * 32, b"\x22" * 32)
_INSTALLATION = Installation()


class _Double:
    def __init__(self) -> None:
        self.calls: list[tuple[Ref, tuple[CheckedBinding, ...]]] = []
        self.result: Accepted | Rejected | Incomplete = _SUCCESS
        self.last: Artifact | None = None

    def check(
        self, artifact: Artifact, inputs: tuple[CheckedBinding, ...], budget: Budget
    ) -> Accepted | Rejected | Incomplete:
        budget.charge()
        self.calls.append((artifact.ref, inputs))
        self.last = artifact
        return self.result


def _resolver(checker: _Double, capacity: int = 256) -> EvidenceResolver:
    return EvidenceResolver(
        checker, MemoryStore[Accepted | Rejected](capacity), installation=_INSTALLATION
    )


def test_canonical_identity_vectors() -> None:
    budget = Budget(Limits(), stage="test")
    assert artifact_digest(_B, budget).hex() == (
        "aa8b989459bd10ed15ec5963fb9db35726dbe96a203fcc4f38d3d363da60298f"
    )
    assert context_digest(VerificationContext((_B,))).hex() == (
        "c5df292af41296a0d8269ee04f1583b9597ec99b915435a2ff23e796d096dcc3"
    )
    assert selection_digest(_ROUTE).hex() == (
        "3ca82ad2749b6e6e10fdf29c51a856def2f3e22933f043d95a350d188105132e"
    )
    assert _input_digest(_B, (), budget, installation=_INSTALLATION).hex() == (
        "f8391bf9bee7a2fefc6f388f5e1328f3e3ebcbc8f10b9854b6a6e107a986577c"
    )
    accepted = _resolver(_Double()).resolve(_B, {}, budget=budget)
    assert accepted.instance is not None
    assert accepted.instance.hex() == (
        "9ce4925aadd9077ee7bdce5ce97fc11226d7d80d9c816fed7552a148f680ce0b"
    )


def test_unordered_values_have_one_identity_but_bind_typed_edges_and_exact_bytes() -> None:
    artifact = replace(
        _P,
        dependencies=(Ref("X"), Ref("Y")),
        assumptions=(Ref("A"), Ref("C")),
        sources=(*_P.sources, Source("Helper.lean", b"-- helper\n")),
    )
    permuted = replace(
        artifact,
        dependencies=artifact.dependencies[::-1],
        assumptions=artifact.assumptions[::-1],
        sources=artifact.sources[::-1],
    )
    digest = context_digest(VerificationContext((artifact, _B)))
    assert digest == context_digest(VerificationContext((_B, permuted)))
    for changed in (
        replace(artifact, ref=Ref("P2")),
        replace(artifact, kind=Kind.REFUTATION),
        replace(artifact, dependencies=artifact.assumptions, assumptions=artifact.dependencies),
        replace(artifact, target=None),
        replace(artifact, declaration="other"),
        replace(artifact, entrypoint="Helper.lean"),
        replace(artifact, toolchain="other"),
        replace(artifact, sources=(*_P.sources, Source("Helper.lean", b"-- helper\r\n"))),
        replace(artifact, sources=(*_P.sources, Source("Other.lean", b"-- helper\n"))),
    ):
        assert digest != context_digest(VerificationContext((changed, _B)))


def test_invalid_and_ambiguous_selections_have_no_public_digest() -> None:
    digest = selection_digest(_ROUTE)
    assert digest == selection_digest(replace(_ROUTE, discharges=_ROUTE.discharges[::-1]))
    assert digest != selection_digest(replace(_ROUTE, root_witness=Ref("R")))
    assert digest != selection_digest(replace(_ROUTE, discharges=_ROUTE.discharges[:1]))
    with pytest.raises(ValueError, match="malformed_envelope"):
        selection_digest(replace(_ROUTE, discharges=_ROUTE.discharges * 2))
    with pytest.raises(ValueError, match="duplicate_ref"):
        context_digest(VerificationContext((_B, _B)))


def test_bindings_precede_lookup_and_commit_transitively_to_the_current_inputs() -> None:
    checker = _Double()
    resolver = _resolver(checker)
    budget = Budget(Limits(), stage="test")
    consumer = replace(_P, ref=Ref("D"), dependencies=(_P.ref,), target=None)
    first = resolver.resolve(_B, {}, budget=budget)
    proof = resolver.resolve(_P, {_B.ref: first}, budget=budget)
    downstream = resolver.resolve(consumer, {_B.ref: first, _P.ref: proof}, budget=budget)
    assert first.instance is not None and first.checked_type is not None
    assert checker.calls[1][1] == (
        CheckedBinding(_B.ref, first.instance, "target", first.checked_type),
    )
    assert resolver.resolve(_P, {_B.ref: first}, budget=budget).reused
    assert resolver.resolve(_P, {}, budget=budget).cause == "missing_input"
    assert resolver.resolve(_P, {_B.ref: proof}, budget=budget).cause == "binding_mismatch"
    assert len(checker.calls) == 3

    changed = replace(_B, sources=(Source("B.lean", b"theorem b : False := by sorry\n"),))
    second = resolver.resolve(changed, {}, budget=budget)
    new_proof = resolver.resolve(_P, {_B.ref: second}, budget=budget)
    new_downstream = resolver.resolve(consumer, {_B.ref: second, _P.ref: new_proof}, budget=budget)
    assert len(checker.calls) == 6
    assert first.instance != second.instance
    assert proof.instance != new_proof.instance
    assert downstream.instance != new_downstream.instance
    assert resolver.resolve(consumer, {_B.ref: first, _P.ref: proof}, budget=budget).reused


def test_checker_sees_the_same_inputs_as_the_cache_key() -> None:
    checker = _Double()
    resolver = _resolver(checker)
    budget = Budget(Limits(), stage="test")
    other = replace(_B, ref=Ref("A"))
    current = {a.ref: resolver.resolve(a, {}, budget=budget) for a in (_B, other)}
    unordered = replace(
        _P,
        target=None,
        assumptions=(_B.ref, other.ref),
        sources=(*_P.sources, Source("A.lean", b"")),
    )
    ordered = replace(
        unordered, sources=unordered.sources[::-1], assumptions=unordered.assumptions[::-1]
    )
    first = resolver.resolve(unordered, current, budget=budget)
    assert checker.last == ordered
    assert [(b.role, b.ref) for b in checker.calls[-1][1]] == [
        ("assumption", other.ref),
        ("assumption", _B.ref),
    ]
    assert resolver.resolve(ordered, current, budget=budget) == replace(first, reused=True)
    assert len(checker.calls) == 3


def test_force_bypasses_warm_observations_and_preserves_disagreements() -> None:
    checker = _Double()
    resolver = _resolver(checker, capacity=1)
    budget = Budget(Limits(), stage="test")
    first = resolver.resolve(_B, {}, budget=budget)
    assert resolver.resolve(_B, {}, budget=budget, mode="rebuild", force=True) == first
    checker.result = Incomplete("timeout")
    assert resolver.resolve(_B, {}, budget=budget, mode="rebuild", force=True).cause == "timeout"
    assert resolver.resolve(_B, {}, budget=budget).reused
    checker.result = replace(_SUCCESS, semantic_result=b"D" * 32)
    conflict = resolver.resolve(_B, {}, budget=budget, mode="rebuild", force=True)
    assert conflict.status == "incomplete" and conflict.cause == "discrepancy"
    assert conflict.instance is None
    checker.result = _SUCCESS
    assert resolver.resolve(replace(_B, ref=Ref("other")), {}, budget=budget).instance
    assert resolver.resolve(_B, {}, budget=budget).cause == "discrepancy"
    assert len(checker.calls) == 5


def test_incomplete_or_invalid_results_never_become_conclusive_or_retained() -> None:
    checker = _Double()
    resolver = _resolver(checker)
    budget = Budget(Limits(), stage="test")
    for outcome in (
        object.__new__(Accepted),
        Accepted(b"", b""),
        replace(_SUCCESS, semantic_result=b"x" * 31),
        Rejected("/tmp/log"),
        Incomplete("timeout"),
    ):
        checker.result = outcome
        observation = resolver.resolve(_B, {}, budget=budget)
        assert observation.status == "incomplete" and observation.instance is None
        assert observation.cause in {"invalid_outcome", "timeout"}
    checker.result = Rejected("type_mismatch")
    assert resolver.resolve(_B, {}, budget=budget).status == "rejected"
    assert resolver.resolve(_B, {}, budget=budget).reused
    checker.result = _SUCCESS
    assert (
        resolver.resolve(_B, {}, budget=budget, mode="rebuild", force=True).cause == "discrepancy"
    )
    assert len(checker.calls) == 7
    checker.result = Incomplete("timeout")
    forced = resolver.resolve(_B, {}, budget=budget, mode="rebuild", force=True)
    assert forced.cause == "discrepancy" and not forced.reused
    assert len(checker.calls) == 8


def test_retention_is_bounded_and_private_to_one_resolver() -> None:
    checker = _Double()
    budget = Budget(Limits(), stage="test")
    resolver = _resolver(checker, capacity=1)
    assert resolver.resolve(_B, {}, budget=budget).instance
    assert resolver.resolve(replace(_B, ref=Ref("A")), {}, budget=budget).instance
    assert not resolver.resolve(_B, {}, budget=budget).reused
    assert not _resolver(checker).resolve(_B, {}, budget=budget).reused
    resolver.clear()
    assert not resolver.resolve(_B, {}, budget=budget).reused
    disabled = _resolver(checker, capacity=0)
    for _ in range(2):
        assert not disabled.resolve(_B, {}, budget=budget).reused
    with pytest.raises(ValueError):
        _resolver(checker, capacity=4097)
    assert len(checker.calls) == 7


def test_budget_stop_before_lookup_or_after_execution_leaves_no_record() -> None:
    checker = _Double()
    resolver = _resolver(checker)
    limited = Budget(Limits(transient_bytes=1), stage="test")
    with pytest.raises(BudgetExceeded):
        resolver.resolve(_B, {}, budget=limited)
    assert not checker.calls and limited.transient_bytes == 0
    cancelled = Budget(Limits(), stage="test", cancelled=lambda: bool(checker.calls))
    with pytest.raises(BudgetExceeded):
        resolver.resolve(_B, {}, budget=cancelled)
    assert cancelled.transient_bytes == 0 and cancelled.work_used > 0
    fresh = Budget(Limits(), stage="test")
    assert not resolver.resolve(_B, {}, budget=fresh).reused
    with pytest.raises(BudgetExceeded):
        resolver.resolve(_B, {}, budget=Budget(Limits(work=0), stage="test"))
    assert len(checker.calls) == 2


@pytest.mark.parametrize(
    ("first", "second", "disputed"),
    [
        (_SUCCESS, Rejected("mismatch"), True),
        (Rejected("mismatch"), _SUCCESS, True),
        (_SUCCESS, replace(_SUCCESS, checked_type=b"x" * 32), True),
        (_SUCCESS, _SUCCESS, False),
        (_SUCCESS, Incomplete("timeout"), False),
        (_SUCCESS, Accepted(b"", b""), False),
    ],
)
def test_cancelled_recheck_preserves_only_valid_disagreements(
    first: Accepted | Rejected, second: Accepted | Rejected | Incomplete, disputed: bool
) -> None:
    checker = _Double()
    resolver = _resolver(checker)
    budget = Budget(Limits(), stage="test")
    checker.result = first
    original = resolver.resolve(_B, {}, budget=budget)

    checker.result = second
    cancelled = Budget(Limits(), stage="test", cancelled=lambda: len(checker.calls) == 2)
    with pytest.raises(BudgetExceeded):
        resolver.resolve(_B, {}, budget=cancelled, mode="rebuild", force=True)

    reused = resolver.resolve(_B, {}, budget=budget)
    assert len(checker.calls) == 2
    if disputed:
        assert reused.status == "incomplete" and reused.cause == "discrepancy"
        assert reused.instance is None
    else:
        assert reused == replace(original, reused=True)


def test_rebuild_pins_a_retained_result_across_prerequisite_misses() -> None:
    class _ChangingProof(_Double):
        fail = False

        def check(
            self, artifact: Artifact, inputs: tuple[CheckedBinding, ...], budget: Budget
        ) -> Accepted | Rejected | Incomplete:
            result = super().check(artifact, inputs, budget)
            if artifact.ref == _P.ref and self.fail:
                return Rejected("mismatch")
            return result

    checker = _ChangingProof()
    engine = Engine(checker, capacity=1)
    request = VerificationRequest(context=VerificationContext((_B, _P)), root=_P.ref)
    warm = engine.verify_local(request)
    assert isinstance(warm, VerificationReport) and warm.local.status == "accepted"

    # Only P fits in the store. Rechecking B first must not evict it.
    checker.calls.clear()
    checker.fail = True
    result = engine.verify_local(request, run=RunOptions(mode="rebuild"))
    assert isinstance(result, VerificationReport) and result.local.cause == "discrepancy"
    assert [ref for ref, _ in checker.calls] == [_B.ref, _P.ref]
    again = engine.verify_local(request)
    assert isinstance(again, VerificationReport) and again.local.cause == "discrepancy"
    assert [ref for ref, _ in checker.calls] == [_B.ref, _P.ref, _B.ref]
