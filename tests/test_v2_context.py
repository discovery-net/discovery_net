"""Exercise bounded admission, typed closure and transactional extension."""

from dataclasses import replace
from typing import cast

import pytest

from discovery_net.verification_v2.context import (
    MAX_ARTIFACT_BYTES,
    MAX_ARTIFACTS,
    ContextIndex,
    build_index,
    index_context,
)
from discovery_net.verification_v2.contracts import (
    Artifact,
    InvalidRequest,
    Kind,
    LimitExceeded,
    Ref,
    Source,
    VerificationContext,
    VerificationRequest,
)
from discovery_net.verification_v2.planning import Plan, PlanningFailure
from discovery_net.verification_v2.resources import Budget, BudgetExceeded, Limits


def _unit(name: str, kind: Kind = Kind.DEFINITION, *parents: Artifact) -> Artifact:
    path = name + ".lean"
    return Artifact(
        ref=Ref(name),
        kind=kind,
        toolchain="leanprover/lean4:v4.36.0",
        entrypoint=path,
        sources=(Source(path, b""),),
        dependencies=tuple(p.ref for p in parents),
        declaration=None if kind == Kind.DEFINITION else "selected",
    )


def _index(*artifacts: Artifact) -> ContextIndex:
    result = index_context(VerificationContext(artifacts))
    assert isinstance(result, ContextIndex)
    return result


def test_admission_distinguishes_ambiguous_absent_and_opaque_refs() -> None:
    label = Ref("/opaque/../é")
    item = replace(_unit("A"), ref=label)
    request = VerificationRequest(root=label, context=VerificationContext((item,)))
    admitted = build_index(request)
    assert isinstance(admitted, ContextIndex)
    assert admitted.by_ref[label] == item
    assert build_index(replace(request, root=Ref("é"))) == InvalidRequest("unknown_root")
    assert index_context(VerificationContext((item, item))) == InvalidRequest("duplicate_ref")
    for bad in ("", "\ud800"):
        assert build_index(replace(request, root=Ref(bad))) == InvalidRequest("malformed_envelope")


def test_hostile_values_do_not_run_caller_code() -> None:
    class Hostile(str):
        def __hash__(self) -> int:
            raise AssertionError("unvalidated hash")

        def __len__(self) -> int:
            raise AssertionError("unvalidated length")

    bad = Ref(Hostile("bad"))
    unit = _unit("A")
    malformed = InvalidRequest("malformed_envelope")
    for invalid in (
        object.__new__(Artifact),
        replace(unit, ref=bad),
        replace(unit, kind=cast(Kind, "definition")),
        replace(unit, sources=(Source("A.lean", cast(bytes, bytearray())),)),
        replace(unit, dependencies=cast(tuple[Ref, ...], [bad])),
        replace(unit, assumptions=(bad,)),
        replace(unit, target=bad),
    ):
        assert index_context(VerificationContext((unit, invalid))) == malformed
    assert (
        build_index(VerificationRequest(context=VerificationContext((unit,)), root=bad))
        == malformed
    )


def test_counts_and_utf8_sizes_bounded_before_identity_checks() -> None:
    unit = _unit("A")
    limit = LimitExceeded("context", "size")
    assert index_context(VerificationContext((unit,) * (MAX_ARTIFACTS + 1))) == limit
    assert _index(replace(unit, ref=Ref("é" * 256)))
    for oversize in (
        replace(unit, ref=Ref("é" * 257)),
        replace(unit, entrypoint="A" * 228 + ".lean"),
        replace(
            unit, sources=(Source("A.lean", b"x" * MAX_ARTIFACT_BYTES), Source("B.lean", b"x"))
        ),
        replace(unit, sources=unit.sources * 33),
        replace(unit, dependencies=(unit.ref,) * 65),
        replace(unit, assumptions=(unit.ref,) * 65),
    ):
        assert index_context(VerificationContext((unit, oversize))) == limit


def test_budget_stops_admission_and_charges_failed_work() -> None:
    context = VerificationContext((_unit("A"),))
    work = Budget(Limits(work=1), stage="test")
    assert index_context(context, budget=work) == LimitExceeded("context", "work")
    memory = Budget(Limits(transient_bytes=1), stage="test")
    assert index_context(context, budget=memory) == LimitExceeded("context", "memory")
    assert memory.work_used and memory.transient_bytes == 0


def test_bad_candidate_does_not_poison_independent_witness_or_publish_jobs() -> None:
    claim = _unit("C", Kind.CLAIM)
    helper = _unit("A")
    proof = replace(_unit("P", Kind.PROOF, helper), target=claim.ref)
    missing = Ref("Z")
    bad = replace(proof, ref=Ref("B"), assumptions=(missing,))
    invalid = replace(proof, ref=Ref("D"), sources=(Source("P.lean", b"\xff"),))
    index = _index(proof, claim, invalid, bad, helper)
    assert index.witnesses_by_target[claim.ref] == (bad.ref, invalid.ref, proof.ref)
    budget = Budget(Limits(), stage="test")
    plan = Plan(index, budget=budget)
    assert plan.extend(claim.ref) == (claim.ref,)
    failure = plan.extend(bad.ref)
    assert failure == PlanningFailure(missing, "missing_input") and failure.incomplete
    charged = budget.work_used
    assert plan.extend(bad.ref) == failure
    assert budget.work_used == charged + 1
    assert plan.extend(invalid.ref) == PlanningFailure(invalid.ref, "invalid_artifact")
    assert plan.extend(proof.ref) == (helper.ref, proof.ref)
    assert plan.extend(proof.ref) == ()


def test_iterative_deep_chain_and_shared_diamond() -> None:
    chain = [_unit("D0")]
    for i in range(1, 2000):
        chain.append(_unit(f"D{i}", Kind.DEFINITION, chain[-1]))
    left = _unit("Left", Kind.DEFINITION, chain[-1])
    right = _unit("Right", Kind.DEFINITION, chain[-1])
    join = _unit("Join", Kind.CLAIM, right, left)
    plan = Plan(_index(join, right, left, *reversed(chain)))
    assert plan.extend(chain[-1].ref) == tuple(item.ref for item in chain)
    assert plan.extend(join.ref) == (left.ref, right.ref, join.ref)
    assert plan.extend(left.ref) == ()


def test_interrupt_does_not_publish_provisional_jobs() -> None:
    a = _unit("A")
    b = _unit("B", Kind.DEFINITION, a)
    budget = Budget(Limits(work=7), stage="test")
    plan = Plan(_index(a, b), budget=budget)
    with pytest.raises(BudgetExceeded):
        plan.extend(b.ref)
    with pytest.raises(KeyError):
        plan.sources(a.ref)
    assert budget.transient_bytes == 0


def test_wrong_roles_pins_and_edges_rejected_before_execution() -> None:
    claim = _unit("C", Kind.CLAIM)
    axiom = _unit("A", Kind.AXIOM)
    definition = _unit("D")
    proof = _unit("P", Kind.PROOF)
    for unit in (
        replace(proof, target=axiom.ref),
        replace(proof, target=claim.ref, assumptions=(claim.ref,)),
        replace(proof, dependencies=(claim.ref,)),
        replace(proof, dependencies=(definition.ref,) * 2),
        replace(proof, assumptions=(definition.ref,)),
        replace(proof, target=claim.ref, toolchain="other"),
        replace(proof, target=proof.ref),
        replace(proof, kind=Kind.REFUTATION),
        replace(proof, kind=Kind.CLAIM, assumptions=(claim.ref,)),
    ):
        plan = Plan(_index(claim, axiom, definition, unit))
        assert plan.extend(unit.ref) == PlanningFailure(unit.ref, "invalid_edge")
    negative = replace(proof, kind=Kind.REFUTATION, target=axiom.ref)
    assert Plan(_index(negative, axiom)).extend(negative.ref) == (axiom.ref, negative.ref)


def test_required_cycle_and_false_source_declarations() -> None:
    a = _unit("A")
    b = _unit("B", Kind.DEFINITION, a)
    assert Plan(_index(replace(a, dependencies=(b.ref,)), b)).extend(a.ref) == PlanningFailure(
        a.ref, "cycle"
    )
    for unit in (
        replace(a, sources=()),
        replace(a, entrypoint="B.lean"),
        replace(a, declaration="name"),
        replace(a, kind=Kind.CLAIM),
    ):
        assert Plan(_index(unit)).extend(unit.ref) == PlanningFailure(unit.ref, "invalid_artifact")


@pytest.mark.parametrize("path", ["/A", "../A", "X//A", "X/./A", "X\\A", "Init/A", "sTd", "Lean"])
def test_paths_and_reserved_prefixes(path: str) -> None:
    unit = _unit(path)
    assert Plan(_index(unit)).extend(unit.ref) == PlanningFailure(unit.ref, "invalid_artifact")


def test_combined_comparison_imports_and_separate_self_names() -> None:
    left = _unit("Left")
    right = replace(_unit("left"), ref=Ref("Right"))
    claim = _unit("Same", Kind.CLAIM, left)
    proof = replace(_unit("Same", Kind.PROOF, right), ref=Ref("P"), target=claim.ref)
    plan = Plan(_index(left, right, proof, claim))
    assert plan.extend(proof.ref) == PlanningFailure(proof.ref, "module_collision")
    shared = replace(proof, dependencies=(left.ref,))
    valid = Plan(_index(claim, shared, left))
    assert valid.extend(shared.ref) == (left.ref, claim.ref, proof.ref)


def test_local_header_order_and_exclusion_of_targets_from_imports() -> None:
    base = _unit("Base")
    claim = _unit("Claim", Kind.CLAIM)
    proof = replace(_unit("A", Kind.PROOF, base), target=claim.ref)
    helper = Source("Z.lean", b"import Base\n")
    main = Source("A.lean", b"/- /- nested -/ -/ module\npublic meta import Z\n-- hi\nimport Std")
    valid = replace(proof, sources=(main, helper))
    plan = Plan(_index(valid, base, claim))
    assert plan.extend(proof.ref) == (base.ref, claim.ref, proof.ref)
    assert plan.sources(proof.ref) == (helper, main)
    for content in (
        b"import Claim",
        b"import Unknown",
        b"\xef\xbb\xbfimport Unknown",
        b"import Lean",
        b"/-",
    ):
        bad = replace(proof, sources=(Source("A.lean", content),))
        failure = Plan(_index(bad, base, claim)).extend(proof.ref)
        assert failure == PlanningFailure(proof.ref, "unsupported_import")
    cycle = replace(proof, sources=(main, Source("Z.lean", b"import A")))
    assert Plan(_index(cycle, base, claim)).extend(proof.ref) == PlanningFailure(proof.ref, "cycle")


def test_a_missing_input_does_not_hide_an_invalid_sibling() -> None:
    malformed = replace(_unit("Z"), sources=())
    root = replace(_unit("Root"), dependencies=(Ref("Absent"), malformed.ref))
    plan = Plan(_index(root, malformed))
    assert plan.extend(root.ref) == PlanningFailure(malformed.ref, "invalid_artifact")


def test_retained_bytes_include_metadata_and_source_contents() -> None:
    unit = _unit("A")
    larger = replace(unit, dependencies=(Ref("é" * 256),), sources=(Source("A.lean", b"x" * 64),))
    baseline = _index(unit).retained_bytes
    assert _index(larger).retained_bytes >= baseline + 512 + 64
    owner = Budget(Limits(transient_bytes=baseline), stage="test")
    assert index_context(VerificationContext((larger,)), budget=owner) == LimitExceeded(
        "context", "memory"
    )


def test_scope_collision_and_shared_import_owner() -> None:
    base = _unit("Lib")
    left = _unit("Left", Kind.DEFINITION, base)
    right = _unit("Right", Kind.DEFINITION, base)
    shared = _unit("Shared", Kind.DEFINITION, left, right)
    other = _unit("lib")
    joined = _unit("Joined", Kind.DEFINITION, shared, other)
    plan = Plan(_index(joined, shared, base, left, right, other))
    assert plan.extend(joined.ref) == PlanningFailure(joined.ref, "module_collision")
    assert plan.extend(shared.ref) == (base.ref, left.ref, right.ref, shared.ref)


def test_support_cycle_is_not_a_required_input_cycle() -> None:
    a = _unit("A", Kind.CLAIM)
    b = _unit("B", Kind.CLAIM)
    p = replace(_unit("P", Kind.PROOF), target=a.ref, assumptions=(b.ref,))
    q = replace(_unit("Q", Kind.PROOF), target=b.ref, assumptions=(a.ref,))
    plan = Plan(_index(a, b, p, q))
    assert plan.extend(a.ref) == (a.ref,)
    assert plan.extend(q.ref) == (b.ref, q.ref)
    assert plan.extend(p.ref) == (p.ref,)
