"""Independent small graph oracles for discharge and bounded candidate search."""

from discovery_net.knowledge_graph import ArtifactRef as R
from discovery_net.knowledge_graph import LeanRole as Role
from discovery_net.verification.candidates import Search, probe
from discovery_net.verification.certificates import Certificate
from discovery_net.verification.certificates import VerificationStatus as Status
from discovery_net.verification.evaluation import evaluate


def cert(
    name: str, target: str = "", *premises: str, negative: bool = False, axiom: bool = False
) -> Certificate:
    role = Role.REFUTATION if negative else (Role.PROOF if target else Role.STATEMENT)
    return Certificate(
        R(name),
        role,
        name,
        R(target) if target else None,
        (),
        tuple(map(R, premises)),
        axiom,
        "test",
    )


def test_conflict_retracts_only_unsupported_routes() -> None:
    items = [
        cert("a"),
        cert("b"),
        cert("x", "a"),
        cert("y", "a", negative=True),
        cert("z", "b", "a", negative=True),
    ]
    assert evaluate(R("a"), items).conflicts == (R("a"),)
    assert evaluate(R("b"), items).status == Status.WELL_FORMED
    assert evaluate(R("b"), [*items, cert("w", "b", negative=True)]).status == Status.FAILED
    assert evaluate(R("b"), [*items, cert("w", "b")]).status == Status.VERIFIED


def test_grounded_cycle_diamond_and_axiom() -> None:
    items = [
        cert("a"),
        cert("b"),
        cert("c"),
        cert("x", "a", "b"),
        cert("y", "b", "a"),
        cert("p", "c", "a", "b"),
    ]
    assert evaluate(R("c"), items).status == Status.WELL_FORMED
    items.append(cert("base", "a"))
    assert evaluate(R("c"), items).status == Status.VERIFIED
    items[0] = cert("a", axiom=True)
    assert evaluate(R("c"), items).status == Status.WELL_FORMED


def test_fair_partial_search() -> None:
    refs = tuple(map(R, "abcdef"))
    now = [0.0]
    seen: list[R] = []

    def attempt(ref: R, end: float) -> bool:
        seen.append(ref)
        now[0] += 1 if ref == "f" else min(5.0, end - now[0])
        return ref == "f"

    progress = Search()
    assert not probe(refs, (), progress, attempt, 15, lambda: now[0]).complete
    assert seen == list("abc")
    probe(refs, (), progress, attempt, 26, lambda: now[0])
    assert seen == list("abcdef")
    seen.clear()
    probe(refs, (R("f"),), Search(), attempt, now[0] + 15, lambda: now[0])
    assert seen[0] == "f"


def test_signer_rotation_and_escalation() -> None:
    from collections import deque

    from discovery_net.verification.candidates import _fair

    order = _fair({b"a": deque(map(R, "abc")), b"b": deque([R("d")])})
    assert order == tuple("adbc")
    tried: list[tuple[R, float]] = []

    def record(r: R, t: float) -> bool:
        tried.append((r, t))
        return False

    result = probe(order, (), Search(), record, 60, lambda: 0)
    assert not result.complete
    assert tried == [(r, 5) for r in order] + [("a", 60), ("d", 60)]
