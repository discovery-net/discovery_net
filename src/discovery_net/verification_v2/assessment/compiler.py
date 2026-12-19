"""Bind observations and translate a finite assessment into a pair of programs."""

from collections.abc import Mapping
from types import MappingProxyType

from ..contracts import Artifact, Kind, Ref
from ..inference.model import Envelope, Meter, Program, Rule, Solver, Work
from .model import Atoms, Fact, Snapshot, State, Support

_STATEMENTS = (Kind.CLAIM, Kind.AXIOM)
_WITNESSES = (Kind.PROOF, Kind.REFUTATION)


def normalize(
    artifacts: Mapping[Ref, Artifact], facts: Mapping[Ref, Fact], meter: Meter
) -> Mapping[Ref, tuple[Ref, ...]]:
    """Validate complete bindings before any checked rule can enter the solver."""
    work = Work(meter)
    work.spend(2 * len(facts))
    checked = {
        ref
        for ref, fact in facts.items()
        if fact.outcome == "accepted" and artifacts[ref].kind in _STATEMENTS
    }
    bodies = {}
    for ref, fact in facts.items():
        item = artifacts[ref]
        work.spend(len(item.assumptions) + len(fact.premises))
        body = set(fact.premises)
        if fact.outcome == "accepted":
            _validate(item, facts, checked, body, work)
        else:
            body.update(item.assumptions)
            body.intersection_update(checked)
        work.spend(len(body) * (1 + len(body).bit_length()))
        bodies[ref] = tuple(sorted(body))
    return MappingProxyType(bodies)


def _validate(
    item: Artifact, facts: Mapping[Ref, Fact], checked: set[Ref], body: set[Ref], work: Work
) -> None:
    """A successful parent cannot shed any imported undischarged premise."""
    if not facts[item.ref].instance:
        raise ValueError("missing checked instance")
    if not body.issuperset(item.assumptions):
        raise ValueError("missing declared premise")
    if not checked.issuperset(body):
        raise ValueError("unbound premise")
    if item.target is not None and item.target not in checked:
        raise ValueError("unbound witness or target")
    for ref in item.dependencies:
        work.spend()
        imported = facts.get(ref)
        if imported is None or imported.outcome != "accepted":
            raise ValueError("unbound import")
        work.spend(len(imported.premises))
        if not body.issuperset(imported.premises):
            raise ValueError("missing inherited premise")


def _statements(snapshot: Snapshot, work: Work) -> dict[Ref, Atoms]:
    """Index observed statements plus the endpoints of the requested selection."""
    work.spend(len(snapshot.facts))
    refs = set(snapshot.facts)
    refs.add(snapshot.root.ref)
    if route := snapshot.route:
        work.spend(2 * len(route.discharges))
        refs.update(edge.premise for edge in route.discharges)
        selected = {route.root_witness, *(edge.witness for edge in route.discharges)}
        targets = (snapshot.artifacts[ref].target for ref in selected)
        refs.update(t for t in targets if t is not None and t in snapshot.artifacts)
    work.spend(len(refs) * (2 + len(refs).bit_length()))
    result: dict[Ref, Atoms] = {}
    for ref in sorted(refs):
        if snapshot.artifacts[ref].kind in _STATEMENTS:
            first = 3 * len(result)
            result[ref] = Atoms(first, first + 1, first + 2)
    return result


def _checked(snapshot: Snapshot, work: Work) -> tuple[Support, ...]:
    """Keep an independent evidence row even for logically identical clauses."""
    rows = []
    for ref, fact in snapshot.facts.items():
        work.spend()
        item = snapshot.artifacts[ref]
        if fact.outcome != "accepted" or item.kind not in _WITNESSES or item.target is None:
            continue
        if item.kind == Kind.PROOF and snapshot.artifacts[item.target].kind == Kind.AXIOM:
            raise ValueError("custom axioms cannot have positive witnesses")
        assert fact.instance is not None  # Established at the normalization boundary.
        work.spend(len(item.assumptions) * (1 + len(item.assumptions).bit_length()))
        rows.append(
            Support(
                ref,
                fact.instance,
                "positive" if item.kind == Kind.PROOF else "negative",
                item.target,
                snapshot.body(ref),
                direct_premises=tuple(sorted(item.assumptions)),
            )
        )
    return tuple(rows)


def _potential(snapshot: Snapshot, atoms: dict[Ref, Atoms], work: Work) -> list[Rule]:
    """Weakening pending bodies can only widen bounds on possible consequences.

    Unbound premises may later gain evidence outside this step's atom table.
    Omit them here. When the candidate is accepted its full body is mandatory.
    """
    rules = []
    candidates = ((target, ref) for target in atoms for ref in snapshot.by_target.get(target, ()))
    for target, ref in candidates:
        work.spend()
        if snapshot.fact(ref).outcome not in ("unattempted", "incomplete"):
            continue
        item = snapshot.artifacts[ref]
        positive = item.kind == Kind.PROOF
        if positive and snapshot.artifacts[target].kind == Kind.AXIOM:
            continue
        ids = atoms[target]
        head = ids.positive if positive else ids.negative
        count = len(item.assumptions) + len(snapshot.body(ref))
        work.spend(count * (3 + count.bit_length()))
        mandatory = set(item.assumptions).union(snapshot.body(ref))
        body = [atoms[p].usable for p in mandatory if p in atoms]
        rules.append(Rule(head, tuple(sorted(body))))
    return rules


def infer(snapshot: Snapshot, solve: Solver) -> tuple[State, tuple[Support, ...]]:
    """Compile both signs, retaining opposition even for unusable heads."""
    work = Work(snapshot.meter)
    atoms = _statements(snapshot, work)
    supports = _checked(snapshot, work)
    work.spend(len(atoms))
    rules = [Rule(a.usable, (a.positive,), a.negative) for a in atoms.values()]
    for row in supports:
        ids = atoms[row.target]
        head = ids.positive if row.sign == "positive" else ids.negative
        work.spend(1 + 2 * len(row.premises))
        rules.append(Rule(head, tuple(atoms[p].usable for p in row.premises)))
    extra = _potential(snapshot, atoms, work)
    # Include program validation, tuple construction and envelope membership.
    work.spend(6 * (len(rules) + len(extra)))
    required = Program(3 * len(atoms), tuple(rules))
    possible = Program(required.atom_count, (*rules, *extra)) if extra else required
    work.spend(required.premise_count + possible.premise_count)
    analysis = solve(Envelope(required, possible), snapshot.meter)
    return State(snapshot, MappingProxyType(atoms), analysis), supports
