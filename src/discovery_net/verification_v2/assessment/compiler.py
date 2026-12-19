"""Bind observations and translate a finite assessment into a pair of programs."""

from collections.abc import Iterator, Mapping
from contextlib import ExitStack
from types import MappingProxyType

from ..contracts import Artifact, Kind, Ref
from ..inference.model import Envelope, Meter, Program, Rule, Solver, Truth, Work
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
    bodies: dict[Ref, tuple[Ref, ...]] = {}
    for ref, fact in facts.items():
        if fact.outcome == "rejected":
            # Rejection ends this use, including any obligation to discharge it.
            bodies[ref] = ()
            continue
        item = artifacts[ref]
        work.spend(len(item.assumptions) + len(fact.premises))
        body = set(fact.premises)
        if fact.outcome == "accepted":
            _validate(item, facts, checked, body, work)
        else:
            # A missing sibling does not erase an independently checkable
            # premise. Only present statements can be investigated here.
            body.update(item.assumptions)
            body = {p for p in body if p in artifacts and artifacts[p].kind in _STATEMENTS}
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
    """Index observed statements, known premises and selected endpoints."""
    work.spend(len(snapshot.facts))
    refs = set(snapshot.facts)
    refs.add(snapshot.root.ref)
    for body in snapshot.bodies.values():
        work.spend(1 + len(body))
        refs.update(body)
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


def _pending_heads(
    snapshot: Snapshot, atoms: dict[Ref, Atoms], work: Work
) -> Iterator[tuple[int, Artifact]]:
    """Yield eligible signed heads paired with the input declarations they need."""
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
        yield (ids.positive if positive else ids.negative), item


def _new_imports(
    snapshot: Snapshot, item: Artifact, imports: Mapping[Ref, int]
) -> Iterator[Artifact]:
    for ref in item.dependencies:
        parent = snapshot.artifacts.get(ref)
        if parent is not None and parent.kind == Kind.PROOF and ref not in imports:
            yield parent


def _potential(
    snapshot: Snapshot, atoms: dict[Ref, Atoms], work: Work, scratch: ExitStack
) -> tuple[int, list[Rule], dict[Ref, tuple[int, ...]]]:
    """Give pending candidates the same bound, regardless of planning order.

    Only checked bindings can narrow the possible program. Factor each proof
    import into one conjunction shared by its consumers. Collect the reachable
    input edges once to reserve space before constructing the optional rules.
    """
    imports: dict[Ref, int] = {}
    first = 3 * len(atoms)
    pending = list(_pending_heads(snapshot, atoms, work))

    edges = 0
    # Append newly encountered imports to this worklist exactly once.
    for _, item in pending:
        work.spend(1 + len(item.dependencies))
        edges += len(item.dependencies) + len(item.assumptions)
        for parent in _new_imports(snapshot, item, imports):
            imports[parent.ref] = first + len(imports)
            pending.append((imports[parent.ref], parent))

    scratch.enter_context(snapshot.meter.reserve(256 * edges))
    rules: list[Rule] = []
    candidates: dict[Ref, tuple[int, ...]] = {}
    for head, item in pending:
        count = len(item.assumptions) + len(item.dependencies)
        work.spend(1 + count * (3 + count.bit_length()))
        body = {
            atoms[p].usable
            for p in item.assumptions
            if p in atoms and snapshot.fact(p).outcome == "accepted"
        }
        body.update(imports[p] for p in item.dependencies if p in imports)
        rule = Rule(head, tuple(sorted(body)))
        rules.append(rule)
        if head < first:
            candidates[item.ref] = rule.requires
    return first + len(imports), rules, candidates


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
    with ExitStack() as scratch:
        atom_count, extra, pending = _potential(snapshot, atoms, work, scratch)
        # Include program validation, tuple construction and envelope membership.
        work.spend(6 * (len(rules) + len(extra)))
        required = Program(atom_count, tuple(rules))
        possible = Program(required.atom_count, (*rules, *extra)) if extra else required
        work.spend(required.premise_count + possible.premise_count)
        analysis = solve(Envelope(required, possible), snapshot.meter)
        # A false upper bound rules out this conjunction, including any shared
        # import. Undefined can still affect an endpoint and must stay live.
        work.spend(len(pending) + possible.premise_count)
        viable = frozenset(
            ref
            for ref, body in pending.items()
            if all(analysis.upper[p] is not Truth.FALSE for p in body)
        )
    return State(snapshot, MappingProxyType(atoms), analysis, viable), supports
