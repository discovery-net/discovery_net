"""Assess one admitted DAG of named witnesses, including its signed endpoint."""

from collections import defaultdict
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

from ..contracts import Artifact, Kind, Ref, Route
from ..inference.model import Truth, Work
from .model import (
    BlockerKind,
    Completeness,
    RouteAssessment,
    RouteBlocker,
    RouteOutcome,
    Sign,
    State,
)
from .verdict import opposition

type _Edges = Mapping[Ref, Mapping[Ref, Ref]]


def _postorder(root: Ref, edges: _Edges, work: Work) -> Iterator[Ref]:
    """Visit shared witnesses once. Admission has ruled out witness cycles."""
    seen: set[Ref] = set()
    stack = [(root, False)]
    while stack:
        work.spend(1)
        ref, ready = stack.pop()
        if ready:
            yield ref
        elif ref not in seen:
            seen.add(ref)
            stack.append((ref, True))
            children = edges.get(ref, {})
            work.spend(len(children))
            stack.extend((child, False) for child in children.values())


def _sign(witness: Artifact) -> Sign | None:
    if witness.kind is Kind.PROOF:
        return "positive"
    if witness.kind is Kind.REFUTATION:
        return "negative"
    return None


def _matches(root: Artifact, witness: Artifact) -> bool:
    if root.kind in (Kind.CLAIM, Kind.AXIOM):
        return witness.target == root.ref
    return root.ref == witness.ref


def _both(left: bool | None, right: bool | None) -> bool | None:
    """A known gap suffices even when another selected check is missing."""
    if left is False or right is False:
        return False
    return None if left is None or right is None else True


@dataclass(frozen=True, slots=True)
class Citation:
    """Keep acquisition needs distinct from the public pending-check diagnostic."""

    assessment: RouteAssessment
    ready: frozenset[Ref]
    opponents: frozenset[tuple[Ref, Kind]]


@dataclass(slots=True)
class _Review:
    state: State
    work: Work
    pending: set[tuple[Ref, Ref, Kind]] = field(default_factory=set)
    raw: dict[Ref, bool | None] = field(default_factory=dict)
    leaves: set[Ref] = field(default_factory=set)
    defeated: set[Ref] = field(default_factory=set)
    unexamined: set[Ref] = field(default_factory=set)
    instances: dict[Ref, bytes] = field(default_factory=dict)
    blockers: set[RouteBlocker] = field(default_factory=set)
    failed: bool = False
    possible_failure: bool = False
    conditional: bool = False

    def outcome(self) -> RouteOutcome:
        if self.failed:
            return "failed"
        if self.possible_failure:
            return "incomplete"
        if self.conditional:
            return "conditional"
        # An opponent in [false, undefined] can only obstruct closure.
        return "incomplete" if self.blockers else "closed"

    def reject(self, consumer: Ref, statement: Ref | None, witness: Ref) -> None:
        self.failed = True
        self.blockers.add(RouteBlocker("rejected_check", consumer, statement, witness))

    def check(self, consumer: Ref, statement: Ref | None, witness: Ref) -> bool | None:
        fact = self.state.snapshot.fact(witness)
        if fact.instance is not None:
            self.instances[witness] = fact.instance
        if fact.outcome == "accepted":
            return True
        if fact.outcome == "rejected":
            self.reject(consumer, statement, witness)
            return False
        self.unexamined.add(witness)
        self.blockers.add(RouteBlocker("pending_check", consumer, statement, witness))
        self.possible_failure = True
        return None

    def endpoint(
        self, consumer: Ref, statement: Ref, witness: Ref | None, sign: Sign, *, premise: bool
    ) -> bool:
        """Return observed freedom from opposition and record interval blockers."""
        against = opposition(self.state, statement, sign)
        kind: BlockerKind
        if against.lower is Truth.TRUE:
            if premise:
                self.defeated.add(statement)
            kind = "opposite_grounded"
            self.failed = True
        elif against.upper is Truth.TRUE:
            kind = "pending_check"
            self.possible_failure = True
        elif against.lower is Truth.UNDEFINED:
            kind = "unresolved_challenge"
            self.leaves.add(statement)
            self.conditional = True
        elif against.upper is Truth.UNDEFINED:
            kind = "pending_check"
        else:
            return True
        # A selected child can face an opponent only after its slot has
        # been bound to the consumer. The root and observed open leaves
        # have independent endpoints even when a local check is incomplete.
        if kind == "pending_check" and (
            not premise
            or witness is None
            or self.state.snapshot.fact(consumer).outcome == "accepted"
        ):
            role = Kind.REFUTATION if sign == "positive" else Kind.PROOF
            self.pending.add((consumer, statement, role))
        self.blockers.add(RouteBlocker(kind, consumer, statement, witness))
        return against.observed is Truth.FALSE

    def valid_target(self, statement: Ref, sign: Sign) -> bool:
        snapshot = self.state.snapshot
        if statement not in self.state.atoms or snapshot.fact(statement).outcome == "rejected":
            return False
        # A custom axiom admits refutations, never positive discharges.
        return sign == "negative" or snapshot.artifacts[statement].kind is Kind.CLAIM

    def discharge(self, consumer: Ref, premise: Ref, witness: Ref) -> bool | None:
        checked = self.check(consumer, premise, witness)
        selected = self.state.snapshot.artifacts[witness]
        if selected.kind is not Kind.PROOF or selected.target != premise:
            self.reject(consumer, premise, witness)
            return False
        if not self.valid_target(premise, "positive"):
            self.reject(consumer, premise, witness)
            return False
        if not self.endpoint(consumer, premise, witness, "positive", premise=True):
            return False
        return _both(checked, self.raw[witness])

    def step(self, ref: Ref, selected: Mapping[Ref, Ref]) -> None:
        """Compute the exact body once, including omitted and inherited slots."""
        snapshot = self.state.snapshot
        body = snapshot.body(ref)
        self.work.spend(len(selected))
        unmatched = set(selected)
        grounded: bool | None = True
        for premise in body:
            self.work.spend(1)
            if premise in selected:
                unmatched.discard(premise)
                continue
            self.endpoint(ref, premise, None, "positive", premise=True)
            if premise not in self.defeated:
                self.leaves.add(premise)
                self.blockers.add(RouteBlocker("open_assumption", ref, premise))
                self.conditional = True
            grounded = False

        for premise, child in selected.items():
            self.work.spend(1)
            use = self.discharge(ref, premise, child)
            if premise in unmatched and snapshot.fact(ref).outcome == "accepted":
                self.reject(ref, premise, child)
                use = False
            grounded = _both(grounded, use)
        self.raw[ref] = grounded

    def root(self, ref: Ref, sign: Sign | None) -> bool | None:
        snapshot = self.state.snapshot
        witness = snapshot.artifacts[ref]
        target = witness.target
        checked = self.check(ref, target, ref)
        if sign is None or not _matches(snapshot.root, witness):
            self.reject(ref, target, ref)
            return False
        if target is None and sign == "negative":
            self.reject(ref, target, ref)
            return False
        # Missing inputs leave the selected check pending.
        if target is not None and target in snapshot.artifacts:
            if not self.valid_target(target, sign):
                self.reject(ref, target, ref)
                return False
            # A root veto blocks citation but preserves raw selected grounding.
            self.endpoint(ref, target, ref, sign, premise=False)
        return _both(checked, self.raw[ref])

    def frontier(self, report: RouteAssessment, edges: _Edges) -> Citation:
        """Only a checked parent can authorize its selected discharges.

        An unchecked witness can still face independent opposition at its
        own endpoint. The public pending marker alone cannot distinguish
        this from the need to check the witness itself.
        """
        stack = [report.selection.root_witness]
        seen: set[Ref] = set()
        ready: set[Ref] = set()
        while stack:
            self.work.spend()
            ref = stack.pop()
            if ref in seen:
                continue
            seen.add(ref)
            if self.state.snapshot.fact(ref).outcome != "accepted":
                ready.add(ref)
                continue
            children = edges.get(ref, {})
            self.work.spend(len(children))
            stack.extend(children.values())
        self.work.spend(len(ready) + len(self.pending))
        opponents = frozenset((p, role) for ref, p, role in self.pending if ref in seen)
        return Citation(report, frozenset(ready), opponents)

    def report(
        self, route: Route, digest: bytes, sign: Sign | None, grounded: bool | None
    ) -> RouteAssessment:
        rows = (
            len(self.leaves)
            + len(self.defeated)
            + len(self.unexamined)
            + len(self.instances)
            + len(self.blockers)
        )
        self.work.spend(rows * rows.bit_length() + len(self.blockers))
        outcome = self.outcome()
        settled = outcome != "incomplete"
        # A decisive failure or an independent open leaf can fix the outcome
        # while another endpoint or selected witness still needs a check.
        pending = any(row.kind == "pending_check" for row in self.blockers)
        return RouteAssessment(
            selection=route,
            selection_digest=digest,
            sign=sign,
            outcome=outcome,
            completeness=Completeness(settled, settled and not pending),
            open_leaves=tuple(sorted(self.leaves - self.defeated)),
            defeated=tuple(sorted(self.defeated)),
            unexamined=tuple(sorted(self.unexamined)),
            instances=tuple(sorted(self.instances.items())),
            grounded=grounded,
            blockers=tuple(sorted(self.blockers, key=_blocker_key)),
        )


def _blocker_key(row: RouteBlocker) -> tuple[str, str, str, str]:
    return row.consumer, row.statement or "", row.witness or "", row.kind


def assess(state: State) -> Citation | None:
    """Evaluate the required uses without substituting support from other proofs."""
    snapshot = state.snapshot
    route = snapshot.route
    if route is None:
        return None
    if snapshot.route_digest is None:
        raise ValueError("missing digest for admitted route")

    work = Work(snapshot.meter)
    edges: dict[Ref, dict[Ref, Ref]] = defaultdict(dict)
    for edge in route.discharges:
        work.spend(1)
        edges[edge.consumer][edge.premise] = edge.witness

    review = _Review(state, work)
    for ref in _postorder(route.root_witness, edges, work):
        review.step(ref, edges.get(ref, {}))

    sign = _sign(snapshot.artifacts[route.root_witness])
    grounded = review.root(route.root_witness, sign)
    for edge in route.discharges:
        work.spend(1)
        if edge.consumer not in review.raw:
            review.reject(edge.consumer, edge.premise, edge.witness)
            review.check(edge.consumer, edge.premise, edge.witness)
            grounded = False
    report = review.report(route, snapshot.route_digest, sign, grounded)
    return review.frontier(report, edges)
