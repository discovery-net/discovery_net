"""Deterministic grounding of one compatible set of local observations.

Only checked statements and witnesses enter the fixed point. A second pair of
bounds allows unfinished candidates to succeed or fail, for relevance only.
"""

from collections import defaultdict, deque
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, replace
from typing import Literal

from .contracts import Artifact, Kind, Ref, Route, _Status
from .identity import selection_digest

type _Charge = Callable[[int], None]
type _Sign = Literal["positive", "negative"]
type _RouteOutcome = Literal["closed", "conditional", "failed", "incomplete"]
_STATEMENTS = (Kind.CLAIM, Kind.AXIOM)
_WITNESSES = (Kind.PROOF, Kind.REFUTATION)


@dataclass(frozen=True, slots=True)
class Fact:
    """One normalized observation from the resolver, after binding and retry checks.

    An accepted observation has an exact instance and the complete conservative
    body, including premises inherited from imported proofs.
    """

    outcome: Literal["accepted", "rejected", "incomplete", "unattempted"]
    premises: tuple[Ref, ...] = ()
    instance: bytes | None = None
    cause: str | None = None
    culprit: Ref | None = None


@dataclass(frozen=True, slots=True)
class Assessment:
    """The requested artifact and its disjoint premise partitions."""

    kind: Kind
    status: _Status
    declaration: str | None
    target: Ref | None
    grounded: tuple[Ref, ...]
    refuted: tuple[Ref, ...]
    remaining: tuple[Ref, ...]


@dataclass(frozen=True, slots=True)
class Support:
    """A checked rule. A round records when its body first became available."""

    witness: Ref
    instance: bytes
    sign: _Sign
    target: Ref
    premises: tuple[Ref, ...]
    grounding_round: int | None = None
    direct_premises: tuple[Ref, ...] = ()


@dataclass(frozen=True, slots=True)
class Conflict:
    """Opposing grounded witnesses retained before blocking their common head."""

    target: Ref
    positive: tuple[Ref, ...]
    negative: tuple[Ref, ...]


@dataclass(frozen=True, slots=True)
class Obligation:
    """A mathematical leaf or missing observation."""

    ref: Ref
    kind: Literal[
        "open_claim",
        "custom_axiom",
        "unresolved_negative",
        "circular_dependence",
        "missing_input",
        "incomplete",
        "unattempted",
    ]
    cause: str | None = None


@dataclass(frozen=True, slots=True)
class RouteAssessment:
    """Result of checking the exact selection, independent of ordinary support."""

    selection: Route
    selection_digest: bytes
    sign: _Sign | None
    outcome: _RouteOutcome
    complete: bool
    open_leaves: tuple[Ref, ...]
    defeated: tuple[Ref, ...]
    unexamined: tuple[Ref, ...]
    instances: tuple[tuple[Ref, bytes], ...]


@dataclass(frozen=True, slots=True)
class Evaluation:
    """An assessment and the optional jobs still relevant to this question."""

    assessment: Assessment
    supports: tuple[Support, ...]
    obligations: tuple[Obligation, ...]
    conflicts: tuple[Conflict, ...]
    conclusion_settled: bool
    within_context_complete: bool
    route: RouteAssessment | None
    questions: tuple[Ref, ...]


def _ordered(refs: set[Ref]) -> tuple[Ref, ...]:
    return tuple(sorted(refs))


def _unlimited(_work: int) -> None:
    pass


@dataclass(frozen=True, slots=True)
class EvaluationOptions:
    """Execution limits and precomputed inputs for one admitted question."""

    local: bool = False
    charge: _Charge = _unlimited
    witnesses_by_target: Mapping[Ref, tuple[Ref, ...]] | None = None
    route_digest: bytes | None = None


_DEFAULTS = EvaluationOptions()


@dataclass(frozen=True, slots=True)
class _Bounds:
    certain: dict[Ref, int]
    possible: set[Ref]
    defeated: set[Ref]
    challenged: set[Ref]


class _Program:
    """Index each body by its premises for repeated least-closure calculations."""

    def __init__(
        self, statements: set[Ref], axioms: set[Ref], rules: tuple[Support, ...], charge: _Charge
    ) -> None:
        self.charge = charge
        self.statements = statements
        self.axioms = axioms
        self.rules = rules
        self.uses: dict[Ref, list[int]] = defaultdict(list)
        self.seeds: set[Ref] = set()
        self.negative: list[Support] = []
        self.sizes: list[int] = []
        for index, rule in enumerate(rules):
            charge(1 + len(rule.premises))
            self._validate(rule)
            self.sizes.append(len(rule.premises))
            if rule.sign == "negative":
                self.negative.append(rule)
                continue
            if not rule.premises:
                self.seeds.add(rule.target)
            for ref in rule.premises:
                self.uses[ref].append(index)

    def _validate(self, rule: Support) -> None:
        if not rule.instance or rule.target not in self.statements:
            raise ValueError("unbound witness or target")
        if not self.statements.issuperset(rule.premises):
            raise ValueError("unbound premise")
        if rule.sign == "positive" and rule.target in self.axioms:
            raise ValueError("custom axioms cannot have positive witnesses")

    def _ground(self, blocked: set[Ref], extra: set[Ref]) -> dict[Ref, int]:
        """Compute first derivation depths using one queue entry per grounded head."""
        self.charge(1 + len(self.rules) + len(self.seeds) + len(extra))
        rounds = dict.fromkeys((self.seeds | extra) - blocked - self.axioms, 1)
        ready = deque(rounds)
        remaining = self.sizes.copy()

        def consequences(ref: Ref) -> Iterator[Ref]:
            uses = self.uses.get(ref, ())
            self.charge(1 + len(uses))
            for index in uses:
                remaining[index] -= 1
                head = self.rules[index].target
                if not remaining[index] and head not in rounds and head not in blocked:
                    yield head

        while ready:
            ref = ready.popleft()
            for head in consequences(ref):
                rounds[head] = rounds[ref] + 1
                ready.append(head)
        return rounds

    def _refute(self, rounds: dict[Ref, int]) -> set[Ref]:
        denied: set[Ref] = set()
        for rule in self.negative:
            self.charge(1 + len(rule.premises))
            if all(ref in rounds for ref in rule.premises):
                denied.add(rule.target)
        return denied

    def bounds(self, positive: set[Ref], negative: set[Ref]) -> _Bounds:
        """Alternate both bounds simultaneously until both stabilize.

        For ordinary inference both extra sets are empty. For coverage only,
        unknown positive and negative candidates can enlarge the upper bounds.
        They never contribute to the lower bounds.
        """
        low: set[Ref] = set()
        high = self.statements
        while True:
            certain = self._ground(high, set())
            possible = self._ground(low, positive)
            new_low = self._refute(certain)
            new_high = self._refute(possible) | negative
            if low == new_low and high == new_high:
                return _Bounds(certain, set(possible), low, high)
            low, high = new_low, new_high


def _supports(program: _Program, bounds: _Bounds) -> tuple[Support, ...]:
    def rank(rule: Support) -> int | None:
        program.charge(1 + len(rule.premises))
        if not all(ref in bounds.certain for ref in rule.premises):
            return None
        return 1 + max((bounds.certain[ref] for ref in rule.premises), default=0)

    rows = (replace(rule, grounding_round=rank(rule)) for rule in program.rules)
    return tuple(sorted(rows, key=lambda row: (row.grounding_round or float("inf"), row.witness)))


def _conflicts(rows: tuple[Support, ...]) -> tuple[Conflict, ...]:
    positive: dict[Ref, list[Ref]] = defaultdict(list)
    negative: dict[Ref, list[Ref]] = defaultdict(list)
    for rule in rows:
        if rule.grounding_round is not None:
            sides = positive if rule.sign == "positive" else negative
            sides[rule.target].append(rule.witness)
    return tuple(
        Conflict(head, tuple(positive[head]), tuple(negative[head]))
        for head in sorted(positive.keys() & negative.keys())
    )


_PENDING = Fact("unattempted")


@dataclass(frozen=True, slots=True)
class _Input:
    root: Artifact
    artifacts: Mapping[Ref, Artifact]
    facts: Mapping[Ref, Fact]
    charge: _Charge

    def fact(self, ref: Ref) -> Fact:
        return self.facts.get(ref, _PENDING)

    def body(self, ref: Ref) -> set[Ref]:
        fact = self.fact(ref)
        artifact = self.artifacts[ref]
        self.charge(1 + len(fact.premises) + len(artifact.assumptions))
        premises = set(fact.premises)
        if fact.outcome == "accepted":
            if not premises.issuperset(artifact.assumptions):
                raise ValueError("missing declared premise")
            return premises
        return {
            ref
            for ref in premises.union(artifact.assumptions)
            if self.fact(ref).outcome == "accepted"
        }

    def program(self) -> _Program:
        statements: set[Ref] = set()
        axioms: set[Ref] = set()
        rules: list[Support] = []
        for ref, fact in self.facts.items():
            self.charge(1)
            if fact.outcome != "accepted":
                continue
            if not fact.instance:
                raise ValueError("missing checked instance")
            artifact = self.artifacts[ref]
            if artifact.kind in _STATEMENTS:
                statements.add(ref)
            if artifact.kind == Kind.AXIOM:
                axioms.add(ref)
            if artifact.kind in _WITNESSES and artifact.target is not None:
                sign: _Sign = "positive" if artifact.kind == Kind.PROOF else "negative"
                rules.append(
                    Support(
                        ref,
                        fact.instance,
                        sign,
                        artifact.target,
                        _ordered(self.body(ref)),
                        direct_premises=tuple(sorted(artifact.assumptions)),
                    )
                )
        return _Program(statements, axioms, tuple(rules), self.charge)


def _index(artifacts: Mapping[Ref, Artifact]) -> dict[Ref, tuple[Ref, ...]]:
    candidates: dict[Ref, list[Ref]] = defaultdict(list)
    for ref, artifact in artifacts.items():
        if artifact.target is not None and artifact.kind in _WITNESSES:
            candidates[artifact.target].append(ref)
    return {head: tuple(sorted(refs)) for head, refs in candidates.items()}


@dataclass(frozen=True, slots=True)
class _Frontier:
    """Track unfinished work even behind currently defeated opponents."""

    heads: set[Ref]
    pending: dict[Ref, list[Ref]]
    rules: dict[Ref, list[Support]]

    def robust_bounds(self, program: _Program, known: _Bounds, data: _Input) -> _Bounds:
        if not self.pending:
            return known
        positive: set[Ref] = set()
        negative: set[Ref] = set()
        for head, refs in self.pending.items():
            for ref in refs:
                candidates = positive if data.artifacts[ref].kind == Kind.PROOF else negative
                candidates.add(head)
        return program.bounds(positive, negative)

    def unresolved(self, goals: set[Ref], known: _Bounds, robust: _Bounds) -> bool:
        """Propagate missing work only through unresolved, still live alternatives."""
        live = goals.difference(known.certain, known.defeated)
        stack = list(live)
        while stack:
            head = stack.pop()
            if head in self.pending:
                return True
            if head in robust.possible and head not in known.possible:
                return True
            if head in robust.challenged and head not in known.challenged:
                return True
            alternatives = self.rules.get(head, ())
            for rule in (r for r in alternatives if robust.defeated.isdisjoint(r.premises)):
                body = set(rule.premises).difference(live, known.certain, known.defeated)
                stack.extend(body)
                live.update(body)
        return False

    def circular(self, unresolved: set[Ref], known: _Bounds, charge: _Charge) -> set[Ref]:
        """Find unresolved heads depending on a cycle of positive rules.

        Delete sinks from the unresolved support graph. Remaining heads have
        paths of unbounded length in a finite graph, hence reach a cycle.
        This labels obligations only. It cannot ground a statement.
        """

        def dependencies(head: Ref) -> set[Ref]:
            refs: set[Ref] = set()
            for rule in self.rules.get(head, ()):
                charge(1 + len(rule.premises))
                if rule.sign == "positive" and known.defeated.isdisjoint(rule.premises):
                    refs.update(unresolved.intersection(rule.premises))
            return refs

        incoming: dict[Ref, list[Ref]] = defaultdict(list)
        counts: dict[Ref, int] = {}
        for head in unresolved:
            body = dependencies(head)
            counts[head] = len(body)
            for ref in body:
                incoming[ref].append(head)
        sinks = [ref for ref, count in counts.items() if not count]
        while sinks:
            parents = incoming.get(sinks.pop(), ())
            charge(1 + len(parents))
            for parent in parents:
                counts[parent] -= 1
            sinks.extend(ref for ref in parents if not counts[ref])
        return {ref for ref, count in counts.items() if count}

    def questions(self, data: _Input, goals: set[Ref], robust: _Bounds) -> tuple[Ref, ...]:
        """Group unattempted candidates by goal for the coordinator's scheduler."""
        defeated = goals & robust.defeated
        # A settled failure can skip other obligations. Its opposing witnesses
        # may still ground via indirect support, changing the conflict report.
        relevant = _reachable(data, self.rules, defeated) if defeated else self.heads
        questions: list[Ref] = []
        for head in sorted(self.pending.keys() & relevant):
            candidates = sorted(self.pending[head])
            questions.extend(ref for ref in candidates if data.fact(ref).outcome == "unattempted")
        return tuple(questions)


def _reachable(data: _Input, rules: dict[Ref, list[Support]], goals: set[Ref]) -> set[Ref]:
    heads = goals.copy()
    stack = list(heads)
    while stack:
        head = stack.pop()
        data.charge(1)
        for rule in rules.get(head, ()):
            data.charge(1 + len(rule.premises))
            unseen = set(rule.premises) - heads
            stack.extend(unseen)
            heads.update(unseen)
    return heads


def _frontier(
    data: _Input, program: _Program, goals: set[Ref], index: Mapping[Ref, tuple[Ref, ...]]
) -> _Frontier:
    rules: dict[Ref, list[Support]] = defaultdict(list)
    for rule in program.rules:
        rules[rule.target].append(rule)
    pending: dict[Ref, list[Ref]] = {}
    heads = _reachable(data, rules, goals)
    for head in heads:
        candidates = index.get(head, ())
        data.charge(1 + len(candidates))
        unfinished = [
            ref for ref in candidates if data.fact(ref).outcome in ("unattempted", "incomplete")
        ]
        if unfinished:
            pending[head] = unfinished
    return _Frontier(heads, pending, rules)


@dataclass(frozen=True, slots=True)
class _Decision:
    data: _Input
    goals: set[Ref]
    known: _Bounds
    robust: _Bounds
    frontier: _Frontier

    def status(self, local: bool) -> _Status:
        root = self.data.root
        outcome = self.data.fact(root.ref).outcome
        if outcome == "rejected" or self.goals & self.known.defeated:
            return "failed"
        if outcome != "accepted":
            return "unverifiable"
        if root.kind != Kind.DEFINITION and self.goals.issubset(self.known.certain):
            return "verified"
        if not local and self.frontier.unresolved(self.goals, self.known, self.robust):
            return "unverifiable"
        if root.kind in _WITNESSES:
            return "conditional"
        return "well_formed"

    def assessment(self, local: bool) -> Assessment:
        root = self.data.root
        body = self.data.body(root.ref)
        return Assessment(
            root.kind,
            self.status(local),
            root.declaration,
            root.target,
            _ordered(body.intersection(self.known.certain)),
            _ordered(body & self.known.defeated),
            _ordered(body.difference(self.known.certain, self.known.defeated)),
        )

    def complete(self) -> bool:
        outcome = self.data.fact(self.data.root.ref).outcome
        if outcome == "rejected":
            return True
        return outcome == "accepted" and not self.frontier.pending

    def settled(self, assessment: Assessment) -> bool:
        if self.complete():
            return True
        if assessment.status == "failed":
            return bool(self.goals & self.robust.defeated)
        return assessment.status == "verified" and self.goals.issubset(self.robust.certain)

    def obligations(self) -> tuple[Obligation, ...]:
        refs = self.frontier.heads | {self.data.root.ref}
        for candidates in self.frontier.pending.values():
            refs.update(candidates)
        missing = {
            fact.culprit
            for ref in refs
            if (fact := self.data.fact(ref)).cause == "missing_input" and fact.culprit is not None
        }
        rows: list[Obligation] = []
        uncertain = self.known.challenged - self.known.defeated
        unresolved = self.frontier.heads.difference(self.known.certain, self.known.defeated)
        circular = self.frontier.circular(unresolved, self.known, self.data.charge)
        for ref in sorted(refs | missing):
            fact = self.data.fact(ref)
            if ref in missing:
                rows.append(Obligation(ref, "missing_input", "missing_input"))
            elif fact.outcome in ("unattempted", "incomplete"):
                rows.append(Obligation(ref, fact.outcome, fact.cause))
            elif ref in uncertain:
                rows.append(Obligation(ref, "unresolved_negative"))
            elif ref in circular:
                rows.append(Obligation(ref, "circular_dependence"))
            elif ref in unresolved:
                kind = self.data.artifacts[ref].kind
                rows.append(Obligation(ref, "custom_axiom" if kind == Kind.AXIOM else "open_claim"))
        return tuple(rows)


def _start_sign(start: Artifact) -> _Sign | None:
    if start.kind == Kind.PROOF:
        return "positive"
    if start.kind == Kind.REFUTATION:
        return "negative"
    return None


def _canonical(route: Route) -> Route:
    return Route(
        route.root_witness,
        tuple(sorted(route.discharges, key=lambda edge: (edge.consumer, edge.premise))),
    )


def _route_edges(data: _Input, route: Route) -> tuple[dict[Ref, set[Ref]], bool]:
    """Validate the named graph independently of the available observations."""
    start = data.artifacts[route.root_witness]
    if data.root.kind in _STATEMENTS:
        valid = start.target == data.root.ref and start.kind in _WITNESSES
    else:
        valid = data.root.ref == start.ref and start.kind in _WITNESSES
    selected: dict[Ref, set[Ref]] = defaultdict(set)
    children: dict[Ref, set[Ref]] = defaultdict(set)
    for edge in route.discharges:
        data.charge(1)
        step = data.artifacts[edge.witness]
        if step.kind != Kind.PROOF or step.target != edge.premise:
            valid = False
        if data.artifacts[edge.premise].kind != Kind.CLAIM:
            valid = False
        selected[edge.consumer].add(edge.premise)
        children[edge.consumer].add(step.ref)
    reached = {start.ref}
    stack = [start.ref]
    while stack:
        new = children[stack.pop()] - reached
        reached.update(new)
        stack.extend(new)
    return selected, valid and reached.issuperset(selected)


def _selection_refs(route: Route) -> set[Ref]:
    return {route.root_witness} | {edge.witness for edge in route.discharges}


def _route_complete(decision: _Decision, premises: set[Ref]) -> bool:
    unstable = decision.robust.challenged - decision.known.challenged
    unstable.update(decision.known.defeated - decision.robust.defeated)
    if not premises.isdisjoint(unstable):
        return False
    # Even if a head is already in the upper bound, a pending challenge
    # may resolve the circularity and move it into the lower bound.
    uncertain = premises & (decision.known.challenged - decision.known.defeated)
    return not decision.frontier.unresolved(uncertain, decision.known, decision.robust)


def _outcome(failed: bool, complete: bool, leaves: set[Ref]) -> _RouteOutcome:
    if failed:
        return "failed"
    if not complete:
        return "incomplete"
    return "conditional" if leaves else "closed"


def _route(decision: _Decision, route: Route, digest: bytes) -> RouteAssessment:
    data = decision.data
    selected, valid = _route_edges(data, route)
    valid = valid and data.fact(data.root.ref).outcome != "rejected"
    refs = _selection_refs(route)
    instances: list[tuple[Ref, bytes]] = []
    unexamined: set[Ref] = set()
    premises: set[Ref] = set()
    leaves: set[Ref] = set()
    for ref in sorted(refs):
        fact = data.fact(ref)
        if fact.outcome == "rejected":
            valid = False
        elif fact.outcome == "accepted" and fact.instance:
            instances.append((ref, fact.instance))
            body = data.body(ref)
            discharges = selected.get(ref, set())
            valid = valid and discharges <= body
            premises.update(body)
            leaves.update(body - discharges)
        else:
            unexamined.add(ref)
    defeated = premises & decision.known.defeated
    leaves.update(premises & (decision.known.challenged - defeated))
    leaves.difference_update(defeated)
    complete = not unexamined and _route_complete(decision, premises)
    return RouteAssessment(
        route,
        digest,
        _start_sign(data.artifacts[route.root_witness]),
        _outcome(not valid or bool(defeated), complete, leaves),
        complete,
        _ordered(leaves),
        _ordered(defeated),
        _ordered(unexamined),
        tuple(instances),
    )


def _questions(decision: _Decision, route: RouteAssessment | None) -> tuple[Ref, ...]:
    questions = decision.frontier.questions(decision.data, decision.goals, decision.robust)
    if route is None or route.outcome == "failed":
        return questions
    selected = [route.selection.root_witness, *route.unexamined]
    priority = (ref for ref in selected if decision.data.fact(ref).outcome == "unattempted")
    return tuple(dict.fromkeys((*priority, *questions)))


def _decide(data: _Input, program: _Program, options: EvaluationOptions) -> _Decision:
    index = options.witnesses_by_target
    if index is None:
        data.charge(len(data.artifacts))
        index = _index(data.artifacts)
    root = data.root.ref
    goals = {root} if data.root.kind in _STATEMENTS else data.body(root)
    if data.fact(root).outcome == "rejected" or (
        data.root.kind in _STATEMENTS and data.fact(root).outcome == "incomplete"
    ):
        goals.clear()
    frontier = _frontier(data, program, goals, index)
    known = program.bounds(set(), set())
    robust = frontier.robust_bounds(program, known, data)
    return _Decision(data, goals, known, robust, frontier)


def evaluate(
    root: Ref,
    artifacts: Mapping[Ref, Artifact],
    facts: Mapping[Ref, Fact],
    *,
    route: Route | None = None,
    options: EvaluationOptions = _DEFAULTS,
) -> Evaluation:
    """Assess an admitted request from a compatible snapshot of resolver facts.

    The optional reverse index must come from the same admitted context. The
    budget callback may interrupt any calculation before the result is returned.
    """
    data = _Input(artifacts[root], artifacts, facts, options.charge)
    program = data.program()
    decision = _decide(data, program, options)
    assessment = decision.assessment(options.local)
    rows = _supports(program, decision.known)
    citation = None
    if route is not None:
        data.charge(1 + len(route.discharges))
        citation = _route(
            decision, _canonical(route), options.route_digest or selection_digest(route)
        )
    data.charge(1 + len(rows) + len(decision.frontier.heads))
    return Evaluation(
        assessment,
        rows,
        decision.obligations(),
        _conflicts(rows),
        decision.settled(assessment),
        decision.complete(),
        citation,
        () if options.local else _questions(decision, citation),
    )


def _interrupted_route(
    artifacts: Mapping[Ref, Artifact], route: Route | None, digest: bytes | None
) -> RouteAssessment | None:
    if route is None:
        return None
    return RouteAssessment(
        _canonical(route),
        digest or selection_digest(route),
        _start_sign(artifacts[route.root_witness]),
        "incomplete",
        False,
        (),
        (),
        _ordered(_selection_refs(route)),
        (),
    )


def interrupted(
    root: Ref,
    artifacts: Mapping[Ref, Artifact],
    facts: Mapping[Ref, Fact],
    *,
    route: Route | None = None,
    cause: str,
    route_digest: bytes | None = None,
) -> Evaluation:
    """Return a conservative interrupted result without exposing partial inference."""
    artifact = artifacts[root]
    fact = facts.get(root, _PENDING)
    rejected = fact.outcome == "rejected"
    citation = _interrupted_route(artifacts, route, route_digest)
    assessment = Assessment(
        artifact.kind,
        "failed" if rejected else "unverifiable",
        artifact.declaration,
        artifact.target,
        (),
        (),
        _ordered(
            {
                ref
                for ref in set(fact.premises).union(artifact.assumptions)
                if facts.get(ref, _PENDING).outcome == "accepted"
            }
        ),
    )
    return Evaluation(
        assessment, (), (Obligation(root, "incomplete", cause),), (), rejected, False, citation, ()
    )
