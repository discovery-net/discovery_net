# Generic directed AND-OR B-hypergraph ADT and mutation-delta tracker (RFC 0002 Section 6).

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Hashable, Iterable
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class HyperArc[N: Hashable]:
    """One directed AND-gate hyperarc: (deps, asms) -> (owner, positive_targets, negative_targets).

    - `deps`: required dependencies evaluated strictly by `s^+(x)` (no conditional boost).
    - `asms`: open assumptions evaluated by `max(C, s^+(x))` when unrefuted (`s^-(x) == 0`).
    - `owner`: witness or definition node that carries the arc's own valuation.
    - `positive_targets`: claim nodes justified by this arc (OR-gate inputs).
    - `negative_targets`: claim/axiom nodes refuted when this arc reaches raw T in Pass 1.
    """

    arc_id: str
    owner: N
    deps: frozenset[N] = frozenset()
    asms: frozenset[N] = frozenset()
    positive_targets: frozenset[N] = frozenset()
    negative_targets: frozenset[N] = frozenset()
    enabled: bool = True

    @property
    def all_premises(self) -> frozenset[N]:
        return self.deps | self.asms

    @property
    def positive_outputs(self) -> tuple[N, ...]:
        return (self.owner, *self.positive_targets)


@dataclass(frozen=True, slots=True)
class ArcChange[N: Hashable]:
    """Monotonicity summary returned when an arc is inserted, updated, or removed."""

    increased: bool
    decreased: bool
    decreased_nodes: frozenset[N]
    affected_ref_targets: frozenset[N]


@dataclass(slots=True)
class TierDelta[N: Hashable]:
    """Accumulates structural changes on a BHypergraph for one incremental evaluation step."""

    increased_arcs: set[str] = field(default_factory=set)
    decreased_arcs: set[str] = field(default_factory=set)
    decreased_nodes: set[N] = field(default_factory=set)
    newly_grounded_axioms: set[N] = field(default_factory=set)
    ungrounded_axioms: set[N] = field(default_factory=set)
    forced_ref_added: set[N] = field(default_factory=set)
    forced_ref_removed: set[N] = field(default_factory=set)
    extra_ref_targets: set[N] = field(default_factory=set)

    def record_arc_change(self, arc_id: str, change: ArcChange[N]) -> None:
        if change.increased:
            self.increased_arcs.add(arc_id)
        if change.decreased:
            self.decreased_arcs.add(arc_id)
            self.decreased_nodes.update(change.decreased_nodes)
        self.extra_ref_targets.update(change.affected_ref_targets)

    def record_axiom_change(self, node: N, *, added: bool, removed: bool) -> None:
        if added:
            self.newly_grounded_axioms.add(node)
        if removed:
            self.ungrounded_axioms.add(node)

    def record_forced_refuted(self, *, added: set[N], removed: set[N]) -> None:
        self.forced_ref_added.update(added)
        self.forced_ref_removed.update(removed)


class BHypergraph[N: Hashable]:
    """Mutable adjacency index for a directed Horn B-hypergraph with grounded axioms."""

    __slots__ = (
        "_arcs",
        "_arcs_by_owner",
        "_arcs_by_premise",
        "_forced_refuted",
        "_grounded_axioms",
        "_negative_arcs_by_target",
        "_nodes",
        "_positive_arcs_by_target",
    )

    def __init__(self) -> None:
        self._nodes: set[N] = set()
        self._grounded_axioms: set[N] = set()
        self._forced_refuted: set[N] = set()
        self._arcs: dict[str, HyperArc[N]] = {}
        self._arcs_by_owner: defaultdict[N, set[str]] = defaultdict(set)
        self._arcs_by_premise: defaultdict[N, set[str]] = defaultdict(set)
        self._positive_arcs_by_target: defaultdict[N, set[str]] = defaultdict(set)
        self._negative_arcs_by_target: defaultdict[N, set[str]] = defaultdict(set)

    @property
    def nodes(self) -> set[N]:
        return self._nodes

    @property
    def arcs(self) -> dict[str, HyperArc[N]]:
        return self._arcs

    @property
    def grounded_axioms(self) -> set[N]:
        return self._grounded_axioms

    @property
    def forced_refuted(self) -> set[N]:
        return self._forced_refuted

    def ensure_node(self, node: N) -> None:
        self._nodes.add(node)

    def arcs_by_premise(self, premise: N) -> frozenset[str] | set[str]:
        return self._arcs_by_premise.get(premise, ()) or frozenset()

    def positive_arcs_for(self, target: N) -> frozenset[str] | set[str]:
        return self._positive_arcs_by_target.get(target, ()) or frozenset()

    def negative_arcs_for(self, target: N) -> frozenset[str] | set[str]:
        return self._negative_arcs_by_target.get(target, ()) or frozenset()

    def set_grounded_axiom(self, node: N, grounded: bool) -> tuple[bool, bool]:
        self.ensure_node(node)
        was_grounded = node in self._grounded_axioms
        if was_grounded == grounded:
            return (False, False)
        if grounded:
            self._grounded_axioms.add(node)
            return (True, False)
        self._grounded_axioms.remove(node)
        return (False, True)

    def set_forced_refuted(self, forced: frozenset[N]) -> tuple[set[N], set[N]]:
        added = set(forced - self._forced_refuted)
        removed = set(self._forced_refuted - forced)
        for node in added:
            self.ensure_node(node)
        self._forced_refuted = set(forced)
        return (added, removed)

    def sync_arc(self, arc_id: str, arc: HyperArc[N] | None) -> ArcChange[N]:
        """Insert, replace, or remove `arc_id` and classify its monotonicity impact."""
        old = self._arcs.get(arc_id)
        if old == arc:
            return ArcChange(
                increased=False,
                decreased=False,
                decreased_nodes=frozenset(),
                affected_ref_targets=frozenset(),
            )

        affected_ref: set[N] = set()
        if old is not None:
            self._unlink(old)
            affected_ref.update(old.negative_targets)
        if arc is not None:
            self._link(arc)
            affected_ref.update(arc.negative_targets)

        if old is None:
            return ArcChange(
                increased=arc is not None and arc.enabled,
                decreased=False,
                decreased_nodes=frozenset(),
                affected_ref_targets=frozenset(affected_ref),
            )
        if arc is None:
            dec_nodes = frozenset(old.positive_outputs) if old.enabled else frozenset()
            return ArcChange(
                increased=False,
                decreased=old.enabled,
                decreased_nodes=dec_nodes,
                affected_ref_targets=frozenset(affected_ref),
            )

        decreased = old.enabled and (
            not arc.enabled
            or arc.owner != old.owner
            or not (old.positive_targets <= arc.positive_targets)
            or not (old.negative_targets <= arc.negative_targets)
            or not (arc.deps <= old.deps)
            or not (arc.asms <= old.asms)
        )
        increased = arc.enabled and (
            not old.enabled
            or arc.owner != old.owner
            or not (arc.positive_targets <= old.positive_targets)
            or not (arc.negative_targets <= old.negative_targets)
            or not (old.deps <= arc.deps)
            or not (old.asms <= arc.asms)
        )
        dec_nodes = frozenset(old.positive_outputs) if decreased else frozenset()
        return ArcChange(
            increased=increased,
            decreased=decreased,
            decreased_nodes=dec_nodes,
            affected_ref_targets=frozenset(affected_ref),
        )

    def forward_cone(
        self,
        *,
        seed_nodes: Iterable[N],
        seed_arcs: Iterable[str] = (),
    ) -> tuple[set[N], set[str]]:
        """Collect all downstream nodes and arcs reachable from seeds along positive outputs."""
        cone_nodes: set[N] = set()
        cone_arcs: set[str] = set()
        queue: deque[N] = deque()

        for node in seed_nodes:
            if node in self._nodes and node not in cone_nodes:
                cone_nodes.add(node)
                queue.append(node)

        for aid in seed_arcs:
            arc = self._arcs.get(aid)
            if arc is None:
                continue
            cone_arcs.add(aid)
            for target in arc.positive_outputs:
                if target not in cone_nodes:
                    cone_nodes.add(target)
                    queue.append(target)

        while queue:
            current = queue.popleft()
            for aid in self._arcs_by_premise.get(current, ()):
                if aid in cone_arcs:
                    continue
                arc = self._arcs[aid]
                cone_arcs.add(aid)
                for target in arc.positive_outputs:
                    if target not in cone_nodes:
                        cone_nodes.add(target)
                        queue.append(target)

        return cone_nodes, cone_arcs

    def _link(self, arc: HyperArc[N]) -> None:
        self._arcs[arc.arc_id] = arc
        self.ensure_node(arc.owner)
        self._arcs_by_owner[arc.owner].add(arc.arc_id)
        self._positive_arcs_by_target[arc.owner].add(arc.arc_id)
        for premise in arc.all_premises:
            self.ensure_node(premise)
            self._arcs_by_premise[premise].add(arc.arc_id)
        for target in arc.positive_targets:
            self.ensure_node(target)
            self._positive_arcs_by_target[target].add(arc.arc_id)
        for target in arc.negative_targets:
            self.ensure_node(target)
            self._negative_arcs_by_target[target].add(arc.arc_id)

    def _unlink(self, arc: HyperArc[N]) -> None:
        self._arcs.pop(arc.arc_id, None)
        self._arcs_by_owner[arc.owner].discard(arc.arc_id)
        self._positive_arcs_by_target[arc.owner].discard(arc.arc_id)
        for premise in arc.all_premises:
            self._arcs_by_premise[premise].discard(arc.arc_id)
        for target in arc.positive_targets:
            self._positive_arcs_by_target[target].discard(arc.arc_id)
        for target in arc.negative_targets:
            self._negative_arcs_by_target[target].discard(arc.arc_id)
