# Pure graph algorithms for RFC 0002: Dung grounded extension, two-pass LFP, DRed, and footprints.

from __future__ import annotations

import heapq
from collections import deque
from collections.abc import Callable, Hashable, Mapping
from dataclasses import dataclass, field
from enum import IntEnum

from discovery_net.indexing.truth_propagation.bilattice import SupportLevel, footprint_key
from discovery_net.indexing.truth_propagation.hypergraph import BHypergraph, HyperArc


class _DungStatus(IntEnum):
    UNDECIDED = 0
    IN = 1
    OUT = 2


@dataclass(slots=True)
class TierState[N: Hashable]:
    """Fixed-point valuation state maintained alongside one BHypergraph."""

    raw_top: dict[N, bool] = field(default_factory=dict)
    arc_raw_top: dict[str, bool] = field(default_factory=dict)
    refuted: dict[N, bool] = field(default_factory=dict)
    support: dict[N, SupportLevel] = field(default_factory=dict)
    arc_support: dict[str, SupportLevel] = field(default_factory=dict)
    axioms: dict[N, frozenset[N]] = field(default_factory=dict)
    arc_axioms: dict[str, frozenset[N]] = field(default_factory=dict)

    def clear_for(self, graph: BHypergraph[N]) -> None:
        self.raw_top = dict.fromkeys(graph.nodes, False)
        self.arc_raw_top = dict.fromkeys(graph.arcs, False)
        self.refuted = dict.fromkeys(graph.nodes, False)
        self.support = dict.fromkeys(graph.nodes, SupportLevel.UNPROVEN)
        self.arc_support = dict.fromkeys(graph.arcs, SupportLevel.UNPROVEN)
        self.axioms.clear()
        self.arc_axioms.clear()

    def reset_arc(self, arc_id: str, *, present: bool) -> None:
        self.arc_axioms.pop(arc_id, None)
        if present:
            self.arc_raw_top[arc_id] = False
            self.arc_support[arc_id] = SupportLevel.UNPROVEN
        else:
            self.arc_raw_top.pop(arc_id, None)
            self.arc_support.pop(arc_id, None)


# ---------------------------------------------------------------------------
# 1. Dung Grounded Extension (Plane-E Defeater Acceptability)
# ---------------------------------------------------------------------------


def compute_grounded_defeated[N: Hashable](
    attackers_by_target: Mapping[N, set[N]],
    defeater_nodes: set[N],
    *,
    policy_override: Callable[[N, frozenset[N], bool], bool] | None = None,
) -> set[N]:
    """Compute defeated targets under Dung's grounded semantics (RFC 0002 Section 5).

    A defeater node is IN when all of its attackers are OUT, and OUT when at least one
    attacker is IN. A target is defeated if it has at least one IN attacker (unless
    overridden by `policy_override`).
    """
    status: dict[N, _DungStatus] = dict.fromkeys(defeater_nodes, _DungStatus.UNDECIDED)
    changed = True
    while changed:
        changed = False
        for node in defeater_nodes:
            if status[node] is not _DungStatus.UNDECIDED:
                continue
            attackers = attackers_by_target.get(node, ())
            if any(status.get(att, _DungStatus.UNDECIDED) is _DungStatus.IN for att in attackers):
                status[node] = _DungStatus.OUT
                changed = True
            elif all(
                status.get(att, _DungStatus.UNDECIDED) is _DungStatus.OUT for att in attackers
            ):
                status[node] = _DungStatus.IN
                changed = True

    defeated: set[N] = set()
    for target, attackers in attackers_by_target.items():
        grounded = any(status.get(att) is _DungStatus.IN for att in attackers)
        is_defeated = (
            policy_override(target, frozenset(attackers), grounded)
            if policy_override is not None
            else grounded
        )
        if is_defeated:
            defeated.add(target)
    return defeated


# ---------------------------------------------------------------------------
# 2. Pass 1: Monotone Raw-T & s^- Closure (Dowling-Gallier / DRed)
# ---------------------------------------------------------------------------


def refresh_refuted_flags[N: Hashable](
    graph: BHypergraph[N],
    state: TierState[N],
    targets: set[N],
) -> tuple[set[N], set[N]]:
    """Recompute s^-(t) for `targets` and return (flipped_on, flipped_off)."""
    flipped_on: set[N] = set()
    flipped_off: set[N] = set()
    for target in targets:
        if target not in graph.nodes:
            continue
        old_flag = state.refuted.get(target, False)
        new_flag = (target in graph.forced_refuted) or any(
            state.arc_raw_top.get(aid, False) for aid in graph.negative_arcs_for(target)
        )
        if new_flag != old_flag:
            state.refuted[target] = new_flag
            (flipped_on if new_flag else flipped_off).add(target)
    return (flipped_on, flipped_off)


def pass1_cone_lfp[N: Hashable](
    graph: BHypergraph[N],
    state: TierState[N],
    *,
    cone_nodes: set[N],
    cone_arcs: set[str],
    affected_ref_targets: set[N],
) -> tuple[set[N], set[N]]:
    """Run Pass-1 Dowling-Gallier LFP restricted to (cone_nodes, cone_arcs) (RFC 0002 Thm 2)."""
    for node in cone_nodes:
        state.raw_top[node] = False
    for aid in cone_arcs:
        state.arc_raw_top[aid] = False

    # Count missing premises BEFORE any mark_top() calls so queue pops match 1-to-1.
    missing: dict[str, int] = {}
    ready_arcs: list[str] = []
    for aid in cone_arcs:
        arc = graph.arcs.get(aid)
        if arc is None or not arc.enabled:
            continue
        count = sum(1 for p in arc.all_premises if not state.raw_top.get(p, False))
        missing[aid] = count
        if count == 0:
            ready_arcs.append(aid)

    queue: deque[N] = deque()

    def mark_top(node: N) -> None:
        if not state.raw_top.get(node, False):
            state.raw_top[node] = True
            queue.append(node)

    for axiom in cone_nodes & graph.grounded_axioms:
        mark_top(axiom)

    # Preserve surviving alternate OR-branches originating outside cone_arcs (DRed re-seeding).
    for node in cone_nodes:
        if state.raw_top[node]:
            continue
        if any(
            aid not in cone_arcs and state.arc_raw_top.get(aid, False)
            for aid in graph.positive_arcs_for(node)
        ):
            mark_top(node)

    for aid in ready_arcs:
        if not state.arc_raw_top.get(aid, False):
            state.arc_raw_top[aid] = True
            for target in graph.arcs[aid].positive_outputs:
                mark_top(target)

    while queue:
        current = queue.popleft()
        for aid in graph.arcs_by_premise(current):
            if aid not in missing or state.arc_raw_top.get(aid, False):
                continue
            missing[aid] -= 1
            if missing[aid] == 0:
                state.arc_raw_top[aid] = True
                for target in graph.arcs[aid].positive_outputs:
                    mark_top(target)

    return refresh_refuted_flags(graph, state, affected_ref_targets)


def pass1_monotonic[N: Hashable](
    graph: BHypergraph[N],
    state: TierState[N],
    *,
    seed_arcs: set[str],
    seed_nodes: set[N],
    affected_ref_targets: set[N],
) -> tuple[set[N], set[N], set[N]]:
    """Propagate purely monotonic Pass-1 additions forward in O(|delta_out|)."""
    touched: set[N] = set()
    ref_targets = set(affected_ref_targets)
    queue: deque[N] = deque()

    def mark_top(node: N) -> None:
        if not state.raw_top.get(node, False):
            state.raw_top[node] = True
            touched.add(node)
            queue.append(node)

    def try_fire(aid: str) -> None:
        arc = graph.arcs.get(aid)
        if arc is None or not arc.enabled or state.arc_raw_top.get(aid, False):
            return
        if all(state.raw_top.get(p, False) for p in arc.all_premises):
            state.arc_raw_top[aid] = True
            ref_targets.update(arc.negative_targets)
            for target in arc.positive_outputs:
                mark_top(target)

    for node in seed_nodes:
        if node in graph.grounded_axioms:
            mark_top(node)
    for aid in seed_arcs:
        try_fire(aid)

    while queue:
        current = queue.popleft()
        for aid in graph.arcs_by_premise(current):
            try_fire(aid)

    flipped_on, flipped_off = refresh_refuted_flags(graph, state, ref_targets)
    touched.update(flipped_on)
    touched.update(flipped_off)
    return (flipped_on, flipped_off, touched)


# ---------------------------------------------------------------------------
# 3. Pass 2: Guarded 3-Valued {U < C < T} Closure (Dowling-Gallier / DRed)
# ---------------------------------------------------------------------------


def is_arc_inert[N: Hashable](arc: HyperArc[N], state: TierState[N]) -> bool:
    """Return True if `arc` is disabled or assumes a refuted/contradictory premise."""
    if not arc.enabled:
        return True
    return any(state.refuted.get(p, False) for p in arc.all_premises)


def eval_arc_support[N: Hashable](arc: HyperArc[N], state: TierState[N]) -> SupportLevel:
    """Evaluate one AND-gate hyperarc under Pass-2 guarded semantics (RFC 0002 Section 7)."""
    if is_arc_inert(arc, state):
        return SupportLevel.UNPROVEN
    level = SupportLevel.VERIFIED
    for dep in arc.deps:
        dep_level = state.support.get(dep, SupportLevel.UNPROVEN)
        if dep_level < level:
            level = dep_level
        if level is SupportLevel.UNPROVEN:
            return SupportLevel.UNPROVEN
    for asm in arc.asms:
        asm_level = state.support.get(asm, SupportLevel.UNPROVEN)
        effective = (
            SupportLevel.VERIFIED
            if asm_level is SupportLevel.VERIFIED
            else SupportLevel.CONDITIONAL
        )
        if effective < level:
            level = effective
    return level


def pass2_cone_lfp[N: Hashable](
    graph: BHypergraph[N],
    state: TierState[N],
    *,
    cone_nodes: set[N],
    cone_arcs: set[str],
) -> None:
    """Run Pass-2 guarded two-counter Dowling-Gallier LFP restricted to (cone_nodes, cone_arcs)."""
    for node in cone_nodes:
        state.support[node] = SupportLevel.UNPROVEN
    for aid in cone_arcs:
        state.arc_support[aid] = SupportLevel.UNPROVEN

    # Count missing premises BEFORE any upgrade() calls so queue pops match 1-to-1.
    missing_c: dict[str, int] = {}
    missing_t: dict[str, int] = {}
    ready_c: list[str] = []
    ready_t: list[str] = []
    for aid in cone_arcs:
        arc = graph.arcs.get(aid)
        if arc is None or is_arc_inert(arc, state):
            continue
        mc = sum(
            1
            for dep in arc.deps
            if state.support.get(dep, SupportLevel.UNPROVEN) < SupportLevel.CONDITIONAL
        )
        mt = sum(
            1
            for p in arc.all_premises
            if state.support.get(p, SupportLevel.UNPROVEN) < SupportLevel.VERIFIED
        )
        missing_c[aid] = mc
        missing_t[aid] = mt
        if mt == 0:
            ready_t.append(aid)
        elif mc == 0:
            ready_c.append(aid)

    queue_c: deque[N] = deque()
    queue_t: deque[N] = deque()

    def upgrade(node: N, level: SupportLevel) -> None:
        current = state.support.get(node, SupportLevel.UNPROVEN)
        if level <= current:
            return
        state.support[node] = level
        if current < SupportLevel.CONDITIONAL <= level:
            queue_c.append(node)
        if current < SupportLevel.VERIFIED <= level:
            queue_t.append(node)

    def fire_arc(aid: str, level: SupportLevel) -> None:
        if level <= state.arc_support.get(aid, SupportLevel.UNPROVEN):
            return
        state.arc_support[aid] = level
        for target in graph.arcs[aid].positive_outputs:
            upgrade(target, level)

    for axiom in cone_nodes & graph.grounded_axioms:
        upgrade(axiom, SupportLevel.VERIFIED)

    # Preserve surviving alternate OR-branches originating outside cone_arcs.
    for node in cone_nodes:
        best = state.support[node]
        for aid in graph.positive_arcs_for(node):
            if aid not in cone_arcs:
                ext_level = state.arc_support.get(aid, SupportLevel.UNPROVEN)
                if ext_level > best:
                    best = ext_level
        upgrade(node, best)

    for aid in ready_t:
        fire_arc(aid, SupportLevel.VERIFIED)
    for aid in ready_c:
        fire_arc(aid, SupportLevel.CONDITIONAL)

    while queue_c or queue_t:
        while queue_c:
            node = queue_c.popleft()
            for aid in graph.arcs_by_premise(node):
                if aid not in missing_c or node not in graph.arcs[aid].deps:
                    continue
                missing_c[aid] -= 1
                if missing_c[aid] == 0:
                    fire_arc(aid, SupportLevel.CONDITIONAL)

        while queue_t:
            node = queue_t.popleft()
            for aid in graph.arcs_by_premise(node):
                if aid not in missing_t:
                    continue
                missing_t[aid] -= 1
                if missing_t[aid] == 0:
                    fire_arc(aid, SupportLevel.VERIFIED)


def pass2_monotonic[N: Hashable](
    graph: BHypergraph[N],
    state: TierState[N],
    *,
    seed_arcs: set[str],
    seed_nodes: set[N],
) -> set[N]:
    """Propagate purely monotonic Pass-2 upgrades forward in O(|delta_out|)."""
    upgraded: set[N] = set()
    queue: deque[N] = deque()

    def upgrade(node: N, level: SupportLevel) -> None:
        if level > state.support.get(node, SupportLevel.UNPROVEN):
            state.support[node] = level
            upgraded.add(node)
            queue.append(node)

    def try_fire(aid: str) -> None:
        arc = graph.arcs.get(aid)
        if arc is None:
            return
        level = eval_arc_support(arc, state)
        if level > state.arc_support.get(aid, SupportLevel.UNPROVEN):
            state.arc_support[aid] = level
            for target in arc.positive_outputs:
                upgrade(target, level)

    for node in seed_nodes:
        if node in graph.grounded_axioms:
            upgrade(node, SupportLevel.VERIFIED)
    for aid in seed_arcs:
        try_fire(aid)

    while queue:
        node = queue.popleft()
        for aid in graph.arcs_by_premise(node):
            try_fire(aid)

    return upgraded


# ---------------------------------------------------------------------------
# 4. Pass 3: Deterministic Minimal-Cardinality Axiom Footprint Relaxation
# ---------------------------------------------------------------------------


def recompute_footprints_on_cone[N: Hashable](
    graph: BHypergraph[N],
    state: TierState[N],
    cone_nodes: set[N],
) -> None:
    """Compute deterministic minimal-cardinality axiom footprints across `cone_nodes`.

    Only discharged (VERIFIED) assumptions and grounded AXIOMs substitute their axiom
    footprints via Cut; undischarged (U/C) claims remain open hypotheses with empty footprint.
    """
    cone_arcs: set[str] = set()
    for node in cone_nodes:
        state.axioms.pop(node, None)
        cone_arcs.update(graph.positive_arcs_for(node))
        cone_arcs.update(graph.arcs_by_premise(node))
    for aid in cone_arcs:
        state.arc_axioms.pop(aid, None)

    best_fp: dict[N, frozenset[N]] = {}
    heap: list[tuple[int, tuple[str, ...], int, N, frozenset[N]]] = []
    seq = 0

    def push_candidate(node: N, fp: frozenset[N]) -> None:
        nonlocal seq
        if node not in cone_nodes or state.support.get(node) is SupportLevel.UNPROVEN:
            return
        current = best_fp.get(node)
        if current is None or footprint_key(fp) < footprint_key(current):
            best_fp[node] = fp
            length, sorted_ids = footprint_key(fp)
            seq += 1
            heapq.heappush(heap, (length, sorted_ids, seq, node, fp))

    def try_arc_footprint(aid: str) -> frozenset[N] | None:
        arc = graph.arcs.get(aid)
        if arc is None or state.arc_support.get(aid) is SupportLevel.UNPROVEN:
            return None
        fp: set[N] = set()
        for dep in arc.deps:
            dep_fp = best_fp.get(dep) if dep in cone_nodes else state.axioms.get(dep)
            if dep_fp is None:
                return None
            fp.update(dep_fp)
        for asm in arc.asms:
            if state.support.get(asm, SupportLevel.UNPROVEN) is not SupportLevel.VERIFIED:
                continue
            asm_fp = best_fp.get(asm) if asm in cone_nodes else state.axioms.get(asm)
            if asm_fp is None:
                return None
            fp.update(asm_fp)
        return frozenset(fp)

    def relax_arc(aid: str) -> None:
        arc = graph.arcs.get(aid)
        if arc is None:
            return
        arc_sup = state.arc_support.get(aid, SupportLevel.UNPROVEN)
        if arc_sup is SupportLevel.UNPROVEN:
            return
        arc_fp = try_arc_footprint(aid)
        if arc_fp is None:
            return
        prev_fp = state.arc_axioms.get(aid)
        if prev_fp is None or footprint_key(arc_fp) < footprint_key(prev_fp):
            state.arc_axioms[aid] = arc_fp
            for target in arc.positive_outputs:
                if target in cone_nodes and state.support.get(target) == arc_sup:
                    push_candidate(target, arc_fp)

    for axiom in cone_nodes & graph.grounded_axioms:
        push_candidate(axiom, frozenset({axiom}))
    for aid in cone_arcs:
        relax_arc(aid)

    while heap:
        length, sorted_ids, _order, node, fp = heapq.heappop(heap)
        if best_fp.get(node) != fp or (length, sorted_ids) != footprint_key(fp):
            continue
        for aid in graph.arcs_by_premise(node):
            relax_arc(aid)

    state.axioms.update(best_fp)
