# Stratified bilattice (L_5^2) two-pass LFP and incremental DRed truth-propagation engine.

from __future__ import annotations

import heapq
from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from typing import Protocol, final

from discovery_net.indexing.knowledge_graph_index import KnowledgeGraphIndex
from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    ContributionRelation,
    LeanRole,
    RelationKind,
)
from discovery_net.node.store.artifact_ledger_store import ArtifactLedgerSnapshot
from discovery_net.wire import artifact_ref as envelope_artifact_ref
from discovery_net.wire import decode_payload

_DEFEAT_RELATIONS = frozenset(
    {
        RelationKind.CONTRADICTS,
        RelationKind.RETRACTS,
        RelationKind.CORRECTS,
    }
)
_DEFEATER_CONTRIBUTION_KINDS = frozenset(
    {
        ContributionKind.OBJECTION,
        ContributionKind.RETRACTION,
        ContributionKind.ERRATUM,
    }
)
_WITNESS_KINDS = frozenset(
    {
        ContributionKind.PROOF,
        ContributionKind.COUNTEREXAMPLE,
    }
)
_CLAIM_OR_AXIOM_KINDS = frozenset(
    {
        ContributionKind.CLAIM,
        ContributionKind.AXIOM,
    }
)


class TruthValue(StrEnum):
    """Five-valued epistemic bilattice L_5 for one verification tier."""

    UNPROVEN = "unproven"
    CONDITIONAL = "conditional"
    VERIFIED = "verified"
    REFUTED = "refuted"
    CONTRADICTORY = "contradictory"


class LeanVerdict(StrEnum):
    """Local kernel-check outcome supplied for a Lean-bearing contribution."""

    UNCHECKED = "unchecked"
    CERTIFIED = "certified"
    FAILED = "failed"


class _SupportLevel(IntEnum):
    """Positive derivation support chain U < C < T."""

    UNPROVEN = 0
    CONDITIONAL = 1
    VERIFIED = 2


class _DungStatus(IntEnum):
    """Grounded extension acceptability state for epistemic defeaters."""

    UNDECIDED = 0
    IN = 1
    OUT = 2


@dataclass(frozen=True, slots=True, kw_only=True)
class ClaimValuation:
    """Stratified (L, R) valuation and axiom footprints for a claim or axiom."""

    lean: TruthValue
    reviewed: TruthValue
    lean_axioms: frozenset[ArtifactRef] = frozenset()
    reviewed_axioms: frozenset[ArtifactRef] = frozenset()


@dataclass(frozen=True, slots=True, kw_only=True)
class WitnessValuation:
    """Stratified (L, R) valuation for a proof or counterexample witness."""

    lean: TruthValue
    reviewed: TruthValue
    lean_axioms: frozenset[ArtifactRef] = frozenset()
    reviewed_axioms: frozenset[ArtifactRef] = frozenset()
    defeated_reviewed: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class TruthPropagationMetrics:
    """Locality telemetry for the most recent incremental update."""

    last_affected_nodes: int = 0
    last_rederived_nodes: int = 0


class DefeaterPolicy(Protocol):
    """Optional policy deciding whether an informal target node is defeated on tier R."""

    def is_defeated(
        self,
        target: ArtifactRef,
        incoming_defeaters: frozenset[ArtifactRef],
        grounded_defeated: bool,
    ) -> bool:
        """Return True if `target` should be treated as defeated on the reviewed tier."""


def _combine_truth(support: _SupportLevel, refuted: bool) -> TruthValue:
    if refuted:
        if support is _SupportLevel.VERIFIED:
            return TruthValue.CONTRADICTORY
        return TruthValue.REFUTED
    if support is _SupportLevel.VERIFIED:
        return TruthValue.VERIFIED
    if support is _SupportLevel.CONDITIONAL:
        return TruthValue.CONDITIONAL
    return TruthValue.UNPROVEN


def _support_to_truth(support: _SupportLevel) -> TruthValue:
    if support is _SupportLevel.VERIFIED:
        return TruthValue.VERIFIED
    if support is _SupportLevel.CONDITIONAL:
        return TruthValue.CONDITIONAL
    return TruthValue.UNPROVEN


def _footprint_key(footprint: frozenset[ArtifactRef]) -> tuple[int, tuple[str, ...]]:
    return (len(footprint), tuple(sorted(footprint)))


@dataclass(frozen=True, slots=True)
class _HyperArc:
    """One directed AND-gate hyperarc inside a single verification tier."""

    arc_id: str
    owner: ArtifactRef
    deps: frozenset[ArtifactRef]
    asms: frozenset[ArtifactRef]
    positive_targets: frozenset[ArtifactRef]
    negative_targets: frozenset[ArtifactRef]
    enabled: bool = True

    @property
    def all_premises(self) -> frozenset[ArtifactRef]:
        return self.deps | self.asms


class _TierEngine:
    """Two-pass stratified Dowling-Gallier LFP and DRed engine for one tier."""

    __slots__ = (
        "_arc_axioms",
        "_arc_raw_top",
        "_arc_support",
        "_arcs",
        "_arcs_by_owner",
        "_arcs_by_premise",
        "_axioms",
        "_forced_refuted",
        "_grounded_axioms",
        "_negative_arcs_by_target",
        "_nodes",
        "_positive_arcs_by_target",
        "_raw_top",
        "_refuted",
        "_support",
    )

    def __init__(self) -> None:
        self._nodes: set[ArtifactRef] = set()
        self._grounded_axioms: set[ArtifactRef] = set()
        self._forced_refuted: set[ArtifactRef] = set()
        self._arcs: dict[str, _HyperArc] = {}
        self._arcs_by_owner: defaultdict[ArtifactRef, set[str]] = defaultdict(set)
        self._arcs_by_premise: defaultdict[ArtifactRef, set[str]] = defaultdict(set)
        self._positive_arcs_by_target: defaultdict[ArtifactRef, set[str]] = defaultdict(set)
        self._negative_arcs_by_target: defaultdict[ArtifactRef, set[str]] = defaultdict(set)

        self._raw_top: dict[ArtifactRef, bool] = {}
        self._arc_raw_top: dict[str, bool] = {}
        self._refuted: dict[ArtifactRef, bool] = {}
        self._support: dict[ArtifactRef, _SupportLevel] = {}
        self._arc_support: dict[str, _SupportLevel] = {}
        self._axioms: dict[ArtifactRef, frozenset[ArtifactRef]] = {}
        self._arc_axioms: dict[str, frozenset[ArtifactRef]] = {}

    def ensure_node(self, node: ArtifactRef) -> None:
        if node not in self._nodes:
            self._nodes.add(node)
            self._raw_top.setdefault(node, False)
            self._refuted.setdefault(node, False)
            self._support.setdefault(node, _SupportLevel.UNPROVEN)

    def raw_top(self, node: ArtifactRef) -> bool:
        return self._raw_top.get(node, False)

    def is_refuted(self, node: ArtifactRef) -> bool:
        return self._refuted.get(node, False)

    def support(self, node: ArtifactRef) -> _SupportLevel:
        return self._support.get(node, _SupportLevel.UNPROVEN)

    def axiom_footprint(self, node: ArtifactRef) -> frozenset[ArtifactRef]:
        return self._axioms.get(node, frozenset())

    def all_refuted_nodes(self) -> frozenset[ArtifactRef]:
        return frozenset(node for node, flag in self._refuted.items() if flag)

    def sync_arc(
        self,
        arc: _HyperArc | None,
        arc_id: str,
    ) -> tuple[bool, bool, set[ArtifactRef], set[ArtifactRef]]:
        """Update one arc and return (increased, decreased, decreased_nodes, extra_ref_targets)."""
        old = self._arcs.get(arc_id)
        if old == arc:
            return (False, False, set(), set())

        extra_ref_targets: set[ArtifactRef] = set()
        if old is not None:
            self._unlink_arc(old)
            extra_ref_targets.update(old.negative_targets)
            self._arc_raw_top.pop(arc_id, None)
            self._arc_support.pop(arc_id, None)
            self._arc_axioms.pop(arc_id, None)

        if arc is not None:
            self._link_arc(arc)
            extra_ref_targets.update(arc.negative_targets)
            self._arc_raw_top[arc_id] = False
            self._arc_support[arc_id] = _SupportLevel.UNPROVEN

        if old is None:
            return (arc is not None and arc.enabled, False, set(), extra_ref_targets)
        if arc is None:
            dec_nodes = {old.owner, *old.positive_targets} if old.enabled else set()
            return (False, old.enabled, dec_nodes, extra_ref_targets)

        # Conservative monotonicity classification for an edited existing arc.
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
        dec_nodes = {old.owner, *old.positive_targets} if decreased else set()
        return (increased, decreased, dec_nodes, extra_ref_targets)

    def set_grounded_axiom(self, node: ArtifactRef, grounded: bool) -> tuple[bool, bool]:
        self.ensure_node(node)
        was_grounded = node in self._grounded_axioms
        if was_grounded == grounded:
            return (False, False)
        if grounded:
            self._grounded_axioms.add(node)
            return (True, False)
        self._grounded_axioms.remove(node)
        return (False, True)

    def set_forced_refuted(
        self, forced: frozenset[ArtifactRef]
    ) -> tuple[set[ArtifactRef], set[ArtifactRef]]:
        added = set(forced - self._forced_refuted)
        removed = set(self._forced_refuted - forced)
        for node in added:
            self.ensure_node(node)
        self._forced_refuted = set(forced)
        return (added, removed)

    def recompute_all(self) -> TruthPropagationMetrics:
        """Full O(|V| + |E|) two-pass stratified LFP + axiom footprint recomputation."""
        for node in self._nodes:
            self._raw_top[node] = False
            self._refuted[node] = False
            self._support[node] = _SupportLevel.UNPROVEN
        self._axioms.clear()
        self._arc_axioms.clear()
        for aid in self._arcs:
            self._arc_raw_top[aid] = False
            self._arc_support[aid] = _SupportLevel.UNPROVEN

        # Pass 1: Monotone raw top closure ignoring negative vetoes.
        self._run_pass1_on_cone(
            cone_nodes=set(self._nodes),
            cone_arcs=set(self._arcs),
            affected_ref_targets=set(self._nodes),
        )

        # Pass 2: Guarded {U < C < T} closure with frozen s^-.
        self._run_pass2_on_cone(
            cone_nodes=set(self._nodes),
            cone_arcs=set(self._arcs),
        )

        # Pass 3: Deterministic minimal-cardinality axiom footprint closure.
        self._recompute_footprints_on_cone(set(self._nodes))

        count = len(self._nodes)
        return TruthPropagationMetrics(
            last_affected_nodes=count,
            last_rederived_nodes=count,
        )

    def apply_delta(
        self,
        *,
        increased_arcs: set[str],
        decreased_arcs: set[str],
        decreased_nodes: set[ArtifactRef],
        newly_grounded_axioms: set[ArtifactRef],
        ungrounded_axioms: set[ArtifactRef],
        forced_ref_added: set[ArtifactRef],
        forced_ref_removed: set[ArtifactRef],
        extra_ref_targets: set[ArtifactRef],
    ) -> TruthPropagationMetrics:
        """Apply incremental monotonic propagation or localized DRed over C_aff."""
        affected_nodes: set[ArtifactRef] = set()
        rederived_nodes: set[ArtifactRef] = set()

        # --- Pass 1: Raw top & s^- ---
        pass1_decrease_seeds: set[ArtifactRef] = set(ungrounded_axioms) | set(decreased_nodes)
        for aid in decreased_arcs:
            arc = self._arcs.get(aid)
            if arc is not None:
                pass1_decrease_seeds.add(arc.owner)
                pass1_decrease_seeds.update(arc.positive_targets)

        ref_flipped_on: set[ArtifactRef] = set()
        ref_flipped_off: set[ArtifactRef] = set()

        if pass1_decrease_seeds or decreased_arcs:
            cone1_nodes, cone1_arcs = self._collect_forward_cone(
                seed_nodes=pass1_decrease_seeds,
                seed_arcs=decreased_arcs | increased_arcs,
            )
            affected_nodes.update(cone1_nodes)
            rederived_nodes.update(cone1_nodes)
            affected_ref_targets = set(extra_ref_targets) | forced_ref_added | forced_ref_removed
            for aid in cone1_arcs:
                arc = self._arcs.get(aid)
                if arc is not None:
                    affected_ref_targets.update(arc.negative_targets)
            ref_flipped_on, ref_flipped_off = self._run_pass1_on_cone(
                cone_nodes=cone1_nodes,
                cone_arcs=cone1_arcs,
                affected_ref_targets=affected_ref_targets,
            )
            # If increased_arcs also touched nodes outside cone1, propagate forward.
            outside_inc = {aid for aid in increased_arcs if aid not in cone1_arcs}
            outside_ax = {ax for ax in newly_grounded_axioms if ax not in cone1_nodes}
            if outside_inc or outside_ax:
                on2, off2, touched1 = self._propagate_pass1_monotonic(
                    seed_arcs=outside_inc,
                    seed_nodes=outside_ax,
                    forced_ref_added=forced_ref_added,
                    forced_ref_removed=forced_ref_removed,
                    extra_ref_targets=extra_ref_targets,
                )
                ref_flipped_on.update(on2)
                ref_flipped_off.update(off2)
                affected_nodes.update(touched1)
        else:
            ref_flipped_on, ref_flipped_off, touched1 = self._propagate_pass1_monotonic(
                seed_arcs=increased_arcs,
                seed_nodes=newly_grounded_axioms,
                forced_ref_added=forced_ref_added,
                forced_ref_removed=forced_ref_removed,
                extra_ref_targets=extra_ref_targets,
            )
            affected_nodes.update(touched1)

        # --- Pass 2: Guarded {U < C < T} with frozen s^- ---
        pass2_decrease_arcs = set(decreased_arcs)
        for node in ref_flipped_on:
            pass2_decrease_arcs.update(self._arcs_by_premise.get(node, ()))
        pass2_increase_arcs = set(increased_arcs)
        for node in ref_flipped_off:
            pass2_increase_arcs.update(self._arcs_by_premise.get(node, ()))

        pass2_decrease_seeds = set(ungrounded_axioms) | set(decreased_nodes)
        for aid in pass2_decrease_arcs:
            arc = self._arcs.get(aid)
            if arc is not None:
                pass2_decrease_seeds.add(arc.owner)
                pass2_decrease_seeds.update(arc.positive_targets)

        support_changed_nodes: set[ArtifactRef] = set()
        if pass2_decrease_seeds or pass2_decrease_arcs:
            cone2_nodes, cone2_arcs = self._collect_forward_cone(
                seed_nodes=pass2_decrease_seeds,
                seed_arcs=pass2_decrease_arcs | pass2_increase_arcs,
            )
            affected_nodes.update(cone2_nodes)
            rederived_nodes.update(cone2_nodes)
            old_supports = {n: self._support.get(n, _SupportLevel.UNPROVEN) for n in cone2_nodes}
            self._run_pass2_on_cone(cone_nodes=cone2_nodes, cone_arcs=cone2_arcs)
            for node in cone2_nodes:
                if self._support.get(node, _SupportLevel.UNPROVEN) != old_supports[node]:
                    support_changed_nodes.add(node)
            outside_inc2 = {aid for aid in pass2_increase_arcs if aid not in cone2_arcs}
            outside_ax2 = {ax for ax in newly_grounded_axioms if ax not in cone2_nodes}
            if outside_inc2 or outside_ax2:
                upgraded = self._propagate_pass2_monotonic(
                    seed_arcs=outside_inc2,
                    seed_nodes=outside_ax2,
                )
                support_changed_nodes.update(upgraded)
                affected_nodes.update(upgraded)
        else:
            upgraded = self._propagate_pass2_monotonic(
                seed_arcs=pass2_increase_arcs,
                seed_nodes=newly_grounded_axioms,
            )
            support_changed_nodes.update(upgraded)
            affected_nodes.update(upgraded)

        # --- Pass 3: Axiom footprints over affected downstream cone ---
        fp_seed_nodes = (
            set(support_changed_nodes)
            | set(ungrounded_axioms)
            | set(newly_grounded_axioms)
            | set(decreased_nodes)
        )
        for aid in increased_arcs | decreased_arcs | pass2_decrease_arcs | pass2_increase_arcs:
            arc = self._arcs.get(aid)
            if arc is not None:
                fp_seed_nodes.add(arc.owner)
                fp_seed_nodes.update(arc.positive_targets)
        if fp_seed_nodes:
            fp_cone_nodes, _ = self._collect_forward_cone(
                seed_nodes=fp_seed_nodes,
                seed_arcs=set(),
            )
            affected_nodes.update(fp_cone_nodes)
            self._recompute_footprints_on_cone(fp_cone_nodes)

        return TruthPropagationMetrics(
            last_affected_nodes=len(affected_nodes),
            last_rederived_nodes=len(rederived_nodes),
        )

    def _link_arc(self, arc: _HyperArc) -> None:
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

    def _unlink_arc(self, arc: _HyperArc) -> None:
        self._arcs.pop(arc.arc_id, None)
        self._arcs_by_owner[arc.owner].discard(arc.arc_id)
        self._positive_arcs_by_target[arc.owner].discard(arc.arc_id)
        for premise in arc.all_premises:
            self._arcs_by_premise[premise].discard(arc.arc_id)
        for target in arc.positive_targets:
            self._positive_arcs_by_target[target].discard(arc.arc_id)
        for target in arc.negative_targets:
            self._negative_arcs_by_target[target].discard(arc.arc_id)

    def _collect_forward_cone(
        self,
        *,
        seed_nodes: set[ArtifactRef],
        seed_arcs: set[str],
    ) -> tuple[set[ArtifactRef], set[str]]:
        cone_nodes: set[ArtifactRef] = set()
        cone_arcs: set[str] = set()
        queue: deque[ArtifactRef] = deque()

        for node in seed_nodes:
            if node in self._nodes and node not in cone_nodes:
                cone_nodes.add(node)
                queue.append(node)

        for aid in seed_arcs:
            arc = self._arcs.get(aid)
            if arc is None:
                continue
            cone_arcs.add(aid)
            for target in (arc.owner, *arc.positive_targets):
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
                for target in (arc.owner, *arc.positive_targets):
                    if target not in cone_nodes:
                        cone_nodes.add(target)
                        queue.append(target)

        return cone_nodes, cone_arcs

    def _run_pass1_on_cone(
        self,
        *,
        cone_nodes: set[ArtifactRef],
        cone_arcs: set[str],
        affected_ref_targets: set[ArtifactRef],
    ) -> tuple[set[ArtifactRef], set[ArtifactRef]]:
        for node in cone_nodes:
            self._raw_top[node] = False
        for aid in cone_arcs:
            self._arc_raw_top[aid] = False

        # Count missing premises BEFORE any mark_top() calls so every queue pop matches 1-to-1.
        missing: dict[str, int] = {}
        ready_arcs: list[str] = []
        for aid in cone_arcs:
            arc = self._arcs.get(aid)
            if arc is None or not arc.enabled:
                continue
            count = sum(1 for p in arc.all_premises if not self._raw_top.get(p, False))
            missing[aid] = count
            if count == 0:
                ready_arcs.append(aid)

        queue: deque[ArtifactRef] = deque()

        def mark_top(node: ArtifactRef) -> None:
            if not self._raw_top.get(node, False):
                self._raw_top[node] = True
                queue.append(node)

        for axiom in cone_nodes & self._grounded_axioms:
            mark_top(axiom)

        # Preserve surviving alternate OR-branches coming from outside cone_arcs.
        for node in cone_nodes:
            if self._raw_top[node]:
                continue
            for aid in self._positive_arcs_by_target.get(node, ()):
                if aid not in cone_arcs and self._arc_raw_top.get(aid, False):
                    mark_top(node)
                    break

        for aid in ready_arcs:
            if not self._arc_raw_top.get(aid, False):
                arc = self._arcs[aid]
                self._arc_raw_top[aid] = True
                mark_top(arc.owner)
                for target in arc.positive_targets:
                    mark_top(target)

        while queue:
            current = queue.popleft()
            for aid in self._arcs_by_premise.get(current, ()):
                if aid not in missing or self._arc_raw_top.get(aid, False):
                    continue
                missing[aid] -= 1
                if missing[aid] == 0:
                    arc = self._arcs[aid]
                    self._arc_raw_top[aid] = True
                    mark_top(arc.owner)
                    for target in arc.positive_targets:
                        mark_top(target)

        return self._refresh_refuted_flags(affected_ref_targets)

    def _propagate_pass1_monotonic(
        self,
        *,
        seed_arcs: set[str],
        seed_nodes: set[ArtifactRef],
        forced_ref_added: set[ArtifactRef],
        forced_ref_removed: set[ArtifactRef],
        extra_ref_targets: set[ArtifactRef],
    ) -> tuple[set[ArtifactRef], set[ArtifactRef], set[ArtifactRef]]:
        touched: set[ArtifactRef] = set()
        affected_ref_targets = (
            set(forced_ref_added) | set(forced_ref_removed) | set(extra_ref_targets)
        )
        queue: deque[ArtifactRef] = deque()

        def mark_top(node: ArtifactRef) -> None:
            if not self._raw_top.get(node, False):
                self._raw_top[node] = True
                touched.add(node)
                queue.append(node)

        for node in seed_nodes:
            if node in self._grounded_axioms:
                mark_top(node)

        for aid in seed_arcs:
            arc = self._arcs.get(aid)
            if arc is None or not arc.enabled or self._arc_raw_top.get(aid, False):
                continue
            if all(self._raw_top.get(p, False) for p in arc.all_premises):
                self._arc_raw_top[aid] = True
                affected_ref_targets.update(arc.negative_targets)
                mark_top(arc.owner)
                for target in arc.positive_targets:
                    mark_top(target)

        while queue:
            current = queue.popleft()
            for aid in self._arcs_by_premise.get(current, ()):
                if self._arc_raw_top.get(aid, False):
                    continue
                arc = self._arcs[aid]
                if not arc.enabled:
                    continue
                if all(self._raw_top.get(p, False) for p in arc.all_premises):
                    self._arc_raw_top[aid] = True
                    affected_ref_targets.update(arc.negative_targets)
                    mark_top(arc.owner)
                    for target in arc.positive_targets:
                        mark_top(target)

        flipped_on, flipped_off = self._refresh_refuted_flags(affected_ref_targets)
        touched.update(flipped_on)
        touched.update(flipped_off)
        return (flipped_on, flipped_off, touched)

    def _refresh_refuted_flags(
        self,
        targets: set[ArtifactRef],
    ) -> tuple[set[ArtifactRef], set[ArtifactRef]]:
        flipped_on: set[ArtifactRef] = set()
        flipped_off: set[ArtifactRef] = set()
        for target in targets:
            if target not in self._nodes:
                continue
            old_flag = self._refuted.get(target, False)
            new_flag = (target in self._forced_refuted) or any(
                self._arc_raw_top.get(aid, False)
                for aid in self._negative_arcs_by_target.get(target, ())
            )
            if new_flag != old_flag:
                self._refuted[target] = new_flag
                if new_flag:
                    flipped_on.add(target)
                else:
                    flipped_off.add(target)
        return (flipped_on, flipped_off)

    def _is_arc_inert(self, arc: _HyperArc) -> bool:
        if not arc.enabled:
            return True
        return any(self._refuted.get(p, False) for p in arc.all_premises)

    def _eval_arc_support_now(self, arc: _HyperArc) -> _SupportLevel:
        if self._is_arc_inert(arc):
            return _SupportLevel.UNPROVEN
        level = _SupportLevel.VERIFIED
        for dep in arc.deps:
            dep_level = self._support.get(dep, _SupportLevel.UNPROVEN)
            if dep_level < level:
                level = dep_level
            if level is _SupportLevel.UNPROVEN:
                return _SupportLevel.UNPROVEN
        for asm in arc.asms:
            asm_level = self._support.get(asm, _SupportLevel.UNPROVEN)
            effective = (
                _SupportLevel.VERIFIED
                if asm_level is _SupportLevel.VERIFIED
                else _SupportLevel.CONDITIONAL
            )
            if effective < level:
                level = effective
        return level

    def _run_pass2_on_cone(
        self,
        *,
        cone_nodes: set[ArtifactRef],
        cone_arcs: set[str],
    ) -> None:
        for node in cone_nodes:
            self._support[node] = _SupportLevel.UNPROVEN
        for aid in cone_arcs:
            self._arc_support[aid] = _SupportLevel.UNPROVEN

        # Count missing premises BEFORE any upgrade() calls so every queue pop matches 1-to-1.
        missing_c: dict[str, int] = {}
        missing_t: dict[str, int] = {}
        ready_c: list[str] = []
        ready_t: list[str] = []
        for aid in cone_arcs:
            arc = self._arcs.get(aid)
            if arc is None or self._is_arc_inert(arc):
                continue
            mc = sum(
                1
                for dep in arc.deps
                if self._support.get(dep, _SupportLevel.UNPROVEN) < _SupportLevel.CONDITIONAL
            )
            mt = sum(
                1
                for p in arc.all_premises
                if self._support.get(p, _SupportLevel.UNPROVEN) < _SupportLevel.VERIFIED
            )
            missing_c[aid] = mc
            missing_t[aid] = mt
            if mt == 0:
                ready_t.append(aid)
            elif mc == 0:
                ready_c.append(aid)

        queue_c: deque[ArtifactRef] = deque()
        queue_t: deque[ArtifactRef] = deque()

        def upgrade(node: ArtifactRef, level: _SupportLevel) -> None:
            current = self._support.get(node, _SupportLevel.UNPROVEN)
            if level <= current:
                return
            self._support[node] = level
            if current < _SupportLevel.CONDITIONAL <= level:
                queue_c.append(node)
            if current < _SupportLevel.VERIFIED <= level:
                queue_t.append(node)

        def fire_arc(aid: str, level: _SupportLevel) -> None:
            if level <= self._arc_support.get(aid, _SupportLevel.UNPROVEN):
                return
            self._arc_support[aid] = level
            arc = self._arcs[aid]
            upgrade(arc.owner, level)
            for target in arc.positive_targets:
                upgrade(target, level)

        for axiom in cone_nodes & self._grounded_axioms:
            upgrade(axiom, _SupportLevel.VERIFIED)

        # Preserve surviving external OR-branches into cone_nodes.
        for node in cone_nodes:
            best = self._support[node]
            for aid in self._positive_arcs_by_target.get(node, ()):
                if aid not in cone_arcs:
                    ext_level = self._arc_support.get(aid, _SupportLevel.UNPROVEN)
                    if ext_level > best:
                        best = ext_level
            upgrade(node, best)

        for aid in ready_t:
            fire_arc(aid, _SupportLevel.VERIFIED)
        for aid in ready_c:
            fire_arc(aid, _SupportLevel.CONDITIONAL)

        while queue_c or queue_t:
            while queue_c:
                node = queue_c.popleft()
                for aid in self._arcs_by_premise.get(node, ()):
                    if aid not in missing_c:
                        continue
                    arc = self._arcs[aid]
                    if node not in arc.deps:
                        continue
                    missing_c[aid] -= 1
                    if missing_c[aid] == 0:
                        fire_arc(aid, _SupportLevel.CONDITIONAL)

            while queue_t:
                node = queue_t.popleft()
                for aid in self._arcs_by_premise.get(node, ()):
                    if aid not in missing_t:
                        continue
                    missing_t[aid] -= 1
                    if missing_t[aid] == 0:
                        fire_arc(aid, _SupportLevel.VERIFIED)

    def _propagate_pass2_monotonic(
        self,
        *,
        seed_arcs: set[str],
        seed_nodes: set[ArtifactRef],
    ) -> set[ArtifactRef]:
        upgraded: set[ArtifactRef] = set()
        queue: deque[ArtifactRef] = deque()

        def upgrade(node: ArtifactRef, level: _SupportLevel) -> None:
            if level > self._support.get(node, _SupportLevel.UNPROVEN):
                self._support[node] = level
                upgraded.add(node)
                queue.append(node)

        for node in seed_nodes:
            if node in self._grounded_axioms:
                upgrade(node, _SupportLevel.VERIFIED)

        for aid in seed_arcs:
            arc = self._arcs.get(aid)
            if arc is None:
                continue
            level = self._eval_arc_support_now(arc)
            if level > self._arc_support.get(aid, _SupportLevel.UNPROVEN):
                self._arc_support[aid] = level
                upgrade(arc.owner, level)
                for target in arc.positive_targets:
                    upgrade(target, level)

        while queue:
            node = queue.popleft()
            for aid in self._arcs_by_premise.get(node, ()):
                arc = self._arcs[aid]
                level = self._eval_arc_support_now(arc)
                if level > self._arc_support.get(aid, _SupportLevel.UNPROVEN):
                    self._arc_support[aid] = level
                    upgrade(arc.owner, level)
                    for target in arc.positive_targets:
                        upgrade(target, level)

        return upgraded

    def _recompute_footprints_on_cone(self, cone_nodes: set[ArtifactRef]) -> None:
        cone_arcs: set[str] = set()
        for node in cone_nodes:
            self._axioms.pop(node, None)
            cone_arcs.update(self._positive_arcs_by_target.get(node, ()))
            cone_arcs.update(self._arcs_by_premise.get(node, ()))
        for aid in cone_arcs:
            self._arc_axioms.pop(aid, None)

        best_fp: dict[ArtifactRef, frozenset[ArtifactRef]] = {}
        heap: list[tuple[int, tuple[str, ...], ArtifactRef, frozenset[ArtifactRef]]] = []

        def push_candidate(node: ArtifactRef, fp: frozenset[ArtifactRef]) -> None:
            if node not in cone_nodes:
                return
            if self._support.get(node, _SupportLevel.UNPROVEN) is _SupportLevel.UNPROVEN:
                return
            current = best_fp.get(node)
            if current is None or _footprint_key(fp) < _footprint_key(current):
                best_fp[node] = fp
                key = _footprint_key(fp)
                heapq.heappush(heap, (key[0], key[1], node, fp))

        for axiom in cone_nodes & self._grounded_axioms:
            push_candidate(axiom, frozenset({axiom}))

        def try_arc_footprint(aid: str) -> frozenset[ArtifactRef] | None:
            arc = self._arcs.get(aid)
            if arc is None:
                return None
            arc_sup = self._arc_support.get(aid, _SupportLevel.UNPROVEN)
            if arc_sup is _SupportLevel.UNPROVEN:
                return None
            fp: set[ArtifactRef] = set()
            for dep in arc.deps:
                dep_fp = best_fp.get(dep) if dep in cone_nodes else self._axioms.get(dep)
                if dep_fp is None:
                    return None
                fp.update(dep_fp)
            for asm in arc.asms:
                # Only discharged (VERIFIED) assumptions and grounded AXIOMs substitute their
                # axiom footprints via Cut; undischarged (U/C) claims remain open hypotheses.
                if self._support.get(asm, _SupportLevel.UNPROVEN) is not _SupportLevel.VERIFIED:
                    continue
                asm_fp = best_fp.get(asm) if asm in cone_nodes else self._axioms.get(asm)
                if asm_fp is None:
                    return None
                fp.update(asm_fp)
            return frozenset(fp)

        for aid in cone_arcs:
            arc = self._arcs.get(aid)
            if arc is None:
                continue
            arc_sup = self._arc_support.get(aid, _SupportLevel.UNPROVEN)
            if arc_sup is _SupportLevel.UNPROVEN:
                continue
            fp = try_arc_footprint(aid)
            if fp is None:
                continue
            self._arc_axioms[aid] = fp
            for target in (arc.owner, *arc.positive_targets):
                if target in cone_nodes and self._support.get(target) == arc_sup:
                    push_candidate(target, fp)

        while heap:
            length, sorted_ids, node, fp = heapq.heappop(heap)
            if best_fp.get(node) != fp or (length, sorted_ids) != _footprint_key(fp):
                continue
            for aid in self._arcs_by_premise.get(node, ()):
                arc = self._arcs[aid]
                arc_sup = self._arc_support.get(aid, _SupportLevel.UNPROVEN)
                if arc_sup is _SupportLevel.UNPROVEN:
                    continue
                arc_fp = try_arc_footprint(aid)
                if arc_fp is None:
                    continue
                prev_arc_fp = self._arc_axioms.get(aid)
                if prev_arc_fp is None or _footprint_key(arc_fp) < _footprint_key(prev_arc_fp):
                    self._arc_axioms[aid] = arc_fp
                    for target in (arc.owner, *arc.positive_targets):
                        if target in cone_nodes and self._support.get(target) == arc_sup:
                            push_candidate(target, arc_fp)

        for node, fp in best_fp.items():
            self._axioms[node] = fp


@final
class TruthGraphEvaluator:
    """Off-consensus stratified bilattice (L_5^2) & DRed truth-propagation engine."""

    __slots__ = (
        "_assumes",
        "_contributions",
        "_defeat_in",
        "_defeat_out",
        "_defeated_nodes",
        "_defeater_policy",
        "_last_metrics",
        "_lean_engine",
        "_lean_verdicts",
        "_proves",
        "_refutes",
        "_reviewed_engine",
        "_uses_context",
    )

    def __init__(
        self,
        *,
        lean_verdicts: Mapping[ArtifactRef, LeanVerdict] | None = None,
        defeater_policy: DefeaterPolicy | None = None,
    ) -> None:
        self._contributions: dict[ArtifactRef, Contribution] = {}
        self._lean_verdicts: dict[ArtifactRef, LeanVerdict] = dict(lean_verdicts or {})
        self._defeater_policy = defeater_policy

        # Deductive relation indices (plane M)
        self._uses_context: defaultdict[ArtifactRef, set[ArtifactRef]] = defaultdict(set)
        self._assumes: defaultdict[ArtifactRef, set[ArtifactRef]] = defaultdict(set)
        self._proves: defaultdict[ArtifactRef, set[ArtifactRef]] = defaultdict(set)
        self._refutes: defaultdict[ArtifactRef, set[ArtifactRef]] = defaultdict(set)

        # Epistemic defeat graph (plane E -> Wit_R | E | Def)
        self._defeat_out: defaultdict[ArtifactRef, set[ArtifactRef]] = defaultdict(set)
        self._defeat_in: defaultdict[ArtifactRef, set[ArtifactRef]] = defaultdict(set)
        self._defeated_nodes: set[ArtifactRef] = set()

        self._lean_engine = _TierEngine()
        self._reviewed_engine = _TierEngine()
        self._last_metrics = TruthPropagationMetrics()

    @classmethod
    def from_index(
        cls,
        index: KnowledgeGraphIndex,
        *,
        lean_verdicts: Mapping[ArtifactRef, LeanVerdict] | None = None,
        defeater_policy: DefeaterPolicy | None = None,
    ) -> TruthGraphEvaluator:
        """Build an evaluator over every committed artifact in a KnowledgeGraphIndex."""
        evaluator = cls(lean_verdicts=lean_verdicts, defeater_policy=defeater_policy)
        for indexed in index.contributions():
            assert isinstance(indexed.artifact, Contribution)
            evaluator._contributions[indexed.artifact_ref] = indexed.artifact
        for indexed in index.relations():
            assert isinstance(indexed.artifact, ContributionRelation)
            evaluator._record_relation(indexed.artifact)
        evaluator.recompute_all()
        return evaluator

    @classmethod
    def from_snapshot(
        cls,
        snapshot: ArtifactLedgerSnapshot,
        *,
        lean_verdicts: Mapping[ArtifactRef, LeanVerdict] | None = None,
        defeater_policy: DefeaterPolicy | None = None,
    ) -> TruthGraphEvaluator:
        """Build an evaluator directly from a committed ArtifactLedgerSnapshot."""
        evaluator = cls(lean_verdicts=lean_verdicts, defeater_policy=defeater_policy)
        for entry in snapshot.entries:
            for envelope in entry.transaction.envelopes:
                artifact = decode_payload(envelope.payload_type, envelope.payload)
                if isinstance(artifact, Contribution):
                    evaluator._contributions[envelope_artifact_ref(envelope)] = artifact
                else:
                    evaluator._record_relation(artifact)
        evaluator.recompute_all()
        return evaluator

    @property
    def last_metrics(self) -> TruthPropagationMetrics:
        """Return locality metrics for the most recent incremental or full evaluation."""
        return self._last_metrics

    def add_contribution(self, reference: ArtifactRef, contribution: Contribution) -> None:
        """Add one contribution and update both tiers incrementally."""
        self._contributions[reference] = contribution
        self._apply_incremental(
            touched_nodes={reference}, defeat_graph_changed=self._is_defeater(reference)
        )

    def add_relation(self, relation: ContributionRelation) -> None:
        """Add one relation and update both tiers incrementally."""
        defeat_changed = self._record_relation(relation)
        touched: set[ArtifactRef] = set()
        if relation.kind in (
            RelationKind.USES_CONTEXT,
            RelationKind.ASSUMES,
            RelationKind.PROVES,
            RelationKind.REFUTES,
        ):
            touched.add(relation.from_contribution)
        self._apply_incremental(touched_nodes=touched, defeat_graph_changed=defeat_changed)

    def set_lean_verdict(self, reference: ArtifactRef, verdict: LeanVerdict) -> None:
        """Record or update a local Lean 4 verification verdict incrementally."""
        if not isinstance(verdict, LeanVerdict):
            raise TypeError("verdict must be a LeanVerdict")
        if self._lean_verdicts.get(reference, LeanVerdict.UNCHECKED) is verdict:
            self._last_metrics = TruthPropagationMetrics()
            return
        self._lean_verdicts[reference] = verdict
        self._apply_incremental(touched_nodes={reference}, defeat_graph_changed=False)

    def set_defeater_policy(self, policy: DefeaterPolicy | None) -> None:
        """Replace the reviewed-tier defeater policy and re-evaluate affected nodes."""
        self._defeater_policy = policy
        self._apply_incremental(touched_nodes=set(), defeat_graph_changed=True)

    def recompute_all(self) -> None:
        """Rebuild all internal tier arcs, Dung defeaters, and LFP valuations from scratch."""
        self._defeated_nodes = self._compute_defeated_nodes()
        self._lean_engine = _TierEngine()
        self._reviewed_engine = _TierEngine()

        for ref in self._contributions:
            self._sync_node_definitions(ref)

        m_lean = self._lean_engine.recompute_all()
        self._reviewed_engine.set_forced_refuted(self._lean_engine.all_refuted_nodes())
        m_rev = self._reviewed_engine.recompute_all()
        self._last_metrics = TruthPropagationMetrics(
            last_affected_nodes=max(m_lean.last_affected_nodes, m_rev.last_affected_nodes),
            last_rederived_nodes=max(m_lean.last_rederived_nodes, m_rev.last_rederived_nodes),
        )

    def claim_valuation(self, reference: ArtifactRef) -> ClaimValuation:
        """Return the stratified (L, R) valuation for a claim or axiom."""
        lean_sup = self._lean_engine.support(reference)
        lean_ref = self._lean_engine.is_refuted(reference)
        rev_sup = self._reviewed_engine.support(reference)
        rev_ref = self._reviewed_engine.is_refuted(reference)
        return ClaimValuation(
            lean=_combine_truth(lean_sup, lean_ref),
            reviewed=_combine_truth(rev_sup, rev_ref),
            lean_axioms=self._lean_engine.axiom_footprint(reference),
            reviewed_axioms=self._reviewed_engine.axiom_footprint(reference),
        )

    def witness_valuation(self, reference: ArtifactRef) -> WitnessValuation:
        """Return the stratified (L, R) valuation for a proof or counterexample witness."""
        lean_sup = self._lean_engine.support(reference)
        rev_sup = self._reviewed_engine.support(reference)
        verdict = self._lean_verdicts.get(reference, LeanVerdict.UNCHECKED)
        defeated_rev = verdict is LeanVerdict.FAILED or (
            verdict is not LeanVerdict.CERTIFIED and reference in self._defeated_nodes
        )
        return WitnessValuation(
            lean=_support_to_truth(lean_sup),
            reviewed=_support_to_truth(rev_sup),
            lean_axioms=self._lean_engine.axiom_footprint(reference),
            reviewed_axioms=self._reviewed_engine.axiom_footprint(reference),
            defeated_reviewed=defeated_rev,
        )

    def all_claim_valuations(self) -> dict[ArtifactRef, ClaimValuation]:
        """Return valuations for all claim and axiom contributions."""
        return {
            ref: self.claim_valuation(ref)
            for ref, contrib in self._contributions.items()
            if contrib.kind in _CLAIM_OR_AXIOM_KINDS
        }

    def all_witness_valuations(self) -> dict[ArtifactRef, WitnessValuation]:
        """Return valuations for all proof and counterexample contributions."""
        return {
            ref: self.witness_valuation(ref)
            for ref, contrib in self._contributions.items()
            if contrib.kind in _WITNESS_KINDS
        }

    def _is_defeater(self, reference: ArtifactRef) -> bool:
        contrib = self._contributions.get(reference)
        return contrib is not None and contrib.kind in _DEFEATER_CONTRIBUTION_KINDS

    def _record_relation(self, relation: ContributionRelation) -> bool:
        src = relation.from_contribution
        dst = relation.to_contribution
        if relation.kind is RelationKind.USES_CONTEXT:
            self._uses_context[src].add(dst)
            return False
        if relation.kind is RelationKind.ASSUMES:
            self._assumes[src].add(dst)
            return False
        if relation.kind is RelationKind.PROVES:
            self._proves[src].add(dst)
            return False
        if relation.kind is RelationKind.REFUTES:
            self._refutes[src].add(dst)
            return False
        if relation.kind in _DEFEAT_RELATIONS:
            self._defeat_out[src].add(dst)
            self._defeat_in[dst].add(src)
            return True
        return False

    def _compute_defeated_nodes(self) -> set[ArtifactRef]:
        """Compute Dung grounded acceptability over plane-E defeat attacks."""
        attackers_by_node: dict[ArtifactRef, set[ArtifactRef]] = {}
        epistemic_nodes: set[ArtifactRef] = set()
        for src, targets in self._defeat_out.items():
            if not self._is_defeater(src):
                continue
            epistemic_nodes.add(src)
            for dst in targets:
                attackers_by_node.setdefault(dst, set()).add(src)
                if self._is_defeater(dst):
                    epistemic_nodes.add(dst)

        # Grounded extension fixed point over epistemic defeater nodes.
        status: dict[ArtifactRef, _DungStatus] = {
            node: _DungStatus.UNDECIDED for node in epistemic_nodes
        }
        changed = True
        while changed:
            changed = False
            for node in epistemic_nodes:
                if status[node] is not _DungStatus.UNDECIDED:
                    continue
                attackers = attackers_by_node.get(node, ())
                if any(
                    status.get(att, _DungStatus.UNDECIDED) is _DungStatus.IN for att in attackers
                ):
                    status[node] = _DungStatus.OUT
                    changed = True
                elif all(
                    status.get(att, _DungStatus.UNDECIDED) is _DungStatus.OUT for att in attackers
                ):
                    status[node] = _DungStatus.IN
                    changed = True

        defeated: set[ArtifactRef] = set()
        for target, attackers in attackers_by_node.items():
            grounded = any(status.get(att) is _DungStatus.IN for att in attackers)
            if self._defeater_policy is not None:
                is_def = self._defeater_policy.is_defeated(
                    target,
                    frozenset(attackers),
                    grounded,
                )
            else:
                is_def = grounded
            if is_def:
                defeated.add(target)
        return defeated

    def _build_node_arcs(
        self,
        reference: ArtifactRef,
    ) -> tuple[
        bool,
        _HyperArc | None,
        bool,
        _HyperArc | None,
        _HyperArc | None,
    ]:
        """Return (lean_ax, lean_arc, rev_ax, rev_formal_arc, rev_informal_arc) for one node."""
        contrib = self._contributions.get(reference)
        if contrib is None:
            return (False, None, False, None, None)

        verdict = self._lean_verdicts.get(reference, LeanVerdict.UNCHECKED)
        lean_certified = contrib.lean is not None and verdict is LeanVerdict.CERTIFIED
        lean_failed = contrib.lean is not None and verdict is LeanVerdict.FAILED
        defeated_rev = reference in self._defeated_nodes

        if contrib.kind is ContributionKind.AXIOM:
            return (lean_certified, None, not lean_failed and not defeated_rev, None, None)

        if contrib.kind is ContributionKind.DEFINITION:
            lean_arc: _HyperArc | None = None
            if lean_certified and contrib.lean is not None:
                lean_arc = _HyperArc(
                    arc_id=f"L:{reference}",
                    owner=reference,
                    deps=frozenset(contrib.lean.dependencies),
                    asms=frozenset(),
                    positive_targets=frozenset(),
                    negative_targets=frozenset(),
                    enabled=True,
                )
            rev_formal: _HyperArc | None = None
            if lean_certified and contrib.lean is not None:
                rev_formal = _HyperArc(
                    arc_id=f"RF:{reference}",
                    owner=reference,
                    deps=frozenset(contrib.lean.dependencies),
                    asms=frozenset(),
                    positive_targets=frozenset(),
                    negative_targets=frozenset(),
                    enabled=True,
                )
            rev_informal: _HyperArc | None = None
            if not lean_certified and not lean_failed:
                rev_informal = _HyperArc(
                    arc_id=f"RI:{reference}",
                    owner=reference,
                    deps=frozenset(self._uses_context.get(reference, ())),
                    asms=frozenset(),
                    positive_targets=frozenset(),
                    negative_targets=frozenset(),
                    enabled=not defeated_rev,
                )
            return (False, lean_arc, False, rev_formal, rev_informal)

        if contrib.kind not in _WITNESS_KINDS:
            return (False, None, False, None, None)

        # Witness (PROOF or COUNTEREXAMPLE)
        lean_arc = None
        rev_formal = None
        formal_target: ArtifactRef | None = None
        if lean_certified and contrib.lean is not None:
            spec = contrib.lean
            target = spec.target
            target_contrib = self._contributions.get(target) if target is not None else None
            valid_lean_target = target is not None and (
                target_contrib is None or target_contrib.lean is not None
            )
            pos_targets: frozenset[ArtifactRef] = (
                frozenset({target})
                if (spec.role is LeanRole.PROOF and valid_lean_target and target is not None)
                else frozenset()
            )
            neg_targets: frozenset[ArtifactRef] = (
                frozenset({target})
                if (spec.role is LeanRole.REFUTATION and valid_lean_target and target is not None)
                else frozenset()
            )
            formal_target = target if valid_lean_target else None
            lean_arc = _HyperArc(
                arc_id=f"L:{reference}",
                owner=reference,
                deps=frozenset(spec.dependencies),
                asms=frozenset(spec.assumptions),
                positive_targets=pos_targets,
                negative_targets=neg_targets,
                enabled=True,
            )
            rev_formal = _HyperArc(
                arc_id=f"RF:{reference}",
                owner=reference,
                deps=frozenset(spec.dependencies),
                asms=frozenset(spec.assumptions),
                positive_targets=pos_targets,
                negative_targets=neg_targets,
                enabled=True,
            )

        rev_informal = None
        if not lean_failed:
            rel_pos = (
                frozenset(self._proves.get(reference, ()))
                if contrib.kind is ContributionKind.PROOF
                else frozenset()
            )
            rel_neg = (
                frozenset(self._refutes.get(reference, ()))
                if contrib.kind is ContributionKind.COUNTEREXAMPLE
                else frozenset()
            )
            if lean_certified and formal_target is not None:
                # Extra informal targets beyond the kernel-checked Lean target stay defeasible.
                rel_pos = rel_pos - {formal_target}
                rel_neg = rel_neg - {formal_target}
            if (not lean_certified) or rel_pos or rel_neg:
                rev_informal = _HyperArc(
                    arc_id=f"RI:{reference}",
                    owner=reference,
                    deps=frozenset(self._uses_context.get(reference, ())),
                    asms=frozenset(self._assumes.get(reference, ())),
                    positive_targets=rel_pos,
                    negative_targets=rel_neg,
                    enabled=not defeated_rev,
                )

        return (False, lean_arc, False, rev_formal, rev_informal)

    def _sync_node_definitions(self, reference: ArtifactRef) -> None:
        self._lean_engine.ensure_node(reference)
        self._reviewed_engine.ensure_node(reference)
        lean_ax, lean_arc, rev_ax, rev_formal, rev_informal = self._build_node_arcs(reference)
        self._lean_engine.set_grounded_axiom(reference, lean_ax)
        self._lean_engine.sync_arc(lean_arc, f"L:{reference}")
        self._reviewed_engine.set_grounded_axiom(reference, rev_ax)
        self._reviewed_engine.sync_arc(rev_formal, f"RF:{reference}")
        self._reviewed_engine.sync_arc(rev_informal, f"RI:{reference}")

    def _apply_incremental(
        self,
        *,
        touched_nodes: set[ArtifactRef],
        defeat_graph_changed: bool,
    ) -> None:
        nodes_to_sync = set(touched_nodes)
        if defeat_graph_changed:
            new_defeated = self._compute_defeated_nodes()
            nodes_to_sync.update(self._defeated_nodes ^ new_defeated)
            self._defeated_nodes = new_defeated

        # If a new Lean claim/axiom arrived, re-sync any certified Lean witnesses targeting it.
        for ref in tuple(nodes_to_sync):
            contrib = self._contributions.get(ref)
            if contrib is not None and contrib.kind in _CLAIM_OR_AXIOM_KINDS:
                for witness_ref, witness in self._contributions.items():
                    if witness.lean is not None and witness.lean.target == ref:
                        nodes_to_sync.add(witness_ref)

        lean_inc: set[str] = set()
        lean_dec: set[str] = set()
        lean_dec_nodes: set[ArtifactRef] = set()
        lean_ax_add: set[ArtifactRef] = set()
        lean_ax_rem: set[ArtifactRef] = set()
        lean_ref_targets: set[ArtifactRef] = set()

        rev_inc: set[str] = set()
        rev_dec: set[str] = set()
        rev_dec_nodes: set[ArtifactRef] = set()
        rev_ax_add: set[ArtifactRef] = set()
        rev_ax_rem: set[ArtifactRef] = set()
        rev_ref_targets: set[ArtifactRef] = set()

        for ref in nodes_to_sync:
            self._lean_engine.ensure_node(ref)
            self._reviewed_engine.ensure_node(ref)
            lean_ax, lean_arc, rev_ax, rev_formal, rev_informal = self._build_node_arcs(ref)

            ax_inc, ax_dec = self._lean_engine.set_grounded_axiom(ref, lean_ax)
            if ax_inc:
                lean_ax_add.add(ref)
            if ax_dec:
                lean_ax_rem.add(ref)

            inc, dec, dec_nodes, extra = self._lean_engine.sync_arc(lean_arc, f"L:{ref}")
            if inc:
                lean_inc.add(f"L:{ref}")
            if dec:
                lean_dec.add(f"L:{ref}")
                lean_dec_nodes.update(dec_nodes)
            lean_ref_targets.update(extra)

            r_ax_inc, r_ax_dec = self._reviewed_engine.set_grounded_axiom(ref, rev_ax)
            if r_ax_inc:
                rev_ax_add.add(ref)
            if r_ax_dec:
                rev_ax_rem.add(ref)

            for aid, arc_obj in ((f"RF:{ref}", rev_formal), (f"RI:{ref}", rev_informal)):
                inc_r, dec_r, dec_nodes_r, extra_r = self._reviewed_engine.sync_arc(arc_obj, aid)
                if inc_r:
                    rev_inc.add(aid)
                if dec_r:
                    rev_dec.add(aid)
                    rev_dec_nodes.update(dec_nodes_r)
                rev_ref_targets.update(extra_r)

        m_lean = self._lean_engine.apply_delta(
            increased_arcs=lean_inc,
            decreased_arcs=lean_dec,
            decreased_nodes=lean_dec_nodes,
            newly_grounded_axioms=lean_ax_add,
            ungrounded_axioms=lean_ax_rem,
            forced_ref_added=set(),
            forced_ref_removed=set(),
            extra_ref_targets=lean_ref_targets,
        )

        # Law 3 (RFC 0002 Section 5): irrevocable Lean refutation forces reviewed refutation.
        forced_added, forced_removed = self._reviewed_engine.set_forced_refuted(
            self._lean_engine.all_refuted_nodes()
        )
        m_rev = self._reviewed_engine.apply_delta(
            increased_arcs=rev_inc,
            decreased_arcs=rev_dec,
            decreased_nodes=rev_dec_nodes,
            newly_grounded_axioms=rev_ax_add,
            ungrounded_axioms=rev_ax_rem,
            forced_ref_added=forced_added,
            forced_ref_removed=forced_removed,
            extra_ref_targets=rev_ref_targets,
        )

        self._last_metrics = TruthPropagationMetrics(
            last_affected_nodes=max(m_lean.last_affected_nodes, m_rev.last_affected_nodes),
            last_rederived_nodes=max(m_lean.last_rederived_nodes, m_rev.last_rederived_nodes),
        )
