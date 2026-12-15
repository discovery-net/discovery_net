# Stateful single-tier incremental coordinator composing BHypergraph + RFC 0002 algorithms.

from __future__ import annotations

from collections.abc import Hashable

from discovery_net.indexing.truth_propagation.algorithms import (
    TierState,
    pass1_cone_lfp,
    pass1_monotonic,
    pass2_cone_lfp,
    pass2_monotonic,
    recompute_footprints_on_cone,
)
from discovery_net.indexing.truth_propagation.bilattice import (
    SupportLevel,
    TruthPropagationMetrics,
)
from discovery_net.indexing.truth_propagation.hypergraph import (
    ArcChange,
    BHypergraph,
    HyperArc,
    TierDelta,
)


class TierEngine[N: Hashable]:
    """Maintains two-pass LFP and axiom-footprint state for one verification tier."""

    __slots__ = ("_graph", "_state")

    def __init__(self) -> None:
        self._graph: BHypergraph[N] = BHypergraph()
        self._state: TierState[N] = TierState()

    def ensure_node(self, node: N) -> None:
        self._graph.ensure_node(node)
        self._state.raw_top.setdefault(node, False)
        self._state.refuted.setdefault(node, False)
        self._state.support.setdefault(node, SupportLevel.UNPROVEN)

    def is_refuted(self, node: N) -> bool:
        return self._state.refuted.get(node, False)

    def support(self, node: N) -> SupportLevel:
        return self._state.support.get(node, SupportLevel.UNPROVEN)

    def axiom_footprint(self, node: N) -> frozenset[N]:
        return self._state.axioms.get(node, frozenset())

    def all_refuted_nodes(self) -> frozenset[N]:
        return frozenset(node for node, flag in self._state.refuted.items() if flag)

    def sync_arc(self, arc_id: str, arc: HyperArc[N] | None) -> ArcChange[N]:
        change = self._graph.sync_arc(arc_id, arc)
        if (
            change.increased
            or change.decreased
            or change.affected_ref_targets
            or (arc is None and arc_id in self._state.arc_support)
        ):
            self._state.reset_arc(arc_id, present=arc is not None)
        return change

    def set_grounded_axiom(self, node: N, grounded: bool) -> tuple[bool, bool]:
        self.ensure_node(node)
        return self._graph.set_grounded_axiom(node, grounded)

    def set_forced_refuted(self, forced: frozenset[N]) -> tuple[set[N], set[N]]:
        return self._graph.set_forced_refuted(forced)

    def recompute_all(self) -> TruthPropagationMetrics:
        """Full O(|V| + |E|) two-pass stratified LFP + axiom-footprint recomputation."""
        all_nodes = set(self._graph.nodes)
        all_arcs = set(self._graph.arcs)
        self._state.clear_for(self._graph)

        pass1_cone_lfp(
            self._graph,
            self._state,
            cone_nodes=all_nodes,
            cone_arcs=all_arcs,
            affected_ref_targets=all_nodes,
        )
        pass2_cone_lfp(
            self._graph,
            self._state,
            cone_nodes=all_nodes,
            cone_arcs=all_arcs,
        )
        recompute_footprints_on_cone(self._graph, self._state, all_nodes)

        count = len(all_nodes)
        return TruthPropagationMetrics(last_affected_nodes=count, last_rederived_nodes=count)

    def apply_delta(self, delta: TierDelta[N]) -> TruthPropagationMetrics:
        """Apply incremental monotonic propagation or localized DRed over C_aff."""
        affected_nodes: set[N] = set()
        rederived_nodes: set[N] = set()

        # Pass 1: Raw T and s^-
        flipped_on, flipped_off, touched1, rederived1 = self._apply_pass1_delta(delta)
        affected_nodes.update(touched1)
        rederived_nodes.update(rederived1)

        # Pass 2: Guarded {U < C < T} with frozen s^-
        support_changed, touched2, rederived2, pass2_arcs = self._apply_pass2_delta(
            delta,
            ref_flipped_on=flipped_on,
            ref_flipped_off=flipped_off,
        )
        affected_nodes.update(touched2)
        rederived_nodes.update(rederived2)

        # Pass 3: Axiom footprints over affected downstream cone
        fp_seeds: set[N] = (
            set(support_changed)
            | set(delta.ungrounded_axioms)
            | set(delta.newly_grounded_axioms)
            | set(delta.decreased_nodes)
        )
        for aid in delta.increased_arcs | delta.decreased_arcs | pass2_arcs:
            arc = self._graph.arcs.get(aid)
            if arc is not None:
                fp_seeds.update(arc.positive_outputs)
        if fp_seeds:
            fp_cone, _ = self._graph.forward_cone(seed_nodes=fp_seeds)
            affected_nodes.update(fp_cone)
            recompute_footprints_on_cone(self._graph, self._state, fp_cone)

        return TruthPropagationMetrics(
            last_affected_nodes=len(affected_nodes),
            last_rederived_nodes=len(rederived_nodes),
        )

    def _apply_pass1_delta(
        self,
        delta: TierDelta[N],
    ) -> tuple[set[N], set[N], set[N], set[N]]:
        decrease_seeds = set(delta.ungrounded_axioms) | set(delta.decreased_nodes)
        for aid in delta.decreased_arcs:
            arc = self._graph.arcs.get(aid)
            if arc is not None:
                decrease_seeds.update(arc.positive_outputs)

        base_ref_targets = (
            set(delta.extra_ref_targets) | delta.forced_ref_added | delta.forced_ref_removed
        )
        if not decrease_seeds and not delta.decreased_arcs:
            on, off, touched = pass1_monotonic(
                self._graph,
                self._state,
                seed_arcs=delta.increased_arcs,
                seed_nodes=delta.newly_grounded_axioms,
                affected_ref_targets=base_ref_targets,
            )
            return (on, off, touched, set())

        cone_nodes, cone_arcs = self._graph.forward_cone(
            seed_nodes=decrease_seeds,
            seed_arcs=delta.decreased_arcs | delta.increased_arcs,
        )
        ref_targets = set(base_ref_targets)
        for aid in cone_arcs:
            arc = self._graph.arcs.get(aid)
            if arc is not None:
                ref_targets.update(arc.negative_targets)
        flipped_on, flipped_off = pass1_cone_lfp(
            self._graph,
            self._state,
            cone_nodes=cone_nodes,
            cone_arcs=cone_arcs,
            affected_ref_targets=ref_targets,
        )
        touched = set(cone_nodes)
        outside_inc = delta.increased_arcs - cone_arcs
        outside_ax = delta.newly_grounded_axioms - cone_nodes
        if outside_inc or outside_ax:
            on2, off2, touched2 = pass1_monotonic(
                self._graph,
                self._state,
                seed_arcs=outside_inc,
                seed_nodes=outside_ax,
                affected_ref_targets=base_ref_targets,
            )
            flipped_on.update(on2)
            flipped_off.update(off2)
            touched.update(touched2)
        return (flipped_on, flipped_off, touched, cone_nodes)

    def _apply_pass2_delta(
        self,
        delta: TierDelta[N],
        *,
        ref_flipped_on: set[N],
        ref_flipped_off: set[N],
    ) -> tuple[set[N], set[N], set[N], set[str]]:
        decrease_arcs = set(delta.decreased_arcs)
        for node in ref_flipped_on:
            decrease_arcs.update(self._graph.arcs_by_premise(node))

        increase_arcs = set(delta.increased_arcs)
        for node in ref_flipped_off:
            increase_arcs.update(self._graph.arcs_by_premise(node))

        decrease_seeds = set(delta.ungrounded_axioms) | set(delta.decreased_nodes)
        for aid in decrease_arcs:
            arc = self._graph.arcs.get(aid)
            if arc is not None:
                decrease_seeds.update(arc.positive_outputs)

        touched_arcs = decrease_arcs | increase_arcs
        if not decrease_seeds and not decrease_arcs:
            upgraded = pass2_monotonic(
                self._graph,
                self._state,
                seed_arcs=increase_arcs,
                seed_nodes=delta.newly_grounded_axioms,
            )
            return (upgraded, upgraded, set(), touched_arcs)

        cone_nodes, cone_arcs = self._graph.forward_cone(
            seed_nodes=decrease_seeds,
            seed_arcs=touched_arcs,
        )
        old_supports = {n: self._state.support.get(n, SupportLevel.UNPROVEN) for n in cone_nodes}
        pass2_cone_lfp(self._graph, self._state, cone_nodes=cone_nodes, cone_arcs=cone_arcs)
        changed = {
            n
            for n in cone_nodes
            if self._state.support.get(n, SupportLevel.UNPROVEN) != old_supports[n]
        }
        touched = set(cone_nodes)
        outside_inc = increase_arcs - cone_arcs
        outside_ax = delta.newly_grounded_axioms - cone_nodes
        if outside_inc or outside_ax:
            upgraded = pass2_monotonic(
                self._graph,
                self._state,
                seed_arcs=outside_inc,
                seed_nodes=outside_ax,
            )
            changed.update(upgraded)
            touched.update(upgraded)
        return (changed, touched, cone_nodes, touched_arcs)
