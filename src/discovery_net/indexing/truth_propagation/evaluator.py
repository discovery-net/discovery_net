# Discovery Net domain facade projecting Contributions & Relations onto (L, R) TierEngines.

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import final

from discovery_net.indexing.knowledge_graph_index import KnowledgeGraphIndex
from discovery_net.indexing.truth_propagation.algorithms import compute_grounded_defeated
from discovery_net.indexing.truth_propagation.bilattice import (
    ClaimValuation,
    DefeaterPolicy,
    LeanVerdict,
    TruthPropagationMetrics,
    WitnessValuation,
    combine_truth,
    support_to_truth,
)
from discovery_net.indexing.truth_propagation.hypergraph import HyperArc, TierDelta
from discovery_net.indexing.truth_propagation.tier_engine import TierEngine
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
_WITNESS_KINDS = frozenset({ContributionKind.PROOF, ContributionKind.COUNTEREXAMPLE})
_CLAIM_OR_AXIOM_KINDS = frozenset({ContributionKind.CLAIM, ContributionKind.AXIOM})
_DEDUCTIVE_RELATIONS = frozenset(
    {
        RelationKind.USES_CONTEXT,
        RelationKind.ASSUMES,
        RelationKind.PROVES,
        RelationKind.REFUTES,
    }
)


@dataclass(frozen=True, slots=True)
class _NodeProjection:
    """Domain projection of one Contribution into formal (L) and reviewed (R) hypergraph inputs."""

    lean_axiom: bool = False
    lean_arc: HyperArc[ArtifactRef] | None = None
    reviewed_axiom: bool = False
    reviewed_formal_arc: HyperArc[ArtifactRef] | None = None
    reviewed_informal_arc: HyperArc[ArtifactRef] | None = None


@final
class TruthGraphEvaluator:
    """Off-consensus stratified bilattice (L_5^2) & DRed evaluator over Discovery Net artifacts."""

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

        self._uses_context: defaultdict[ArtifactRef, set[ArtifactRef]] = defaultdict(set)
        self._assumes: defaultdict[ArtifactRef, set[ArtifactRef]] = defaultdict(set)
        self._proves: defaultdict[ArtifactRef, set[ArtifactRef]] = defaultdict(set)
        self._refutes: defaultdict[ArtifactRef, set[ArtifactRef]] = defaultdict(set)

        self._defeat_out: defaultdict[ArtifactRef, set[ArtifactRef]] = defaultdict(set)
        self._defeat_in: defaultdict[ArtifactRef, set[ArtifactRef]] = defaultdict(set)
        self._defeated_nodes: set[ArtifactRef] = set()

        self._lean_engine: TierEngine[ArtifactRef] = TierEngine()
        self._reviewed_engine: TierEngine[ArtifactRef] = TierEngine()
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
            touched_nodes={reference},
            defeat_graph_changed=self._is_defeater(reference),
        )

    def add_relation(self, relation: ContributionRelation) -> None:
        """Add one relation and update both tiers incrementally."""
        defeat_changed = self._record_relation(relation)
        touched = {relation.from_contribution} if relation.kind in _DEDUCTIVE_RELATIONS else set()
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
        """Rebuild all tier arcs, Dung defeaters, and LFP valuations from scratch."""
        self._defeated_nodes = self._compute_defeated_nodes()
        self._lean_engine = TierEngine()
        self._reviewed_engine = TierEngine()

        for ref in self._contributions:
            self._sync_node(ref, lean_delta=None, reviewed_delta=None)

        m_lean = self._lean_engine.recompute_all()
        self._reviewed_engine.set_forced_refuted(self._lean_engine.all_refuted_nodes())
        m_rev = self._reviewed_engine.recompute_all()
        self._last_metrics = TruthPropagationMetrics(
            last_affected_nodes=max(m_lean.last_affected_nodes, m_rev.last_affected_nodes),
            last_rederived_nodes=max(m_lean.last_rederived_nodes, m_rev.last_rederived_nodes),
        )

    def claim_valuation(self, reference: ArtifactRef) -> ClaimValuation:
        """Return the stratified (L, R) valuation for a claim or axiom."""
        return ClaimValuation(
            lean=combine_truth(
                self._lean_engine.support(reference),
                self._lean_engine.is_refuted(reference),
            ),
            reviewed=combine_truth(
                self._reviewed_engine.support(reference),
                self._reviewed_engine.is_refuted(reference),
            ),
            lean_axioms=self._lean_engine.axiom_footprint(reference),
            reviewed_axioms=self._reviewed_engine.axiom_footprint(reference),
        )

    def witness_valuation(self, reference: ArtifactRef) -> WitnessValuation:
        """Return the stratified (L, R) valuation for a proof or counterexample witness."""
        verdict = self._lean_verdicts.get(reference, LeanVerdict.UNCHECKED)
        defeated_rev = verdict is LeanVerdict.FAILED or (
            verdict is not LeanVerdict.CERTIFIED and reference in self._defeated_nodes
        )
        return WitnessValuation(
            lean=support_to_truth(self._lean_engine.support(reference)),
            reviewed=support_to_truth(self._reviewed_engine.support(reference)),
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
        src, dst = relation.from_contribution, relation.to_contribution
        if relation.kind is RelationKind.USES_CONTEXT:
            self._uses_context[src].add(dst)
        elif relation.kind is RelationKind.ASSUMES:
            self._assumes[src].add(dst)
        elif relation.kind is RelationKind.PROVES:
            self._proves[src].add(dst)
        elif relation.kind is RelationKind.REFUTES:
            self._refutes[src].add(dst)
        elif relation.kind in _DEFEAT_RELATIONS:
            self._defeat_out[src].add(dst)
            self._defeat_in[dst].add(src)
            return True
        return False

    def _compute_defeated_nodes(self) -> set[ArtifactRef]:
        attackers_by_target: dict[ArtifactRef, set[ArtifactRef]] = {}
        epistemic_nodes: set[ArtifactRef] = set()
        for src, targets in self._defeat_out.items():
            if not self._is_defeater(src):
                continue
            epistemic_nodes.add(src)
            for dst in targets:
                attackers_by_target.setdefault(dst, set()).add(src)
                if self._is_defeater(dst):
                    epistemic_nodes.add(dst)

        policy_override = (
            self._defeater_policy.is_defeated if self._defeater_policy is not None else None
        )
        return compute_grounded_defeated(
            attackers_by_target,
            epistemic_nodes,
            policy_override=policy_override,
        )

    def _project_node(self, reference: ArtifactRef) -> _NodeProjection:
        contrib = self._contributions.get(reference)
        if contrib is None:
            return _NodeProjection()

        verdict = self._lean_verdicts.get(reference, LeanVerdict.UNCHECKED)
        lean_certified = contrib.lean is not None and verdict is LeanVerdict.CERTIFIED
        lean_failed = contrib.lean is not None and verdict is LeanVerdict.FAILED
        defeated_rev = reference in self._defeated_nodes

        if contrib.kind is ContributionKind.AXIOM:
            return _NodeProjection(
                lean_axiom=lean_certified,
                reviewed_axiom=not lean_failed and not defeated_rev,
            )

        if contrib.kind is ContributionKind.DEFINITION:
            lean_arc = (
                HyperArc(
                    arc_id=f"L:{reference}",
                    owner=reference,
                    deps=frozenset(contrib.lean.dependencies),
                )
                if lean_certified and contrib.lean is not None
                else None
            )
            rev_formal = replace(lean_arc, arc_id=f"RF:{reference}") if lean_arc else None
            rev_informal = (
                HyperArc(
                    arc_id=f"RI:{reference}",
                    owner=reference,
                    deps=frozenset(self._uses_context.get(reference, ())),
                    enabled=not defeated_rev,
                )
                if not lean_certified and not lean_failed
                else None
            )
            return _NodeProjection(
                lean_arc=lean_arc,
                reviewed_formal_arc=rev_formal,
                reviewed_informal_arc=rev_informal,
            )

        if contrib.kind not in _WITNESS_KINDS:
            return _NodeProjection()

        return self._project_witness(
            reference,
            contrib,
            lean_certified=lean_certified,
            lean_failed=lean_failed,
            defeated_rev=defeated_rev,
        )

    def _project_witness(
        self,
        reference: ArtifactRef,
        contrib: Contribution,
        *,
        lean_certified: bool,
        lean_failed: bool,
        defeated_rev: bool,
    ) -> _NodeProjection:
        lean_arc: HyperArc[ArtifactRef] | None = None
        formal_target: ArtifactRef | None = None

        if lean_certified and contrib.lean is not None:
            spec = contrib.lean
            target = spec.target
            target_contrib = self._contributions.get(target) if target is not None else None
            valid_lean_target = target is not None and (
                target_contrib is None or target_contrib.lean is not None
            )
            formal_target = target if valid_lean_target else None
            pos_targets = (
                frozenset({formal_target})
                if formal_target is not None and spec.role is LeanRole.PROOF
                else frozenset()
            )
            neg_targets = (
                frozenset({formal_target})
                if formal_target is not None and spec.role is LeanRole.REFUTATION
                else frozenset()
            )
            lean_arc = HyperArc(
                arc_id=f"L:{reference}",
                owner=reference,
                deps=frozenset(spec.dependencies),
                asms=frozenset(spec.assumptions),
                positive_targets=pos_targets,
                negative_targets=neg_targets,
            )

        rev_formal = replace(lean_arc, arc_id=f"RF:{reference}") if lean_arc else None
        rev_informal: HyperArc[ArtifactRef] | None = None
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
                rev_informal = HyperArc(
                    arc_id=f"RI:{reference}",
                    owner=reference,
                    deps=frozenset(self._uses_context.get(reference, ())),
                    asms=frozenset(self._assumes.get(reference, ())),
                    positive_targets=rel_pos,
                    negative_targets=rel_neg,
                    enabled=not defeated_rev,
                )

        return _NodeProjection(
            lean_arc=lean_arc,
            reviewed_formal_arc=rev_formal,
            reviewed_informal_arc=rev_informal,
        )

    def _sync_node(
        self,
        reference: ArtifactRef,
        *,
        lean_delta: TierDelta[ArtifactRef] | None,
        reviewed_delta: TierDelta[ArtifactRef] | None,
    ) -> None:
        self._lean_engine.ensure_node(reference)
        self._reviewed_engine.ensure_node(reference)
        proj = self._project_node(reference)

        l_ax_add, l_ax_rem = self._lean_engine.set_grounded_axiom(reference, proj.lean_axiom)
        l_change = self._lean_engine.sync_arc(f"L:{reference}", proj.lean_arc)
        if lean_delta is not None:
            lean_delta.record_axiom_change(reference, added=l_ax_add, removed=l_ax_rem)
            lean_delta.record_arc_change(f"L:{reference}", l_change)

        r_ax_add, r_ax_rem = self._reviewed_engine.set_grounded_axiom(
            reference, proj.reviewed_axiom
        )
        rf_change = self._reviewed_engine.sync_arc(f"RF:{reference}", proj.reviewed_formal_arc)
        ri_change = self._reviewed_engine.sync_arc(f"RI:{reference}", proj.reviewed_informal_arc)
        if reviewed_delta is not None:
            reviewed_delta.record_axiom_change(reference, added=r_ax_add, removed=r_ax_rem)
            reviewed_delta.record_arc_change(f"RF:{reference}", rf_change)
            reviewed_delta.record_arc_change(f"RI:{reference}", ri_change)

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

        lean_delta: TierDelta[ArtifactRef] = TierDelta()
        reviewed_delta: TierDelta[ArtifactRef] = TierDelta()
        for ref in nodes_to_sync:
            self._sync_node(ref, lean_delta=lean_delta, reviewed_delta=reviewed_delta)

        m_lean = self._lean_engine.apply_delta(lean_delta)

        # Law 3 (RFC 0002 Section 5): irrevocable Lean refutation forces reviewed refutation.
        forced_added, forced_removed = self._reviewed_engine.set_forced_refuted(
            self._lean_engine.all_refuted_nodes()
        )
        reviewed_delta.record_forced_refuted(added=forced_added, removed=forced_removed)
        m_rev = self._reviewed_engine.apply_delta(reviewed_delta)

        self._last_metrics = TruthPropagationMetrics(
            last_affected_nodes=max(m_lean.last_affected_nodes, m_rev.last_affected_nodes),
            last_rederived_nodes=max(m_lean.last_rederived_nodes, m_rev.last_rederived_nodes),
        )
