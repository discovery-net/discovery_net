# Stratified bilattice (L_5^2) value ADTs and policy interfaces (RFC 0002).

from __future__ import annotations

from collections.abc import Hashable
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from typing import Protocol

from discovery_net.knowledge_graph import ArtifactRef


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


class SupportLevel(IntEnum):
    """Positive derivation support chain U < C < T."""

    UNPROVEN = 0
    CONDITIONAL = 1
    VERIFIED = 2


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


def combine_truth(support: SupportLevel, refuted: bool) -> TruthValue:
    """Map (s^+, s^-) in {U, C, T} x {0, 1} onto the bilattice L_5 (RFC 0002 Section 7)."""
    if refuted:
        if support is SupportLevel.VERIFIED:
            return TruthValue.CONTRADICTORY
        return TruthValue.REFUTED
    return support_to_truth(support)


def support_to_truth(support: SupportLevel) -> TruthValue:
    """Project positive support U < C < T onto a non-refuted TruthValue."""
    if support is SupportLevel.VERIFIED:
        return TruthValue.VERIFIED
    if support is SupportLevel.CONDITIONAL:
        return TruthValue.CONDITIONAL
    return TruthValue.UNPROVEN


def footprint_key[N: Hashable](footprint: frozenset[N]) -> tuple[int, tuple[str, ...]]:
    """Deterministic total order over axiom footprints: smallest cardinality, then lexicographic."""
    return (len(footprint), tuple(sorted(str(node) for node in footprint)))
