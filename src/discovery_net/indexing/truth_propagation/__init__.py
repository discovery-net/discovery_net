# Stratified bilattice (L_5^2), B-hypergraph ADTs, DRed algorithms, and evaluator (RFC 0002).

from discovery_net.indexing.truth_propagation.algorithms import compute_grounded_defeated
from discovery_net.indexing.truth_propagation.bilattice import (
    ClaimValuation,
    DefeaterPolicy,
    LeanVerdict,
    SupportLevel,
    TruthPropagationMetrics,
    TruthValue,
    WitnessValuation,
    combine_truth,
    footprint_key,
    support_to_truth,
)
from discovery_net.indexing.truth_propagation.evaluator import TruthGraphEvaluator
from discovery_net.indexing.truth_propagation.hypergraph import (
    ArcChange,
    BHypergraph,
    HyperArc,
    TierDelta,
)
from discovery_net.indexing.truth_propagation.tier_engine import TierEngine

__all__ = [
    "ArcChange",
    "BHypergraph",
    "ClaimValuation",
    "DefeaterPolicy",
    "HyperArc",
    "LeanVerdict",
    "SupportLevel",
    "TierDelta",
    "TierEngine",
    "TruthGraphEvaluator",
    "TruthPropagationMetrics",
    "TruthValue",
    "WitnessValuation",
    "combine_truth",
    "compute_grounded_defeated",
    "footprint_key",
    "support_to_truth",
]
