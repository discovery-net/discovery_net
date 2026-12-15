# Enumerations describing stratified knowledge-graph planes, sorts, and relationships.

from enum import StrEnum


class NodePlane(StrEnum):
    """The three disjoint stratification planes of the knowledge graph."""

    DEDUCTIVE = "deductive"  # Plane M: object-language mathematical terms
    EPISTEMIC = "epistemic"  # Plane E: meta-level judgments, defeaters, alignment
    ORGANIZATIONAL = "organizational"  # Plane O: taxonomy and discourse


class NodeSort(StrEnum):
    """The core logical sorts partitioned across the three graph planes."""

    DEFINITION = "definition"  # M_Def: conservative definitions/structures
    AXIOM = "axiom"  # M_Ax: non-conservative postulates (tracked in axiom footprint)
    CLAIM = "claim"  # M_Prop: truth-bearing propositions (status derived from witnesses)
    PROOF = "proof"  # M_Wit+: positive derivation witness (AND-node)
    COUNTEREXAMPLE = "counterexample"  # M_Wit-: negative refutation witness (AND-node)
    META = "meta"  # Plane E: epistemic/meta judgments
    ORG = "org"  # Plane O: organizational and discourse nodes


class ContributionKind(StrEnum):
    """The minimal orthogonal mathematical, epistemic, or organizational role of a contribution."""

    # Plane M: Deductive Object-Language (5 irreducible sorts)
    DEFINITION = "definition"
    AXIOM = "axiom"
    CLAIM = "claim"
    PROOF = "proof"
    COUNTEREXAMPLE = "counterexample"

    # Plane E: Epistemic / Structured Peer Review (1 sort; polarity lives on edges)
    REVIEW = "review"

    # Plane O: Organizational / Discourse (2 sorts)
    MATHEMATICAL_AREA = "mathematical_area"
    DISCUSSION = "discussion"


class RelationKind(StrEnum):
    """A minimal orthogonal typed edge connecting two contributions."""

    # Plane M: Deductive Spine (bipartite AND-OR hypergraph; author-gated, informal M_R only)
    USES_CONTEXT = "uses_context"
    ASSUMES = "assumes"
    PROVES = "proves"
    REFUTES = "refutes"

    # Plane E: Epistemic / Review Overlay (alignment and review polarity; non-deductive)
    FORMALIZES = "formalizes"
    ATTESTS = "attests"
    DEFEATS = "defeats"
    RETRACTS = "retracts"

    # Plane O: Organizational / Discourse
    SUBAREA_OF = "subarea_of"
    ABOUT = "about"
    REPLIES_TO = "replies_to"
    CITES = "cites"


class LeanRole(StrEnum):
    """The formal verification role of a Lean 4 contribution."""

    CONTEXT = "context"
    STATEMENT = "statement"
    PROOF = "proof"
    REFUTATION = "refutation"
