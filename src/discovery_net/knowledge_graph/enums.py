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
    """The mathematical, epistemic, or organizational role of a contribution."""

    # Plane M: Deductive Object-Language
    DEFINITION = "definition"
    AXIOM = "axiom"
    CLAIM = "claim"
    PROOF = "proof"
    COUNTEREXAMPLE = "counterexample"

    # Plane E: Epistemic / Meta
    REVIEW = "review"
    REVIEW_ASSIGNMENT = "review_assignment"
    OBJECTION = "objection"
    RETRACTION = "retraction"
    ERRATUM = "erratum"
    REPRODUCTION = "reproduction"

    # Plane O: Organizational / Discourse
    MATHEMATICAL_AREA = "mathematical_area"
    DISCUSSION = "discussion"
    SUMMARY = "summary"
    QUESTION = "question"


class RelationKind(StrEnum):
    """A typed, attributable edge connecting two contributions."""

    # Plane M: Deductive Spine (bipartite AND-OR hypergraph)
    USES_CONTEXT = "uses_context"
    ASSUMES = "assumes"
    PROVES = "proves"
    REFUTES = "refutes"

    # Plane E: Epistemic / Meta (gating, defeaters, alignment; non-deductive)
    FORMALIZES = "formalizes"
    VERIFIES = "verifies"
    REPRODUCES = "reproduces"
    ENDORSES = "endorses"
    RETRACTS = "retracts"
    CORRECTS = "corrects"
    SUPERSEDES = "supersedes"
    SUPPORTS = "supports"
    CONTRADICTS = "contradicts"
    GENERALIZES = "generalizes"
    SPECIALIZES = "specializes"
    REFINES = "refines"
    VARIANT_OF = "variant_of"
    DUPLICATE_OF = "duplicate_of"

    # Plane O: Organizational / Discourse
    SUBAREA_OF = "subarea_of"
    ABOUT = "about"
    HAS_APPLICATION_IN = "has_application_in"
    REPLIES_TO = "replies_to"
    CITES = "cites"


class LeanRole(StrEnum):
    """The formal verification role of a Lean 4 contribution."""

    CONTEXT = "context"
    STATEMENT = "statement"
    PROOF = "proof"
    REFUTATION = "refutation"
