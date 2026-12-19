"""Work and coverage identified by inference for the engine's investigation."""

from dataclasses import dataclass
from enum import StrEnum

from ..contracts import Ref

class CheckReason(StrEnum):
    SUPPORT = "support"
    CHALLENGE = "challenge"
    SELECTED = "selected"
    PREREQUISITE = "prerequisite"

@dataclass(frozen=True, slots=True)
class CandidateCheck:
    """A check relevant to a goal's conclusion or its explanation."""

    goal_ref: Ref
    artifact_ref: Ref
    reason: CheckReason

@dataclass(frozen=True, slots=True)
class Completeness:
    """A settled outcome can still have an incomplete explanation."""

    outcome_settled: bool
    explanation_complete: bool

@dataclass(frozen=True, slots=True)
class Investigation:
    """An empty set of runnable checks alone cannot establish completeness."""

    candidate_checks: tuple[CandidateCheck, ...]
    completeness: Completeness
