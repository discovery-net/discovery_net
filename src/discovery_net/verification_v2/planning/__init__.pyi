"""Plan required work within the supplied graph, independently of execution and storage."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from ..contracts import Artifact, Observation, Ref, Source, VerificationContext
from ..resources import Budget

@dataclass(frozen=True, slots=True)
class PlannedJob:
    """Preserve compilation order and the artifact's separate import and target roles."""

    artifact: Artifact
    compilation_order: tuple[Source, ...]
    premises: tuple[Ref, ...]

@dataclass(frozen=True, slots=True)
class PlanningFailure:
    culprit: Ref
    kind: Literal["missing", "invalid"]
    cause: str
    known_premises: tuple[Ref, ...]

class Plan:
    """Per-request structural state. Commit a complete extension or none of it."""

    def __init__(self, context: VerificationContext, *, budget: Budget) -> None: ...
    def required_closure(self, roots: frozenset[Ref], *, budget: Budget) -> frozenset[Ref]:
        """Identify supplied mandatory inputs for all selected roots before any cache lookup."""
        ...
    def extend(
        self, root: Ref, observed: Mapping[Ref, Observation], *, budget: Budget
    ) -> tuple[PlannedJob, ...] | PlanningFailure:
        """Return jobs in prerequisite order, preserving known premises on failure."""
        ...
