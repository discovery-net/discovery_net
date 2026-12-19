"""Dependency planning and structural validation for verification graphs."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from ..contracts import Artifact, Observation, Ref, Source, VerificationContext
from ..resources import Budget

@dataclass(frozen=True, slots=True)
class PlannedJob:
    """A structurally validated artifact ready for local checking.

    Attributes:
        artifact: Original immutable artifact record.
        compilation_order: Artifact source files ordered by intra-artifact imports.
        premises: Effective assumptions required by this artifact, including inherited ones.
    """

    artifact: Artifact
    compilation_order: tuple[Source, ...]
    premises: tuple[Ref, ...]

@dataclass(frozen=True, slots=True)
class PlanningFailure:
    """Structural validation error or missing prerequisite found during planning.

    Attributes:
        culprit: Artifact identifier responsible for the failure.
        kind: Whether the culprit is missing from context or structurally invalid.
        cause: Machine-readable reason planning failed.
        known_premises: Validated premises discovered before planning stopped.
    """

    culprit: Ref
    kind: Literal["missing", "invalid"]
    cause: str
    known_premises: tuple[Ref, ...]

class Plan:
    """Incremental dependency planner for one verification request.

    Validates edge roles, cycles, and source order across successive roots within
    a single context. Extensions commit atomically: a failed or interrupted call
    leaves previously committed jobs intact.
    """

    def __init__(self, context: VerificationContext, *, budget: Budget) -> None: ...
    def required_closure(self, roots: frozenset[Ref], *, budget: Budget) -> frozenset[Ref]:
        """Returns all present mandatory prerequisites reachable from ``roots``."""
        ...
    def extend(
        self, root: Ref, observed: Mapping[Ref, Observation], *, budget: Budget
    ) -> tuple[PlannedJob, ...] | PlanningFailure:
        """Plans unchecked prerequisites for ``root`` in dependency order.

        Returns newly planned jobs ready for checking, or a ``PlanningFailure``
        preserving any known premises if a prerequisite is missing or invalid.
        """
        ...
