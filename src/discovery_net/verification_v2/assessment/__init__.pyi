"""Derive conclusions and outstanding questions without acquiring new evidence."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from ..contracts import Observation, Ref, Route, VerificationRequest
from ..resources import Budget

@dataclass(frozen=True, slots=True)
class Question:
    """Relevant work for the engine to consider. Assessment never dispatches it."""

    goal: Ref
    witness: Ref
    purpose: Literal["support", "challenge", "selected", "prerequisite"]

@dataclass(frozen=True, slots=True)
class Assessment:
    status: Literal["verified", "failed", "conditional", "well_formed", "unverifiable"]
    outcome_settled: bool
    explanation_complete: bool
    open_premises: tuple[Ref, ...]
    conflicts: tuple[Ref, ...]

@dataclass(frozen=True, slots=True)
class RouteAssessment:
    outcome: Literal["closed", "conditional", "failed", "incomplete"]
    open_premises: tuple[Ref, ...]
    defeated: tuple[Ref, ...]

@dataclass(frozen=True, slots=True)
class Evaluation:
    assessment: Assessment
    route: RouteAssessment | None
    outstanding: tuple[Question, ...]

def evaluate(
    request: VerificationRequest,
    observations: Mapping[Ref, Observation],
    *,
    route: Route | None,
    budget: Budget,
) -> Evaluation:
    """Assess ordinary support and any named derivation independently at one evidence prefix."""
    ...
