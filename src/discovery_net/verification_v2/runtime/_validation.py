"""Upfront request validation, policy mapping, and public outcome types.

Defines ``InvalidRequest``, ``LimitExceeded``, their literal reason aliases,
and the pure validation helpers invoked before planning, checking, or
evaluation run.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Literal, assert_never

from ..budget import Budget, BudgetExceeded
from ..checking import CheckPolicy
from ..evaluation import AssessmentResult, DerivationResult
from ..models import (
    Artifact,
    Axiom,
    Claim,
    Definition,
    Derivation,
    Mode,
    Proof,
    Ref,
    Refutation,
    VerificationRequest,
)

type InvalidRequestCause = Literal[
    "invalid_ref",
    "duplicate_ref",
    "unknown_root",
    "unknown_derivation_ref",
    "duplicate_discharge",
    "derivation_cycle",
]
type LimitStage = Literal["admission", "validation", "planning", "checking", "evaluation"]
type LimitScope = Literal["operation", "call"]
type LimitCause = Literal["work", "transient_bytes", "deadline", "sandbox_unavailable"]

_MAX_REF_LEN: Final[int] = 512
_REQUEST_BYTES_PER_ARTIFACT: Final[int] = 256
_DISCHARGE_BYTES: Final[int] = 160
_VALID_MODES: Final[frozenset[Mode]] = frozenset({"reuse", "replay", "rebuild", "rebuild_closure"})


@dataclass(frozen=True, slots=True)
class InvalidRequest:
    """Rejection returned when a verification request or derivation fails upfront validation.

    Attributes:
        cause: Specific graph or derivation envelope invariant that failed.
    """

    cause: InvalidRequestCause


@dataclass(frozen=True, slots=True)
class LimitExceeded:
    """Operational stop returned when concurrency or resource limits prevent a result.

    Attributes:
        stage: Pipeline stage where execution stopped.
        scope: Governing resource scope that fired (``operation`` or ``call``).
        cause: Resource ceiling or sandbox availability condition that stopped execution.
    """

    stage: LimitStage
    scope: LimitScope
    cause: LimitCause


type VerificationOutcome = AssessmentResult | InvalidRequest | LimitExceeded
type DerivationOutcome = DerivationResult | InvalidRequest | LimitExceeded


class _VisitState(StrEnum):
    VISITING = "visiting"
    DONE = "done"


@dataclass(frozen=True, slots=True)
class ValidatedRequest:
    """Validated context index and valid witness-by-target lookup tables."""

    by_ref: dict[Ref, Artifact]
    witnesses_by_target: dict[Ref, tuple[Ref, ...]]


@dataclass(frozen=True, slots=True)
class ValidatedDerivation:
    """Validated consumer-to-premise-to-witness discharge mapping."""

    discharge_map: dict[Ref, dict[Ref, Ref]]


def validate_mode(mode: Mode) -> None:
    """Rejects unrecognized cache/reproduction mode values with ``ValueError``."""
    if mode not in _VALID_MODES:
        raise ValueError(f"invalid mode: {mode!r}")


def policy_for(mode: Mode) -> CheckPolicy:
    """Maps a public ``Mode`` to the checking policy used for targeted artifacts."""
    match mode:
        case "reuse":
            return "reuse"
        case "replay":
            return "replay"
        case "rebuild" | "rebuild_closure":
            return "rebuild"
        case _:
            assert_never(mode)


def limit_from_budget(stage: LimitStage, exc: BudgetExceeded) -> LimitExceeded:
    """Converts an outer ``BudgetExceeded`` exception into a public ``LimitExceeded``."""
    match exc.scope:
        case "operation":
            return LimitExceeded(stage=stage, scope="operation", cause=exc.cause)
        case "call":
            return LimitExceeded(stage=stage, scope="call", cause=exc.cause)
        case "attempt":
            raise AssertionError("attempt-scope BudgetExceeded must be handled per candidate")
        case _:
            assert_never(exc.scope)


def _valid_utf8(text: str) -> bool:
    if text.isascii():
        return True
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _is_valid_ref(value: str) -> bool:
    if not value or len(value) > _MAX_REF_LEN or "\x00" in value or not value.strip():
        return False
    return _valid_utf8(value)


def _index_context(artifacts: tuple[Artifact, ...]) -> dict[Ref, Artifact] | InvalidRequest:
    by_ref: dict[Ref, Artifact] = {}
    has_duplicate = False
    for item in artifacts:
        if not _is_valid_ref(item.ref):
            return InvalidRequest("invalid_ref")
        if item.ref in by_ref:
            has_duplicate = True
            continue
        by_ref[item.ref] = item
    if has_duplicate:
        return InvalidRequest("duplicate_ref")
    return by_ref


def _valid_target_for(artifact: Artifact, by_ref: Mapping[Ref, Artifact]) -> Ref | None:
    match artifact:
        case Proof(target=target) if target is not None and _is_valid_ref(target):
            return target if isinstance(by_ref.get(target), Claim) else None
        case Refutation(target=target) if _is_valid_ref(target):
            return target if isinstance(by_ref.get(target), Claim | Axiom) else None
        case Definition() | Claim() | Axiom() | Proof() | Refutation():
            return None
        case _:
            assert_never(artifact)


def _build_witness_index(by_ref: Mapping[Ref, Artifact]) -> dict[Ref, tuple[Ref, ...]]:
    raw: dict[Ref, list[Ref]] = {}
    for ref, artifact in by_ref.items():
        target = _valid_target_for(artifact, by_ref)
        if target is not None:
            raw.setdefault(target, []).append(ref)
    return {target: tuple(sorted(refs)) for target, refs in raw.items()}


def validate_request(
    request: VerificationRequest, *, budget: Budget
) -> ValidatedRequest | InvalidRequest:
    """Validates request refs and root membership.

    Precedence is ``invalid_ref > duplicate_ref > unknown_root``.
    """
    if not _is_valid_ref(request.root):
        return InvalidRequest("invalid_ref")
    artifacts = request.context.artifacts
    budget.charge(1 + len(artifacts))
    with budget.reserve(_REQUEST_BYTES_PER_ARTIFACT * max(1, len(artifacts))):
        indexed = _index_context(artifacts)
        if isinstance(indexed, InvalidRequest):
            return indexed
        if request.root not in indexed:
            return InvalidRequest("unknown_root")
        witnesses = _build_witness_index(indexed)
    return ValidatedRequest(by_ref=indexed, witnesses_by_target=witnesses)


def _discharge_refs_valid(derivation: Derivation) -> InvalidRequest | None:
    for item in derivation.discharges:
        if (
            not _is_valid_ref(item.consumer)
            or not _is_valid_ref(item.premise)
            or not _is_valid_ref(item.witness)
        ):
            return InvalidRequest("invalid_ref")
    return None


def _discharge_refs_known(
    derivation: Derivation, by_ref: Mapping[Ref, Artifact]
) -> InvalidRequest | None:
    if derivation.root_witness not in by_ref:
        return InvalidRequest("unknown_derivation_ref")
    for item in derivation.discharges:
        if item.consumer not in by_ref or item.premise not in by_ref or item.witness not in by_ref:
            return InvalidRequest("unknown_derivation_ref")
    return None


def _build_discharge_map(derivation: Derivation) -> dict[Ref, dict[Ref, Ref]] | InvalidRequest:
    discharge_map: dict[Ref, dict[Ref, Ref]] = {}
    for item in derivation.discharges:
        per_consumer = discharge_map.setdefault(item.consumer, {})
        if item.premise in per_consumer:
            return InvalidRequest("duplicate_discharge")
        per_consumer[item.premise] = item.witness
    return discharge_map


def _has_cycle_from(
    start: Ref,
    discharge_map: Mapping[Ref, Mapping[Ref, Ref]],
    visit_states: dict[Ref, _VisitState],
    budget: Budget,
) -> bool:
    visit_states[start] = _VisitState.VISITING
    stack: list[tuple[Ref, list[Ref], int]] = [
        (start, list(discharge_map.get(start, {}).values()), 0)
    ]
    while stack:
        node, children, idx = stack[-1]
        budget.charge(1)
        if idx >= len(children):
            visit_states[node] = _VisitState.DONE
            stack.pop()
            continue
        stack[-1] = (node, children, idx + 1)
        nxt = children[idx]
        state = visit_states.get(nxt)
        if state is _VisitState.VISITING:
            return True
        if state is None:
            visit_states[nxt] = _VisitState.VISITING
            stack.append((nxt, list(discharge_map.get(nxt, {}).values()), 0))
    return False


def _has_discharge_cycle(discharge_map: Mapping[Ref, Mapping[Ref, Ref]], budget: Budget) -> bool:
    visit_states: dict[Ref, _VisitState] = {}
    for consumer in sorted(discharge_map):
        if consumer in visit_states:
            continue
        if _has_cycle_from(consumer, discharge_map, visit_states, budget):
            return True
    return False


def validate_derivation(
    derivation: Derivation,
    by_ref: Mapping[Ref, Artifact],
    *,
    budget: Budget,
) -> ValidatedDerivation | InvalidRequest:
    """Validates a derivation envelope.

    Precedence is ``invalid_ref > unknown_derivation_ref > duplicate_discharge > derivation_cycle``.
    """
    if not _is_valid_ref(derivation.root_witness):
        return InvalidRequest("invalid_ref")
    count = len(derivation.discharges)
    budget.charge(1 + count)
    with budget.reserve(_DISCHARGE_BYTES * max(1, count)):
        bad_ref = _discharge_refs_valid(derivation)
        if bad_ref is not None:
            return bad_ref
        missing = _discharge_refs_known(derivation, by_ref)
        if missing is not None:
            return missing
        discharge_map = _build_discharge_map(derivation)
        if isinstance(discharge_map, InvalidRequest):
            return discharge_map
        if _has_discharge_cycle(discharge_map, budget):
            return InvalidRequest("derivation_cycle")
    return ValidatedDerivation(discharge_map=discharge_map)


def valid_root_binding(root: Ref, root_witness: Ref, by_ref: Mapping[Ref, Artifact]) -> bool:
    """Returns whether ``root_witness`` validly witnesses ``root``."""
    match by_ref[root], by_ref[root_witness]:
        case Proof() | Refutation(), Proof() | Refutation():
            return root_witness == root
        case Claim(), Proof(target=target) | Refutation(target=target):
            return target == root
        case Axiom(), Refutation(target=target):
            return target == root
        case _:
            return False


def valid_discharge_edge(premise: Ref, witness: Ref, by_ref: Mapping[Ref, Artifact]) -> bool:
    """Returns whether ``witness`` validly discharges ``premise``."""
    match by_ref[premise], by_ref[witness]:
        case Claim(), Proof(target=target):
            return target == premise
        case _:
            return False
