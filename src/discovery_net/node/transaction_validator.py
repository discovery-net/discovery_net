# Validates encoded network transactions without changing node state.

from dataclasses import dataclass
from enum import IntEnum

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionRelation,
    LeanRole,
)
from discovery_net.node.local_artifact_ledger import ArtifactLedgerLookup
from discovery_net.wire import (
    TRANSACTION_LIMITS,
    CodecError,
    TransactionLimitError,
    artifact_ref,
    decode_payload,
    decode_transaction,
    verify_transaction,
)

_ALLOWED_DEPENDENCY_ROLES = frozenset({LeanRole.CONTEXT, LeanRole.PROOF})


class TransactionCode(IntEnum):
    """Stable application codes returned to CometBFT for transactions."""

    ACCEPTED = 0
    INVALID_TRANSACTION = 1
    WRONG_CHAIN = 2
    INVALID_SIGNATURE = 3
    DUPLICATE = 4
    MISSING_REFERENCE = 5
    TRANSACTION_TOO_LARGE = 6
    TOO_MANY_ARTIFACTS = 7


@dataclass(frozen=True, slots=True, kw_only=True)
class TransactionResult:
    """The deterministic application result for one transaction."""

    code: TransactionCode


@dataclass(frozen=True, slots=True, kw_only=True)
class TransactionValidator:
    """Validates transactions against one chain and its committed artifacts."""

    expected_chain_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.expected_chain_id, str):
            raise TypeError("expected_chain_id must be a string")
        if not self.expected_chain_id.strip():
            raise ValueError("expected_chain_id must not be blank")

    def validate(
        self,
        transaction: bytes,
        artifacts: ArtifactLedgerLookup,
    ) -> TransactionResult:
        """Return a deterministic result without modifying committed state."""

        try:
            TRANSACTION_LIMITS.require_encoded_size(transaction)
        except TransactionLimitError:
            return TransactionResult(code=TransactionCode.TRANSACTION_TOO_LARGE)
        except TypeError:
            return TransactionResult(code=TransactionCode.INVALID_TRANSACTION)

        try:
            signed_transaction = decode_transaction(transaction)
        except (CodecError, TypeError):
            return TransactionResult(code=TransactionCode.INVALID_TRANSACTION)

        try:
            TRANSACTION_LIMITS.require_artifact_count(len(signed_transaction.envelopes))
        except TransactionLimitError:
            return TransactionResult(code=TransactionCode.TOO_MANY_ARTIFACTS)

        if signed_transaction.chain_id != self.expected_chain_id:
            return TransactionResult(code=TransactionCode.WRONG_CHAIN)
        if not verify_transaction(signed_transaction):
            return TransactionResult(code=TransactionCode.INVALID_SIGNATURE)
        references = tuple(artifact_ref(envelope) for envelope in signed_transaction.envelopes)
        if len(set(references)) != len(references) or any(
            artifacts.envelope_by_ref(reference) is not None for reference in references
        ):
            return TransactionResult(code=TransactionCode.DUPLICATE)
        decoded_artifacts = tuple(
            decode_payload(envelope.payload_type, envelope.payload)
            for envelope in signed_transaction.envelopes
        )
        included_contributions = {
            reference: artifact
            for reference, artifact in zip(references, decoded_artifacts, strict=True)
            if isinstance(artifact, Contribution)
        }
        for reference, artifact in zip(references, decoded_artifacts, strict=True):
            if isinstance(artifact, ContributionRelation):
                if (
                    _resolve_contribution(
                        artifact.from_contribution,
                        artifacts,
                        included_contributions,
                    )
                    is None
                    or _resolve_contribution(
                        artifact.to_contribution,
                        artifacts,
                        included_contributions,
                    )
                    is None
                ):
                    return TransactionResult(code=TransactionCode.MISSING_REFERENCE)
                continue

            lean_code = _validate_lean_references(
                reference,
                artifact,
                artifacts,
                included_contributions,
            )
            if lean_code is not None:
                return TransactionResult(code=lean_code)

        if _has_same_tx_lean_cycle(included_contributions):
            return TransactionResult(code=TransactionCode.INVALID_TRANSACTION)

        return TransactionResult(code=TransactionCode.ACCEPTED)


def _resolve_contribution(
    reference: ArtifactRef,
    artifacts: ArtifactLedgerLookup,
    included_contributions: dict[ArtifactRef, Contribution],
) -> Contribution | None:
    included = included_contributions.get(reference)
    if included is not None:
        return included
    envelope = artifacts.envelope_by_ref(reference)
    if envelope is None:
        return None
    decoded = decode_payload(envelope.payload_type, envelope.payload)
    if not isinstance(decoded, Contribution):
        return None
    return decoded


def _validate_lean_references(
    reference: ArtifactRef,
    contribution: Contribution,
    artifacts: ArtifactLedgerLookup,
    included_contributions: dict[ArtifactRef, Contribution],
) -> TransactionCode | None:
    spec = contribution.lean
    if spec is None:
        return None

    all_refs: tuple[ArtifactRef, ...] = (
        *((spec.target,) if spec.target is not None else ()),
        *spec.dependencies,
        *spec.assumptions,
    )
    if reference in all_refs:
        return TransactionCode.INVALID_TRANSACTION

    for dep_ref in spec.dependencies:
        target_contrib = _resolve_contribution(dep_ref, artifacts, included_contributions)
        if target_contrib is None:
            return TransactionCode.MISSING_REFERENCE
        if target_contrib.lean is None or target_contrib.lean.role not in _ALLOWED_DEPENDENCY_ROLES:
            return TransactionCode.INVALID_TRANSACTION

    for assumption_ref in spec.assumptions:
        target_contrib = _resolve_contribution(assumption_ref, artifacts, included_contributions)
        if target_contrib is None:
            return TransactionCode.MISSING_REFERENCE
        if target_contrib.lean is None or target_contrib.lean.role is not LeanRole.STATEMENT:
            return TransactionCode.INVALID_TRANSACTION

    if spec.target is not None:
        target_contrib = _resolve_contribution(spec.target, artifacts, included_contributions)
        if target_contrib is None:
            return TransactionCode.MISSING_REFERENCE
        if target_contrib.lean is None or target_contrib.lean.role is not LeanRole.STATEMENT:
            return TransactionCode.INVALID_TRANSACTION

    return None


def _has_same_tx_lean_cycle(included_contributions: dict[ArtifactRef, Contribution]) -> bool:
    adjacency: dict[ArtifactRef, tuple[ArtifactRef, ...]] = {}
    for reference, contribution in included_contributions.items():
        spec = contribution.lean
        if spec is None:
            continue
        neighbors = tuple(
            ref
            for ref in (
                *((spec.target,) if spec.target is not None else ()),
                *spec.dependencies,
                *spec.assumptions,
            )
            if ref in included_contributions
        )
        if neighbors:
            adjacency[reference] = neighbors

    # 0 = unvisited, 1 = visiting, 2 = visited
    state: dict[ArtifactRef, int] = {}

    def dfs(node: ArtifactRef) -> bool:
        state[node] = 1
        for neighbor in adjacency.get(node, ()):
            neighbor_state = state.get(neighbor, 0)
            if neighbor_state == 1:
                return True
            if neighbor_state == 0 and dfs(neighbor):
                return True
        state[node] = 2
        return False

    return any(state.get(node, 0) == 0 and dfs(node) for node in adjacency)
