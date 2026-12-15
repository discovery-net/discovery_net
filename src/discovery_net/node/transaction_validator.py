# Validates encoded network transactions without changing node state.

from dataclasses import dataclass
from enum import IntEnum

from discovery_net.knowledge_graph import (
    ACYCLIC_RELATION_KINDS,
    ArtifactRef,
    Contribution,
    ContributionRelation,
    LeanRole,
    RelationKind,
    validate_relation_endpoints,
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
        # Cache decoded ledger lookups per transaction so repeated references stay O(tx).
        resolved_cache: dict[ArtifactRef, Contribution | None] = dict(included_contributions)
        new_acyclic_edges: dict[RelationKind, list[tuple[ArtifactRef, ArtifactRef]]] = {}

        for reference, artifact in zip(references, decoded_artifacts, strict=True):
            if isinstance(artifact, ContributionRelation):
                from_contrib = _resolve_contribution(
                    artifact.from_contribution,
                    artifacts,
                    resolved_cache,
                )
                to_contrib = _resolve_contribution(
                    artifact.to_contribution,
                    artifacts,
                    resolved_cache,
                )
                if from_contrib is None or to_contrib is None:
                    return TransactionResult(code=TransactionCode.MISSING_REFERENCE)
                try:
                    validate_relation_endpoints(artifact.kind, from_contrib, to_contrib)
                except ValueError:
                    return TransactionResult(code=TransactionCode.INVALID_TRANSACTION)
                if artifact.kind in ACYCLIC_RELATION_KINDS:
                    new_acyclic_edges.setdefault(artifact.kind, []).append(
                        (artifact.from_contribution, artifact.to_contribution)
                    )
                continue

            lean_code = _validate_lean_references(
                reference,
                artifact,
                artifacts,
                resolved_cache,
            )
            if lean_code is not None:
                return TransactionResult(code=lean_code)

        if _has_same_tx_lean_cycle(included_contributions):
            return TransactionResult(code=TransactionCode.INVALID_TRANSACTION)

        for relation_kind, edges in new_acyclic_edges.items():
            if _creates_acyclic_relation_cycle(relation_kind, edges, artifacts):
                return TransactionResult(code=TransactionCode.INVALID_TRANSACTION)

        return TransactionResult(code=TransactionCode.ACCEPTED)


def _resolve_contribution(
    reference: ArtifactRef,
    artifacts: ArtifactLedgerLookup,
    resolved_cache: dict[ArtifactRef, Contribution | None],
) -> Contribution | None:
    if reference in resolved_cache:
        return resolved_cache[reference]
    envelope = artifacts.envelope_by_ref(reference)
    if envelope is None:
        resolved_cache[reference] = None
        return None
    decoded = decode_payload(envelope.payload_type, envelope.payload)
    result = decoded if isinstance(decoded, Contribution) else None
    resolved_cache[reference] = result
    return result


def _validate_lean_references(
    reference: ArtifactRef,
    contribution: Contribution,
    artifacts: ArtifactLedgerLookup,
    resolved_cache: dict[ArtifactRef, Contribution | None],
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
        target_contrib = _resolve_contribution(dep_ref, artifacts, resolved_cache)
        if target_contrib is None:
            return TransactionCode.MISSING_REFERENCE
        if target_contrib.lean is None or target_contrib.lean.role not in _ALLOWED_DEPENDENCY_ROLES:
            return TransactionCode.INVALID_TRANSACTION

    for assumption_ref in spec.assumptions:
        target_contrib = _resolve_contribution(assumption_ref, artifacts, resolved_cache)
        if target_contrib is None:
            return TransactionCode.MISSING_REFERENCE
        if target_contrib.lean is None or target_contrib.lean.role is not LeanRole.STATEMENT:
            return TransactionCode.INVALID_TRANSACTION

    if spec.target is not None:
        target_contrib = _resolve_contribution(spec.target, artifacts, resolved_cache)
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


def _creates_acyclic_relation_cycle(
    kind: RelationKind,
    new_edges: list[tuple[ArtifactRef, ArtifactRef]],
    artifacts: ArtifactLedgerLookup,
) -> bool:
    """Return True if adding new_edges to committed edges of `kind` introduces a cycle."""
    new_adj: dict[ArtifactRef, set[ArtifactRef]] = {}
    for source, target in new_edges:
        new_adj.setdefault(source, set()).add(target)

    for source, target in new_edges:
        visited: set[ArtifactRef] = set()
        stack: list[ArtifactRef] = [target]
        while stack:
            current = stack.pop()
            if current == source:
                return True
            if current in visited:
                continue
            visited.add(current)
            for neighbor in artifacts.acyclic_relation_targets(current, kind):
                if neighbor not in visited:
                    stack.append(neighbor)
            for neighbor in new_adj.get(current, ()):
                if neighbor not in visited:
                    stack.append(neighbor)

    return False
