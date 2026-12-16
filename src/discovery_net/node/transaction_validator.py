# Validates encoded network transactions without changing node state.

from dataclasses import dataclass
from enum import IntEnum

from discovery_net.knowledge_graph import (
    ACYCLIC_RELATION_KINDS,
    AUTHOR_GATED_DEDUCTIVE_RELATIONS,
    ArtifactRef,
    Contribution,
    ContributionKind,
    ContributionRelation,
    RelationKind,
    validate_lean_reference_endpoints,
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


@dataclass(frozen=True, slots=True)
class _ResolvedContribution:
    contribution: Contribution
    signer_public_key: bytes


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
        resolved_cache: dict[ArtifactRef, _ResolvedContribution | None] = {
            reference: _ResolvedContribution(
                contribution=artifact,
                signer_public_key=envelope.signer_public_key,
            )
            for reference, envelope, artifact in zip(
                references,
                signed_transaction.envelopes,
                decoded_artifacts,
                strict=True,
            )
            if isinstance(artifact, Contribution)
        }
        new_acyclic_edges: dict[RelationKind, list[tuple[ArtifactRef, ArtifactRef]]] = {}

        for reference, envelope, artifact in zip(
            references,
            signed_transaction.envelopes,
            decoded_artifacts,
            strict=True,
        ):
            if isinstance(artifact, ContributionRelation):
                from_resolved = _resolve_contribution(
                    artifact.from_contribution,
                    artifacts,
                    resolved_cache,
                )
                to_resolved = _resolve_contribution(
                    artifact.to_contribution,
                    artifacts,
                    resolved_cache,
                )
                if from_resolved is None or to_resolved is None:
                    return TransactionResult(code=TransactionCode.MISSING_REFERENCE)
                try:
                    validate_relation_endpoints(
                        artifact.kind,
                        from_resolved.contribution,
                        to_resolved.contribution,
                    )
                except ValueError:
                    return TransactionResult(code=TransactionCode.INVALID_TRANSACTION)
                if (
                    artifact.kind in AUTHOR_GATED_DEDUCTIVE_RELATIONS
                    and envelope.signer_public_key != from_resolved.signer_public_key
                ):
                    return TransactionResult(code=TransactionCode.INVALID_TRANSACTION)
                if artifact.kind is RelationKind.RETRACTS and (
                    envelope.signer_public_key != from_resolved.signer_public_key
                    or envelope.signer_public_key != to_resolved.signer_public_key
                ):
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
            if (
                artifact.kind is ContributionKind.DEFINITION
                and artifact.lean is not None
                and artifact.lean.dependencies
            ):
                new_acyclic_edges.setdefault(RelationKind.USES_CONTEXT, []).extend(
                    (reference, dep_ref) for dep_ref in artifact.lean.dependencies
                )

        if _has_same_tx_lean_cycle(included_contributions):
            return TransactionResult(code=TransactionCode.INVALID_TRANSACTION)

        for relation_kind, edges in new_acyclic_edges.items():
            if _creates_acyclic_relation_cycle(relation_kind, edges, artifacts):
                return TransactionResult(code=TransactionCode.INVALID_TRANSACTION)

        return TransactionResult(code=TransactionCode.ACCEPTED)


def _resolve_contribution(
    reference: ArtifactRef,
    artifacts: ArtifactLedgerLookup,
    resolved_cache: dict[ArtifactRef, _ResolvedContribution | None],
) -> _ResolvedContribution | None:
    if reference in resolved_cache:
        return resolved_cache[reference]
    envelope = artifacts.envelope_by_ref(reference)
    if envelope is None:
        resolved_cache[reference] = None
        return None
    decoded = decode_payload(envelope.payload_type, envelope.payload)
    result = (
        _ResolvedContribution(
            contribution=decoded,
            signer_public_key=envelope.signer_public_key,
        )
        if isinstance(decoded, Contribution)
        else None
    )
    resolved_cache[reference] = result
    return result


def _validate_lean_references(
    reference: ArtifactRef,
    contribution: Contribution,
    artifacts: ArtifactLedgerLookup,
    resolved_cache: dict[ArtifactRef, _ResolvedContribution | None],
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

    resolved_deps: list[Contribution] = []
    for dep_ref in spec.dependencies:
        resolved = _resolve_contribution(dep_ref, artifacts, resolved_cache)
        if resolved is None:
            return TransactionCode.MISSING_REFERENCE
        resolved_deps.append(resolved.contribution)

    resolved_assumptions: list[Contribution] = []
    for assumption_ref in spec.assumptions:
        resolved = _resolve_contribution(assumption_ref, artifacts, resolved_cache)
        if resolved is None:
            return TransactionCode.MISSING_REFERENCE
        resolved_assumptions.append(resolved.contribution)

    resolved_target: Contribution | None = None
    if spec.target is not None:
        resolved = _resolve_contribution(spec.target, artifacts, resolved_cache)
        if resolved is None:
            return TransactionCode.MISSING_REFERENCE
        resolved_target = resolved.contribution

    try:
        validate_lean_reference_endpoints(
            contribution,
            dependencies=resolved_deps,
            assumptions=resolved_assumptions,
            target=resolved_target,
        )
    except ValueError:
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
    deduped_edges: list[tuple[ArtifactRef, ArtifactRef]] = []
    new_adj: dict[ArtifactRef, set[ArtifactRef]] = {}
    for source, target in new_edges:
        targets = new_adj.setdefault(source, set())
        if target not in targets:
            targets.add(target)
            deduped_edges.append((source, target))

    for source, target in deduped_edges:
        visited: set[ArtifactRef] = {target}
        stack: list[ArtifactRef] = [target]
        while stack:
            current = stack.pop()
            if current == source:
                return True
            for neighbor in artifacts.acyclic_relation_targets(current, kind):
                if neighbor == source:
                    return True
                if neighbor not in visited:
                    visited.add(neighbor)
                    stack.append(neighbor)
            for neighbor in new_adj.get(current, ()):
                if neighbor == source:
                    return True
                if neighbor not in visited:
                    visited.add(neighbor)
                    stack.append(neighbor)

    return False
