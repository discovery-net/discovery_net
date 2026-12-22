"""Validates encoded network transactions without changing node state."""

from dataclasses import dataclass, field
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
from discovery_net.node._transaction_reasons import (
    MAX_TRANSACTION_REASON_LENGTH as MAX_TRANSACTION_REASON_LENGTH,
)
from discovery_net.node._transaction_reasons import (
    bound_reason,
    codec_failure_reason,
    describe_lean_endpoint_error,
)
from discovery_net.node.local_artifact_ledger import ArtifactLedgerLookup
from discovery_net.wire import (
    TRANSACTION_LIMITS,
    CodecError,
    SignedEnvelope,
    SignedTransaction,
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


class _VisitState(IntEnum):
    UNSEEN = 0
    VISITING = 1
    DONE = 2


@dataclass(frozen=True, slots=True, kw_only=True)
class TransactionResult:
    """The deterministic application result for one transaction."""

    code: TransactionCode
    reason: str | None = None

    def __post_init__(self) -> None:
        if self.reason is None:
            return
        if self.code is TransactionCode.ACCEPTED:
            raise ValueError("accepted transaction results must not carry a reason")
        if not self.reason.strip():
            raise ValueError("reason must not be empty when provided")
        if len(self.reason) > MAX_TRANSACTION_REASON_LENGTH:
            raise ValueError(f"reason must not exceed {MAX_TRANSACTION_REASON_LENGTH} characters")
        if not self.reason.isprintable() or "\n" in self.reason or "\r" in self.reason:
            raise ValueError("reason must be single-line printable text")


@dataclass(frozen=True, slots=True)
class _ResolvedContribution:
    contribution: Contribution
    signer_public_key: bytes


@dataclass(slots=True)
class _ValidationBatch:
    artifacts: ArtifactLedgerLookup
    resolved_cache: dict[ArtifactRef, _ResolvedContribution | None]
    acyclic_edges: dict[RelationKind, list[tuple[ArtifactRef, ArtifactRef]]] = field(
        default_factory=dict
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class TransactionValidator:
    """Validates transactions against one chain and its committed artifacts."""

    expected_chain_id: str

    def __post_init__(self) -> None:
        # lint-reason: public SDK boundary validates runtime argument type.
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
        decoded = _decode_and_verify(transaction, self.expected_chain_id)
        if isinstance(decoded, TransactionResult):
            return decoded
        references = tuple(artifact_ref(envelope) for envelope in decoded.envelopes)
        duplicate = _check_duplicates(references, artifacts)
        if duplicate is not None:
            return duplicate

        payloads = tuple(decode_payload(e.payload_type, e.payload) for e in decoded.envelopes)
        included, resolved_cache = _index_contributions(references, decoded.envelopes, payloads)
        batch = _ValidationBatch(artifacts=artifacts, resolved_cache=resolved_cache)
        for reference, envelope, artifact in zip(
            references, decoded.envelopes, payloads, strict=True
        ):
            rejection = _validate_artifact(reference, envelope, artifact, batch)
            if rejection is not None:
                return rejection
        return _check_cycles(included, batch)


def _reject(code: TransactionCode, reason: str) -> TransactionResult:
    return TransactionResult(code=code, reason=bound_reason(reason))


def _decode_and_verify(
    transaction: bytes,
    expected_chain_id: str,
) -> SignedTransaction | TransactionResult:
    try:
        TRANSACTION_LIMITS.require_encoded_size(transaction)
    except TransactionLimitError:
        return _reject(
            TransactionCode.TRANSACTION_TOO_LARGE,
            f"transaction encoded size {len(transaction)} exceeds "
            f"{TRANSACTION_LIMITS.maximum_encoded_bytes} bytes",
        )
    except TypeError:
        return _reject(TransactionCode.INVALID_TRANSACTION, "transaction must be bytes")
    try:
        signed_transaction = decode_transaction(transaction)
    except CodecError as error:
        return _reject(TransactionCode.INVALID_TRANSACTION, codec_failure_reason(error))
    except TypeError:
        return _reject(TransactionCode.INVALID_TRANSACTION, "transaction must be bytes")
    try:
        TRANSACTION_LIMITS.require_artifact_count(len(signed_transaction.envelopes))
    except TransactionLimitError:
        return _reject(
            TransactionCode.TOO_MANY_ARTIFACTS,
            f"transaction artifact count {len(signed_transaction.envelopes)} exceeds "
            f"{TRANSACTION_LIMITS.maximum_artifacts}",
        )
    if signed_transaction.chain_id != expected_chain_id:
        return _reject(
            TransactionCode.WRONG_CHAIN,
            f"transaction chain_id does not match expected chain '{expected_chain_id}'",
        )
    if not verify_transaction(signed_transaction):
        return _reject(
            TransactionCode.INVALID_SIGNATURE,
            "transaction or envelope signature verification failed",
        )
    return signed_transaction


def _check_duplicates(
    references: tuple[ArtifactRef, ...],
    artifacts: ArtifactLedgerLookup,
) -> TransactionResult | None:
    seen: set[ArtifactRef] = set()
    for reference in references:
        if reference in seen:
            return _reject(
                TransactionCode.DUPLICATE,
                f"transaction contains duplicate artifact reference: {reference}",
            )
        seen.add(reference)
    for reference in references:
        if artifacts.envelope_by_ref(reference) is not None:
            return _reject(
                TransactionCode.DUPLICATE,
                f"artifact reference already committed: {reference}",
            )
    return None


def _index_contributions(
    references: tuple[ArtifactRef, ...],
    envelopes: tuple[SignedEnvelope, ...],
    decoded_artifacts: tuple[Contribution | ContributionRelation, ...],
) -> tuple[dict[ArtifactRef, Contribution], dict[ArtifactRef, _ResolvedContribution | None]]:
    included: dict[ArtifactRef, Contribution] = {}
    # Cache decoded ledger lookups per transaction so repeated references stay O(tx).
    resolved_cache: dict[ArtifactRef, _ResolvedContribution | None] = {}
    for reference, envelope, artifact in zip(references, envelopes, decoded_artifacts, strict=True):
        if isinstance(artifact, Contribution):
            included[reference] = artifact
            resolved_cache[reference] = _ResolvedContribution(
                contribution=artifact,
                signer_public_key=envelope.signer_public_key,
            )
    return included, resolved_cache


def _validate_artifact(
    reference: ArtifactRef,
    envelope: SignedEnvelope,
    artifact: Contribution | ContributionRelation,
    batch: _ValidationBatch,
) -> TransactionResult | None:
    if isinstance(artifact, ContributionRelation):
        rejection = _validate_relation(envelope, artifact, batch)
        if rejection is not None:
            return rejection
        if artifact.kind in ACYCLIC_RELATION_KINDS:
            batch.acyclic_edges.setdefault(artifact.kind, []).append(
                (artifact.from_contribution, artifact.to_contribution)
            )
        return None
    rejection = _validate_lean_references(reference, artifact, batch)
    if rejection is not None:
        return rejection
    if (
        artifact.kind is ContributionKind.DEFINITION
        and artifact.lean is not None
        and artifact.lean.dependencies
    ):
        batch.acyclic_edges.setdefault(RelationKind.USES_CONTEXT, []).extend(
            (reference, dep_ref) for dep_ref in artifact.lean.dependencies
        )
    return None


def _validate_relation(
    envelope: SignedEnvelope,
    relation: ContributionRelation,
    batch: _ValidationBatch,
) -> TransactionResult | None:
    src = _resolve_contribution(relation.from_contribution, batch)
    if src is None:
        return _reject(
            TransactionCode.MISSING_REFERENCE,
            f"relation '{relation.kind.value}' source reference is missing or not a contribution: "
            f"{relation.from_contribution}",
        )
    dst = _resolve_contribution(relation.to_contribution, batch)
    if dst is None:
        return _reject(
            TransactionCode.MISSING_REFERENCE,
            f"relation '{relation.kind.value}' target reference is missing or not a contribution: "
            f"{relation.to_contribution}",
        )
    try:
        validate_relation_endpoints(relation.kind, src.contribution, dst.contribution)
    except ValueError as error:
        return _reject(TransactionCode.INVALID_TRANSACTION, str(error))
    return _check_relation_authorship(envelope, relation.kind, src, dst)


def _check_relation_authorship(
    envelope: SignedEnvelope,
    kind: RelationKind,
    src: _ResolvedContribution,
    dst: _ResolvedContribution,
) -> TransactionResult | None:
    if (
        kind in AUTHOR_GATED_DEDUCTIVE_RELATIONS
        and envelope.signer_public_key != src.signer_public_key
    ):
        return _reject(
            TransactionCode.INVALID_TRANSACTION,
            f"deductive relation '{kind.value}' must be signed by source contribution author",
        )
    if kind is RelationKind.RETRACTS:
        if envelope.signer_public_key != src.signer_public_key:
            return _reject(
                TransactionCode.INVALID_TRANSACTION,
                "relation 'retracts' must be signed by source contribution author",
            )
        if envelope.signer_public_key != dst.signer_public_key:
            return _reject(
                TransactionCode.INVALID_TRANSACTION,
                "relation 'retracts' must be signed by target contribution author",
            )
    return None


def _check_cycles(
    included: dict[ArtifactRef, Contribution],
    batch: _ValidationBatch,
) -> TransactionResult:
    if _has_same_tx_lean_cycle(included):
        return _reject(
            TransactionCode.INVALID_TRANSACTION,
            "same-transaction Lean reference cycle detected",
        )
    for relation_kind, edges in batch.acyclic_edges.items():
        if _creates_acyclic_relation_cycle(relation_kind, edges, batch.artifacts):
            return _reject(
                TransactionCode.INVALID_TRANSACTION,
                f"acyclic relation '{relation_kind.value}' introduces a cycle",
            )
    return TransactionResult(code=TransactionCode.ACCEPTED)


def _resolve_contribution(
    reference: ArtifactRef,
    batch: _ValidationBatch,
) -> _ResolvedContribution | None:
    if reference in batch.resolved_cache:
        return batch.resolved_cache[reference]
    envelope = batch.artifacts.envelope_by_ref(reference)
    if envelope is None:
        batch.resolved_cache[reference] = None
        return None
    decoded = decode_payload(envelope.payload_type, envelope.payload)
    result = (
        _ResolvedContribution(contribution=decoded, signer_public_key=envelope.signer_public_key)
        if isinstance(decoded, Contribution)
        else None
    )
    batch.resolved_cache[reference] = result
    return result


def _resolve_lean_refs(
    refs: tuple[ArtifactRef, ...],
    label: str,
    batch: _ValidationBatch,
) -> tuple[tuple[ArtifactRef, Contribution], ...] | TransactionResult:
    items: list[tuple[ArtifactRef, Contribution]] = []
    for ref in refs:
        resolved = _resolve_contribution(ref, batch)
        if resolved is None:
            return _reject(
                TransactionCode.MISSING_REFERENCE,
                f"Lean {label} reference is missing or not a contribution: {ref}",
            )
        items.append((ref, resolved.contribution))
    return tuple(items)


def _validate_lean_references(
    reference: ArtifactRef,
    contribution: Contribution,
    batch: _ValidationBatch,
) -> TransactionResult | None:
    spec = contribution.lean
    if spec is None:
        return None
    target_refs = () if spec.target is None else (spec.target,)
    if reference in (*target_refs, *spec.dependencies, *spec.assumptions):
        return _reject(
            TransactionCode.INVALID_TRANSACTION, "Lean contribution cannot reference itself"
        )
    deps = _resolve_lean_refs(spec.dependencies, "dependency", batch)
    if isinstance(deps, TransactionResult):
        return deps
    assumptions = _resolve_lean_refs(spec.assumptions, "assumption", batch)
    if isinstance(assumptions, TransactionResult):
        return assumptions
    targets = _resolve_lean_refs(target_refs, "target", batch)
    if isinstance(targets, TransactionResult):
        return targets
    target_pair = targets[0] if targets else None
    try:
        validate_lean_reference_endpoints(
            contribution,
            dependencies=tuple(item for _, item in deps),
            assumptions=tuple(item for _, item in assumptions),
            target=target_pair[1] if target_pair is not None else None,
        )
    except ValueError as error:
        reason = describe_lean_endpoint_error(
            contribution,
            dependencies=deps,
            assumptions=assumptions,
            target=target_pair,
            fallback=str(error),
        )
        return _reject(TransactionCode.INVALID_TRANSACTION, reason)
    return None


def _has_same_tx_lean_cycle(included_contributions: dict[ArtifactRef, Contribution]) -> bool:
    adjacency: dict[ArtifactRef, tuple[ArtifactRef, ...]] = {}
    for reference, contribution in included_contributions.items():
        spec = contribution.lean
        if spec is None:
            continue
        refs = (
            *((spec.target,) if spec.target is not None else ()),
            *spec.dependencies,
            *spec.assumptions,
        )
        neighbors = tuple(ref for ref in refs if ref in included_contributions)
        if neighbors:
            adjacency[reference] = neighbors
    state: dict[ArtifactRef, _VisitState] = {}

    def dfs(node: ArtifactRef) -> bool:
        state[node] = _VisitState.VISITING
        for neighbor in adjacency.get(node, ()):
            neighbor_state = state.get(neighbor, _VisitState.UNSEEN)
            if neighbor_state is _VisitState.VISITING:
                return True
            if neighbor_state is _VisitState.UNSEEN and dfs(neighbor):
                return True
        state[node] = _VisitState.DONE
        return False

    return any(
        state.get(node, _VisitState.UNSEEN) is _VisitState.UNSEEN and dfs(node)
        for node in adjacency
    )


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
    return any(
        _has_path_to_source(target, source, kind, artifacts, new_adj)
        for source, target in deduped_edges
    )


def _has_path_to_source(
    start: ArtifactRef,
    source: ArtifactRef,
    kind: RelationKind,
    artifacts: ArtifactLedgerLookup,
    new_adj: dict[ArtifactRef, set[ArtifactRef]],
) -> bool:
    visited: set[ArtifactRef] = {start}
    stack: list[ArtifactRef] = [start]
    while stack:
        current = stack.pop()
        if current == source:
            return True
        neighbors = (*artifacts.acyclic_relation_targets(current, kind), *new_adj.get(current, ()))
        if source in neighbors:
            return True
        unvisited = [neighbor for neighbor in neighbors if neighbor not in visited]
        visited.update(unvisited)
        stack.extend(unvisited)
    return False
