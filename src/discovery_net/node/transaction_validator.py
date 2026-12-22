# Validates encoded network transactions without changing node state.

from dataclasses import dataclass
from enum import Enum, IntEnum
from graphlib import CycleError, TopologicalSorter
from typing import Final

from discovery_net.knowledge_graph import (
    ACYCLIC_RELATION_KINDS,
    AUTHOR_GATED_DEDUCTIVE_RELATIONS,
    ArtifactRef,
    Contribution,
    ContributionKind,
    ContributionRelation,
    RelationKind,
    ValidationFailure,
    validate_lean_reference_endpoints,
    validate_relation_endpoints,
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

MAX_TRANSACTION_REASON_LENGTH: Final[int] = 256
_DEFAULT_REJECTION_REASON: Final[str] = "transaction rejected"


def _bound_reason(reason: str) -> str:
    """Normalize and bound a rejection reason for single-line printable ABCI logs."""
    cleaned = " ".join("".join(ch if ch.isprintable() else " " for ch in reason).split())
    if not cleaned:
        return _DEFAULT_REJECTION_REASON
    if len(cleaned) > MAX_TRANSACTION_REASON_LENGTH:
        return f"{cleaned[: MAX_TRANSACTION_REASON_LENGTH - 3]}..."
    return cleaned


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
    reason: str = ""

    def __post_init__(self) -> None:
        if self.code is TransactionCode.ACCEPTED and self.reason:
            raise ValueError("accepted transactions must not carry a rejection reason")
        if self.code is not TransactionCode.ACCEPTED and not self.reason.strip():
            raise ValueError("rejected transactions must carry a non-blank reason")
        if len(self.reason) > MAX_TRANSACTION_REASON_LENGTH:
            raise ValueError(f"reason must be at most {MAX_TRANSACTION_REASON_LENGTH} characters")
        if any(not ch.isprintable() for ch in self.reason):
            raise ValueError("reason must be single-line printable text")


def _reject(code: TransactionCode, reason: str) -> TransactionResult:
    return TransactionResult(code=code, reason=_bound_reason(reason))


class _Rejection(Exception):
    def __init__(self, code: TransactionCode, reason: str) -> None:
        super().__init__(reason)
        self.result = _reject(code, reason)


@dataclass(frozen=True, slots=True)
class _ResolvedContribution:
    contribution: Contribution
    signer_public_key: bytes


class _LookupMiss(Enum):
    NOT_FOUND = "not_found"
    IS_RELATION = "is_relation"


type _Artifact = Contribution | ContributionRelation
type _LookupOutcome = _ResolvedContribution | _LookupMiss


@dataclass(frozen=True, slots=True, kw_only=True)
class TransactionValidator:
    """Validates transactions against one chain and its committed artifacts."""

    expected_chain_id: str

    def __post_init__(self) -> None:
        if not self.expected_chain_id.strip():
            raise ValueError("expected_chain_id must not be blank")

    def validate(
        self,
        transaction: bytes,
        artifacts: ArtifactLedgerLookup,
    ) -> TransactionResult:
        """Return a deterministic result without modifying committed state."""
        try:
            self._validate_or_raise(transaction, artifacts)
        except _Rejection as rejected:
            return rejected.result
        except ValidationFailure as error:
            return _reject(TransactionCode.INVALID_TRANSACTION, error.public_reason)
        return TransactionResult(code=TransactionCode.ACCEPTED)

    def _validate_or_raise(
        self,
        transaction: bytes,
        artifacts: ArtifactLedgerLookup,
    ) -> None:
        signed_tx = _decode_and_verify(transaction, self.expected_chain_id)
        references = tuple(artifact_ref(envelope) for envelope in signed_tx.envelopes)
        _check_no_duplicates(references, artifacts)
        entries = tuple(
            (reference, envelope, decode_payload(envelope.payload_type, envelope.payload))
            for reference, envelope in zip(references, signed_tx.envelopes, strict=True)
        )
        # Cache decoded ledger lookups per transaction so repeated references stay O(tx).
        included_contributions: dict[ArtifactRef, Contribution] = {}
        resolved_cache: dict[ArtifactRef, _LookupOutcome] = {}
        for reference, envelope, artifact in entries:
            resolved_cache[reference] = _to_lookup_outcome(envelope, artifact)
            match artifact:
                case Contribution():
                    included_contributions[reference] = artifact
                case ContributionRelation():
                    pass

        new_acyclic_edges: dict[RelationKind, list[tuple[ArtifactRef, ArtifactRef]]] = {}
        for reference, envelope, artifact in entries:
            match artifact:
                case ContributionRelation():
                    _validate_relation_envelope(
                        envelope, artifact, artifacts, resolved_cache, new_acyclic_edges
                    )
                case Contribution():
                    _validate_lean_references(reference, artifact, artifacts, resolved_cache)
                    if (
                        artifact.kind is ContributionKind.DEFINITION
                        and artifact.lean is not None
                        and artifact.lean.dependencies
                    ):
                        new_acyclic_edges.setdefault(RelationKind.USES_CONTEXT, []).extend(
                            (reference, dep_ref) for dep_ref in artifact.lean.dependencies
                        )

        _check_acyclic_graphs(included_contributions, new_acyclic_edges, artifacts)


def _decode_and_verify(transaction: bytes, expected_chain_id: str) -> SignedTransaction:
    try:
        TRANSACTION_LIMITS.require_encoded_size(transaction)
    except TransactionLimitError as error:
        raise _Rejection(
            TransactionCode.TRANSACTION_TOO_LARGE,
            f"transaction exceeds maximum size of "
            f"{TRANSACTION_LIMITS.maximum_encoded_bytes} encoded bytes",
        ) from error
    except TypeError as error:
        raise _Rejection(
            TransactionCode.INVALID_TRANSACTION, "transaction payload must be bytes"
        ) from error

    try:
        signed_transaction = decode_transaction(transaction)
    except CodecError as error:
        raise _Rejection(
            TransactionCode.INVALID_TRANSACTION,
            error.public_reason or "transaction fields are invalid",
        ) from error

    try:
        TRANSACTION_LIMITS.require_artifact_count(len(signed_transaction.envelopes))
    except TransactionLimitError as error:
        raise _Rejection(
            TransactionCode.TOO_MANY_ARTIFACTS,
            f"transaction exceeds maximum of {TRANSACTION_LIMITS.maximum_artifacts} artifacts",
        ) from error

    if signed_transaction.chain_id != expected_chain_id:
        raise _Rejection(
            TransactionCode.WRONG_CHAIN,
            f"transaction chain_id does not match node chain '{expected_chain_id}'",
        )
    if not verify_transaction(signed_transaction):
        raise _Rejection(
            TransactionCode.INVALID_SIGNATURE,
            "transaction or envelope Ed25519 signature verification failed",
        )
    return signed_transaction


def _check_no_duplicates(
    references: tuple[ArtifactRef, ...],
    artifacts: ArtifactLedgerLookup,
) -> None:
    seen: set[ArtifactRef] = set()
    for reference in references:
        if reference in seen:
            raise _Rejection(
                TransactionCode.DUPLICATE,
                f"duplicate artifact {reference} within transaction",
            )
        seen.add(reference)
        if artifacts.envelope_by_ref(reference) is not None:
            raise _Rejection(
                TransactionCode.DUPLICATE,
                f"artifact {reference} already exists in ledger",
            )


def _to_lookup_outcome(envelope: SignedEnvelope, artifact: _Artifact) -> _LookupOutcome:
    match artifact:
        case Contribution():
            return _ResolvedContribution(
                contribution=artifact,
                signer_public_key=envelope.signer_public_key,
            )
        case ContributionRelation():
            return _LookupMiss.IS_RELATION


def _require_contribution(
    label: str,
    reference: ArtifactRef,
    artifacts: ArtifactLedgerLookup,
    resolved_cache: dict[ArtifactRef, _LookupOutcome],
) -> _ResolvedContribution:
    match _resolve_contribution(reference, artifacts, resolved_cache):
        case _ResolvedContribution() as found:
            return found
        case _LookupMiss.NOT_FOUND:
            raise _Rejection(TransactionCode.MISSING_REFERENCE, f"{label} {reference} not found")
        case _LookupMiss.IS_RELATION:
            raise _Rejection(
                TransactionCode.MISSING_REFERENCE,
                f"{label} {reference} is a relation, not a contribution",
            )


def _validate_relation_envelope(
    envelope: SignedEnvelope,
    artifact: ContributionRelation,
    artifacts: ArtifactLedgerLookup,
    resolved_cache: dict[ArtifactRef, _LookupOutcome],
    new_acyclic_edges: dict[RelationKind, list[tuple[ArtifactRef, ArtifactRef]]],
) -> None:
    source = _require_contribution(
        f"relation '{artifact.kind.value}' source",
        artifact.from_contribution,
        artifacts,
        resolved_cache,
    )
    target = _require_contribution(
        f"relation '{artifact.kind.value}' target",
        artifact.to_contribution,
        artifacts,
        resolved_cache,
    )
    validate_relation_endpoints(artifact.kind, source.contribution, target.contribution)
    _check_relation_authorship(envelope.signer_public_key, artifact, source, target)
    if artifact.kind in ACYCLIC_RELATION_KINDS:
        new_acyclic_edges.setdefault(artifact.kind, []).append(
            (artifact.from_contribution, artifact.to_contribution)
        )


def _check_relation_authorship(
    signer_public_key: bytes,
    artifact: ContributionRelation,
    source: _ResolvedContribution,
    target: _ResolvedContribution,
) -> None:
    if (
        artifact.kind in AUTHOR_GATED_DEDUCTIVE_RELATIONS
        and signer_public_key != source.signer_public_key
    ):
        raise _Rejection(
            TransactionCode.INVALID_TRANSACTION,
            f"deductive relation '{artifact.kind.value}' must be signed by the author "
            f"of source contribution {artifact.from_contribution}",
        )
    if artifact.kind is RelationKind.RETRACTS and (
        signer_public_key != source.signer_public_key
        or signer_public_key != target.signer_public_key
    ):
        raise _Rejection(
            TransactionCode.INVALID_TRANSACTION,
            f"relation 'retracts' must be signed by the shared author of "
            f"source {artifact.from_contribution} and target {artifact.to_contribution}",
        )


def _resolve_contribution(
    reference: ArtifactRef,
    artifacts: ArtifactLedgerLookup,
    resolved_cache: dict[ArtifactRef, _LookupOutcome],
) -> _LookupOutcome:
    if reference in resolved_cache:
        return resolved_cache[reference]
    envelope = artifacts.envelope_by_ref(reference)
    if envelope is None:
        resolved_cache[reference] = _LookupMiss.NOT_FOUND
        return _LookupMiss.NOT_FOUND
    decoded = decode_payload(envelope.payload_type, envelope.payload)
    result = _to_lookup_outcome(envelope, decoded)
    resolved_cache[reference] = result
    return result


def _validate_lean_references(
    reference: ArtifactRef,
    contribution: Contribution,
    artifacts: ArtifactLedgerLookup,
    resolved_cache: dict[ArtifactRef, _LookupOutcome],
) -> None:
    spec = contribution.lean
    if spec is None:
        return

    target_refs = (spec.target,) if spec.target is not None else ()
    if reference in (*target_refs, *spec.dependencies, *spec.assumptions):
        raise _Rejection(
            TransactionCode.INVALID_TRANSACTION,
            f"Lean contribution {reference} cannot reference itself",
        )

    deps = [
        (ref, _require_contribution("Lean dependency", ref, artifacts, resolved_cache).contribution)
        for ref in spec.dependencies
    ]
    assumptions = [
        (ref, _require_contribution("Lean assumption", ref, artifacts, resolved_cache).contribution)
        for ref in spec.assumptions
    ]
    target = (
        (
            spec.target,
            _require_contribution(
                "Lean target", spec.target, artifacts, resolved_cache
            ).contribution,
        )
        if spec.target is not None
        else None
    )
    validate_lean_reference_endpoints(
        contribution,
        dependencies=deps,
        assumptions=assumptions,
        target=target,
    )


def _check_acyclic_graphs(
    included_contributions: dict[ArtifactRef, Contribution],
    new_acyclic_edges: dict[RelationKind, list[tuple[ArtifactRef, ArtifactRef]]],
    artifacts: ArtifactLedgerLookup,
) -> None:
    if _has_same_tx_lean_cycle(included_contributions):
        raise _Rejection(
            TransactionCode.INVALID_TRANSACTION,
            "Lean contributions within transaction form a cyclic reference graph",
        )
    for relation_kind, edges in new_acyclic_edges.items():
        if _creates_acyclic_relation_cycle(relation_kind, edges, artifacts):
            detail = (
                "relation 'uses_context' (including definition LeanSpec dependencies) "
                "would create a cycle in the graph"
                if relation_kind is RelationKind.USES_CONTEXT
                else f"relation '{relation_kind.value}' would create a cycle in the graph"
            )
            raise _Rejection(TransactionCode.INVALID_TRANSACTION, detail)


def _has_same_tx_lean_cycle(included_contributions: dict[ArtifactRef, Contribution]) -> bool:
    sorter: TopologicalSorter[ArtifactRef] = TopologicalSorter()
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
            sorter.add(reference, *neighbors)

    try:
        sorter.prepare()
    except CycleError:
        return True
    return False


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
