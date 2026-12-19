"""Canonical identities for the immutable input and the selected derivation."""

import json
from hashlib import sha256

from .context import ContextIndex, index_context
from .contracts import Artifact, Route, VerificationContext
from .resources import Budget, Limits
from .selection import validate_route


def digest_record(domain: str, record: object) -> bytes:
    """Hash a verifier-constructed record containing only text, nulls, arrays and maps."""
    digest = sha256(f"verification_v2/{domain}/v1\0".encode())
    encoder = json.JSONEncoder(
        sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    # Avoid making a second, escaped copy of the entire context or route.
    for chunk in encoder.iterencode(record):
        digest.update(chunk.encode())
    return digest.digest()


def artifact_digest(artifact: Artifact, budget: Budget) -> bytes:
    """Bind every field except the label, which is bound separately by each caller."""
    budget.charge(1 + len(artifact.dependencies) + len(artifact.assumptions))
    files = []
    for source in artifact.sources:
        budget.charge(1 + len(source.content) // 1024)
        files.append((source.path, sha256(source.content).hexdigest()))
    # For validated Unicode scalar values, string order equals UTF-8 byte order.
    return digest_record(
        "artifact",
        {
            "kind": artifact.kind.value,
            "toolchain": artifact.toolchain,
            "entrypoint": artifact.entrypoint,
            "declaration": artifact.declaration,
            "dependencies": sorted(artifact.dependencies),
            "assumptions": sorted(artifact.assumptions),
            "target": artifact.target,
            "sources": sorted(files),
        },
    )


def _context_digest(context: VerificationContext, *, budget: Budget) -> bytes:
    """Digest an admitted input without rebuilding its indexes."""
    count = len(context.artifacts)
    budget.charge(1 + count)
    # One bounded artifact's scratch plus the sorted label and digest pairs.
    with budget.reserve(32 * 1024 + 256 * count):
        pairs = sorted((a.ref, artifact_digest(a, budget).hex()) for a in context.artifacts)
        result = digest_record("context", pairs)
        budget.check()
        return result


def context_digest(context: VerificationContext) -> bytes:
    """Return the root-independent input digest. Invalid or oversized input raises ValueError."""
    # Validation and hashing each fit one default allowance at the maximum input size.
    budget = Budget(Limits(work=2 * Limits().work), stage="context")
    index = index_context(context, budget=budget)
    if not isinstance(index, ContextIndex):
        raise ValueError(index.cause)
    del index  # The root-independent digest only needs the validated records.
    return _context_digest(context, budget=budget)


def _selection_digest(route: Route, *, budget: Budget) -> bytes:
    count = len(route.discharges)
    budget.charge(1 + count)
    with budget.reserve(16 * 1024 + 128 * count):
        edges = sorted((d.consumer, d.premise, d.witness) for d in route.discharges)
        result = digest_record(
            "selection", {"root_witness": route.root_witness, "discharges": edges}
        )
        budget.check()
        return result


def selection_digest(route: Route) -> bytes:
    """Bind the citation alone, even if an eventual checker rejects a selected witness."""
    budget = Budget(Limits(), stage="selection")
    if error := validate_route(route, budget=budget):
        raise ValueError(error.cause)
    return _selection_digest(route, budget=budget)
