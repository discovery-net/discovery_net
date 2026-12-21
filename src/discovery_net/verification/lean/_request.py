"""Pure ``CheckRequest`` and replay ``BundleMetadata`` validation for Lean checks."""

from collections import Counter
from dataclasses import dataclass
from typing import assert_never

from ..budget import Budget
from ..checking.backends import CheckRequest
from ..models import Artifact, Axiom, Claim, Definition, Proof, Refutation, Rejected, Source
from ._bundle import BundleMetadata, DecodedBundle
from ._paths import (
    HASH_CHUNK_BYTES,
    ArtifactRole,
    BundleError,
    ProofMode,
    folded_module_name,
    is_clean_text,
    path_to_module,
)


@dataclass(frozen=True, slots=True)
class _ValidatedRequest:
    """Normalized structural metadata extracted from a valid ``CheckRequest``."""

    role: ArtifactRole
    mode: ProofMode | None
    declaration: str | None
    has_target: bool
    entrypoint_module: str
    self_order: tuple[str, ...]
    ordered_sources: tuple[tuple[str, Source], ...]


def _extract_role_info(
    artifact: Artifact,
) -> tuple[ArtifactRole, ProofMode | None, str | None, bool]:
    match artifact:
        case Definition():
            return "definition", None, None, False
        case Claim(declaration=decl):
            return "claim", None, decl, False
        case Axiom(declaration=decl):
            return "axiom", None, decl, False
        case Proof(declaration=decl, target=target):
            mode: ProofMode = "proves" if target is not None else "standalone"
            return "proof", mode, decl, target is not None
        case Refutation(declaration=decl):
            return "refutation", "refutes", decl, True
        case _:
            assert_never(artifact)


def _sources_match_order(
    order: tuple[Source, ...], sources: tuple[Source, ...], *, budget: Budget
) -> bool:
    if order is sources:
        return True
    if len(order) != len(sources):
        return False
    if Counter(id(s) for s in order) == Counter(id(s) for s in sources):
        return True
    budget.charge(sum(len(s.content) for s in sources) // HASH_CHUNK_BYTES)
    return Counter(order) == Counter(sources)


def _validate_ordered_sources(
    sources: tuple[Source, ...],
) -> tuple[tuple[tuple[str, Source], ...], tuple[str, ...]] | Rejected:
    ordered: list[tuple[str, Source]] = []
    seen_folded: set[str] = set()
    for src in sources:
        try:
            mod = path_to_module(src.path)
        except BundleError as err:
            return Rejected(err.cause)
        folded = folded_module_name(mod)
        if folded in seen_folded:
            return Rejected("module_collision")
        seen_folded.add(folded)
        ordered.append((mod, src))
    return tuple(ordered), tuple(mod for mod, _ in ordered)


def validate_request(request: CheckRequest, *, budget: Budget) -> _ValidatedRequest | Rejected:
    """Validates artifact shape, source paths, entrypoint, and ``compilation_order``."""
    artifact = request.artifact
    budget.charge(1 + len(artifact.sources))
    if not is_clean_text(artifact.toolchain) or not artifact.sources:
        return Rejected("invalid_artifact")
    if not _sources_match_order(request.compilation_order, artifact.sources, budget=budget):
        return Rejected("invalid_artifact")
    role, mode, declaration, has_target = _extract_role_info(artifact)
    if declaration is not None and not is_clean_text(declaration):
        return Rejected("invalid_artifact")
    try:
        entrypoint_mod = path_to_module(artifact.entrypoint)
    except BundleError as err:
        return Rejected(err.cause)
    parsed = _validate_ordered_sources(request.compilation_order)
    if isinstance(parsed, Rejected):
        return parsed
    ordered, self_order = parsed
    if entrypoint_mod not in self_order:
        return Rejected("invalid_artifact")
    return _ValidatedRequest(
        role, mode, declaration, has_target, entrypoint_mod, self_order, ordered
    )


def verify_bundle_metadata(
    decoded: DecodedBundle,
    validated: _ValidatedRequest,
    request: CheckRequest,
    policy_fingerprint_hex: str,
) -> Rejected | None:
    """Verifies a stored bundle's policy fingerprint and semantic metadata against ``request``."""
    meta = decoded.manifest.meta
    if meta.policy_fingerprint_hex != policy_fingerprint_hex:
        return Rejected("policy_mismatch")
    expected = BundleMetadata(
        policy_fingerprint_hex=policy_fingerprint_hex,
        role=validated.role,
        declaration=validated.declaration,
        has_target=validated.has_target,
        toolchain=request.artifact.toolchain,
        entrypoint_module=validated.entrypoint_module,
        self_order=validated.self_order,
        dep_instances=tuple(
            sorted({b.checked.instance.hex() for b in request.inputs if b.role == "dependency"})
        ),
        assumption_instances=tuple(
            sorted({b.checked.instance.hex() for b in request.inputs if b.role == "assumption"})
        ),
    )
    return None if meta == expected else Rejected("bundle_metadata_mismatch")
