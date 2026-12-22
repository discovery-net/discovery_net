# Encodes and decodes application messages deterministically.

from __future__ import annotations

import json
from datetime import UTC, datetime
from functools import lru_cache

from multiformats import CID, multihash
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    StrictStr,
    ValidationError,
    field_validator,
)

from discovery_net.knowledge_graph.enums import ContributionKind, LeanRole, RelationKind
from discovery_net.knowledge_graph.errors import ValidationFailure
from discovery_net.knowledge_graph.identifiers import ArtifactRef
from discovery_net.knowledge_graph.models import (
    Artifact,
    Contribution,
    ContributionRelation,
    LeanSpec,
    SourceFile,
)
from discovery_net.wire._codec_errors import (
    CodecError as CodecError,
)
from discovery_net.wire._codec_errors import (
    prefix_envelope_error,
    pydantic_public_reason,
    translate_decode_error,
)
from discovery_net.wire.envelope import PayloadType, SignedEnvelope, SignedTransaction

type JSONObject = dict[str, object]


class _WireModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class _SourceFilePayload(_WireModel):
    content: StrictStr
    path: StrictStr


class _LeanSpecPayload(_WireModel):
    assumptions: tuple[StrictStr, ...]
    declaration: StrictStr | None
    dependencies: tuple[StrictStr, ...]
    entrypoint: StrictStr
    role: LeanRole
    target: StrictStr | None
    toolchain: StrictStr

    @field_validator("target")
    @classmethod
    def validate_target_ref(cls, value: str | None) -> str | None:
        if value is not None:
            parse_artifact_ref(value)
        return value

    @field_validator("dependencies", "assumptions")
    @classmethod
    def validate_ref_tuple(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for reference in value:
            parse_artifact_ref(reference)
        return value


class _ContributionPayload(_WireModel):
    body: StrictStr
    created_at: AwareDatetime
    files: tuple[_SourceFilePayload, ...] = ()
    kind: ContributionKind
    lean: _LeanSpecPayload | None = None
    title: StrictStr


class _RelationPayload(_WireModel):
    created_at: AwareDatetime
    from_contribution: StrictStr
    kind: RelationKind
    to_contribution: StrictStr

    @field_validator("from_contribution", "to_contribution")
    @classmethod
    def validate_contribution_ref(cls, value: str) -> str:
        parse_artifact_ref(value)
        return value


class _EnvelopePayload(_WireModel):
    chain_id: StrictStr
    payload: dict[str, object]
    payload_type: PayloadType
    signature: StrictStr
    signer_public_key: StrictStr

    @field_validator("chain_id")
    @classmethod
    def validate_chain_id(cls, value: str) -> str:
        if not value.strip():
            raise ValidationFailure("chain_id must not be blank")
        return value

    @field_validator("signature")
    @classmethod
    def validate_signature(cls, value: str) -> str:
        _validate_lower_hex(value, "signature", 64)
        return value

    @field_validator("signer_public_key")
    @classmethod
    def validate_signer_public_key(cls, value: str) -> str:
        _validate_lower_hex(value, "signer_public_key", 32)
        return value


class _TransactionPayload(_WireModel):
    envelopes: tuple[_EnvelopePayload, ...]
    signature: StrictStr

    @field_validator("signature")
    @classmethod
    def validate_signature(cls, value: str) -> str:
        _validate_lower_hex(value, "signature", 64)
        return value


def encode_payload(artifact: Artifact) -> tuple[PayloadType, bytes]:
    """Encode a supported knowledge-graph artifact into canonical JSON bytes."""

    try:
        if isinstance(artifact, Contribution):
            lean_payload = (
                None
                if artifact.lean is None
                else _LeanSpecPayload(
                    assumptions=artifact.lean.assumptions,
                    declaration=artifact.lean.declaration,
                    dependencies=artifact.lean.dependencies,
                    entrypoint=artifact.lean.entrypoint,
                    role=artifact.lean.role,
                    target=artifact.lean.target,
                    toolchain=artifact.lean.toolchain,
                )
            )
            model = _ContributionPayload(
                body=artifact.body,
                created_at=artifact.created_at,
                files=tuple(
                    _SourceFilePayload(content=source_file.content, path=source_file.path)
                    for source_file in artifact.files
                ),
                kind=artifact.kind,
                lean=lean_payload,
                title=artifact.title,
            )
            return PayloadType.CONTRIBUTION, _canonical_json(_contribution_value(model))

        if isinstance(artifact, ContributionRelation):
            relation = _RelationPayload(
                created_at=artifact.created_at,
                from_contribution=artifact.from_contribution,
                kind=artifact.kind,
                to_contribution=artifact.to_contribution,
            )
            return PayloadType.CONTRIBUTION_RELATION, _canonical_json(_relation_value(relation))
    except ValidationError as error:
        raise CodecError(
            "artifact fields are invalid",
            public_reason=pydantic_public_reason(
                error, "artifact fields are invalid", scope="artifact"
            ),
        ) from error

    raise TypeError("artifact must be a Contribution or ContributionRelation")


def decode_payload(payload_type: PayloadType, data: bytes) -> Artifact:
    """Decode one canonical knowledge-graph payload."""

    if not isinstance(data, bytes):
        raise TypeError("payload data must be bytes")

    try:
        if payload_type is PayloadType.CONTRIBUTION:
            model = _ContributionPayload.model_validate_json(data)
            lean_spec = (
                None
                if model.lean is None
                else LeanSpec(
                    toolchain=model.lean.toolchain,
                    role=model.lean.role,
                    entrypoint=model.lean.entrypoint,
                    declaration=model.lean.declaration,
                    target=None if model.lean.target is None else ArtifactRef(model.lean.target),
                    dependencies=tuple(ArtifactRef(ref) for ref in model.lean.dependencies),
                    assumptions=tuple(ArtifactRef(ref) for ref in model.lean.assumptions),
                )
            )
            artifact: Artifact = Contribution(
                kind=model.kind,
                title=model.title,
                body=model.body,
                created_at=model.created_at,
                files=tuple(
                    SourceFile(path=source_file.path, content=source_file.content)
                    for source_file in model.files
                ),
                lean=lean_spec,
            )
        elif payload_type is PayloadType.CONTRIBUTION_RELATION:
            relation = _RelationPayload.model_validate_json(data)
            artifact = ContributionRelation(
                from_contribution=ArtifactRef(relation.from_contribution),
                to_contribution=ArtifactRef(relation.to_contribution),
                kind=relation.kind,
                created_at=relation.created_at,
            )
        else:
            raise CodecError(
                "payload type is not supported",
                public_reason="payload type is not supported",
            )
    except CodecError:
        raise
    except (ValidationError, ValidationFailure, TypeError, ValueError) as error:
        raise translate_decode_error(
            error, label="payload fields are invalid", scope="payload"
        ) from error

    _, canonical = encode_payload(artifact)
    if canonical != data:
        raise CodecError(
            "payload is not canonical",
            public_reason=(
                "payload is not canonical JSON "
                "(must be sorted, compact, use UTC 'Z' timestamps, and omit empty files/null lean)"
            ),
        )
    return artifact


def encode_signing_payload(envelope: SignedEnvelope) -> bytes:
    """Encode exactly the envelope fields covered by its signer signature."""

    return _canonical_json(_envelope_value(envelope, include_signature=False))


def encode_envelope(envelope: SignedEnvelope) -> bytes:
    """Encode a signed envelope into its unique wire representation."""

    return _canonical_json(_envelope_value(envelope, include_signature=True))


def decode_envelope(data: bytes) -> SignedEnvelope:
    """Decode one complete canonical signed envelope."""

    if not isinstance(data, bytes):
        raise TypeError("envelope data must be bytes")

    try:
        model = _EnvelopePayload.model_validate_json(data)
        envelope = _envelope_from_model(model)
    except CodecError:
        raise
    except (ValidationError, ValidationFailure, TypeError, ValueError) as error:
        raise translate_decode_error(
            error, label="envelope fields are invalid", scope="envelope"
        ) from error

    if encode_envelope(envelope) != data:
        raise CodecError(
            "envelope is not canonical",
            public_reason=(
                "envelope is not canonical JSON "
                "(must be sorted, compact, and use UTC 'Z' timestamps)"
            ),
        )
    return envelope


def encode_transaction_signing_payload(transaction: SignedTransaction) -> bytes:
    """Encode exactly the transaction fields covered by its signature."""
    return _canonical_json(_transaction_value(transaction, include_signature=False))


def encode_transaction(transaction: SignedTransaction) -> bytes:
    """Encode an atomic signed transaction into its unique wire representation."""
    return _canonical_json(_transaction_value(transaction, include_signature=True))


def decode_transaction(data: bytes) -> SignedTransaction:
    """Decode one canonical atomic transaction."""
    if not isinstance(data, bytes):
        raise TypeError("transaction data must be bytes")

    try:
        model = _TransactionPayload.model_validate_json(data)
    except (ValidationError, ValidationFailure, TypeError, ValueError) as error:
        raise translate_decode_error(
            error, label="transaction fields are invalid", scope="transaction"
        ) from error

    decoded_envelopes: list[SignedEnvelope] = []
    total_envelopes = len(model.envelopes)
    for index, envelope in enumerate(model.envelopes):
        try:
            decoded_envelopes.append(_envelope_from_model(envelope))
        except CodecError as error:
            raise prefix_envelope_error(error, index=index, total=total_envelopes) from error

    try:
        transaction = SignedTransaction(
            envelopes=tuple(decoded_envelopes),
            signature=bytes.fromhex(model.signature),
        )
    except (ValidationError, ValidationFailure, TypeError, ValueError) as error:
        raise translate_decode_error(
            error, label="transaction fields are invalid", scope="transaction"
        ) from error

    if encode_transaction(transaction) != data:
        raise CodecError(
            "transaction is not canonical",
            public_reason=(
                "transaction is not canonical JSON "
                "(must be sorted, compact, and use UTC 'Z' timestamps)"
            ),
        )
    return transaction


def artifact_ref(envelope: SignedEnvelope) -> ArtifactRef:
    """Derive a canonical CIDv1 reference from the complete signed envelope."""

    digest = multihash.digest(encode_envelope(envelope), "sha2-256")
    return ArtifactRef(str(CID("base32", 1, "raw", digest)))


def parse_artifact_ref(value: str) -> ArtifactRef:
    """Validate and return a canonical Discovery Net artifact reference."""

    if not isinstance(value, str):
        raise TypeError("artifact reference must be a string")
    return _parse_artifact_ref(value)


@lru_cache(maxsize=8192)
def _parse_artifact_ref(value: str) -> ArtifactRef:
    try:
        cid = CID.decode(value)
    except (KeyError, ValueError) as error:
        raise ValidationFailure("artifact reference must be a valid CID") from error
    if (
        cid.version != 1
        or cid.base.name != "base32"
        or cid.codec.name != "raw"
        or cid.hashfun.name != "sha2-256"
        or str(cid) != value
    ):
        raise ValidationFailure("artifact reference must be canonical CIDv1 raw sha2-256 base32")
    return ArtifactRef(value)


def _lean_spec_value(model: _LeanSpecPayload) -> JSONObject:
    return {
        "assumptions": list(model.assumptions),
        "declaration": model.declaration,
        "dependencies": list(model.dependencies),
        "entrypoint": model.entrypoint,
        "role": model.role.value,
        "target": model.target,
        "toolchain": model.toolchain,
    }


def _contribution_value(model: _ContributionPayload) -> JSONObject:
    value: JSONObject = {
        "body": model.body,
        "created_at": _encode_datetime(model.created_at),
        "kind": model.kind.value,
        "title": model.title,
    }
    if model.files:
        value["files"] = [
            {"content": source_file.content, "path": source_file.path}
            for source_file in model.files
        ]
    if model.lean is not None:
        value["lean"] = _lean_spec_value(model.lean)
    return value


def _relation_value(model: _RelationPayload) -> JSONObject:
    return {
        "created_at": _encode_datetime(model.created_at),
        "from_contribution": model.from_contribution,
        "kind": model.kind.value,
        "to_contribution": model.to_contribution,
    }


def _envelope_value(envelope: SignedEnvelope, *, include_signature: bool) -> JSONObject:
    artifact = decode_payload(envelope.payload_type, envelope.payload)
    if isinstance(artifact, Contribution):
        payload_type, payload = encode_payload(artifact)
        payload_model = _ContributionPayload.model_validate_json(payload)
        payload_value = _contribution_value(payload_model)
    else:
        payload_type, payload = encode_payload(artifact)
        relation_model = _RelationPayload.model_validate_json(payload)
        payload_value = _relation_value(relation_model)

    model = _EnvelopePayload(
        chain_id=envelope.chain_id,
        payload=payload_value,
        payload_type=payload_type,
        signature=envelope.signature.hex(),
        signer_public_key=envelope.signer_public_key.hex(),
    )
    value: JSONObject = {
        "chain_id": model.chain_id,
        "payload": model.payload,
        "payload_type": model.payload_type.value,
        "signer_public_key": model.signer_public_key,
    }
    if include_signature:
        value["signature"] = model.signature
    return value


def _transaction_value(
    transaction: SignedTransaction,
    *,
    include_signature: bool,
) -> JSONObject:
    value: JSONObject = {
        "envelopes": [
            _envelope_value(envelope, include_signature=True) for envelope in transaction.envelopes
        ]
    }
    if include_signature:
        value["signature"] = transaction.signature.hex()
    return value


def _envelope_from_model(model: _EnvelopePayload) -> SignedEnvelope:
    envelope = SignedEnvelope(
        chain_id=model.chain_id,
        payload_type=model.payload_type,
        payload=_canonical_json(model.payload),
        signer_public_key=bytes.fromhex(model.signer_public_key),
        signature=bytes.fromhex(model.signature),
    )
    decode_payload(envelope.payload_type, envelope.payload)
    return envelope


def _canonical_json(value: object) -> bytes:
    try:
        encoded = json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (TypeError, ValueError) as error:
        raise CodecError(
            "value cannot be represented as canonical JSON",
            public_reason="value cannot be represented as canonical JSON",
        ) from error
    return encoded.encode("utf-8")


def _validate_lower_hex(value: str, field_name: str, byte_length: int) -> None:
    if len(value) != byte_length * 2 or any(
        character not in "0123456789abcdef" for character in value
    ):
        raise ValidationFailure(
            f"{field_name} must be lowercase hexadecimal for {byte_length} bytes"
        )


def _encode_datetime(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
