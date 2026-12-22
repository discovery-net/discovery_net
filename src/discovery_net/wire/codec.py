# Encodes and decodes application messages deterministically.

from __future__ import annotations

import json
from datetime import UTC, datetime
from functools import lru_cache
from typing import Self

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
    assumptions: tuple[ArtifactRef, ...]
    declaration: StrictStr | None
    dependencies: tuple[ArtifactRef, ...]
    entrypoint: StrictStr
    role: LeanRole
    target: ArtifactRef | None
    toolchain: StrictStr

    @field_validator("target")
    @classmethod
    def validate_target_ref(cls, value: str | None) -> ArtifactRef | None:
        if value is None:
            return None
        return parse_artifact_ref(value)

    @field_validator("dependencies", "assumptions")
    @classmethod
    def validate_ref_tuple(cls, value: tuple[str, ...]) -> tuple[ArtifactRef, ...]:
        return tuple(parse_artifact_ref(reference) for reference in value)

    def to_spec(self) -> LeanSpec:
        return LeanSpec(
            toolchain=self.toolchain,
            role=self.role,
            entrypoint=self.entrypoint,
            declaration=self.declaration,
            target=self.target,
            dependencies=self.dependencies,
            assumptions=self.assumptions,
        )


class _ContributionPayload(_WireModel):
    body: StrictStr
    created_at: AwareDatetime
    files: tuple[_SourceFilePayload, ...] = ()
    kind: ContributionKind
    lean: _LeanSpecPayload | None = None
    title: StrictStr

    def to_artifact(self) -> Contribution:
        return Contribution(
            kind=self.kind,
            title=self.title,
            body=self.body,
            created_at=self.created_at,
            # Validate the Lean spec first to preserve the public error for invalid inputs.
            lean=self.lean.to_spec() if self.lean is not None else None,
            files=tuple(
                SourceFile(path=source_file.path, content=source_file.content)
                for source_file in self.files
            ),
        )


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

    def to_artifact(self) -> ContributionRelation:
        return ContributionRelation(
            from_contribution=ArtifactRef(self.from_contribution),
            to_contribution=ArtifactRef(self.to_contribution),
            kind=self.kind,
            created_at=self.created_at,
        )


class _EnvelopePayload(_WireModel):
    chain_id: StrictStr
    payload: dict[str, object]
    payload_type: PayloadType
    signature: StrictStr
    signer_public_key: StrictStr

    @classmethod
    def from_envelope(cls, envelope: SignedEnvelope) -> Self:
        _, payload = _decode_payload(envelope.payload_type, envelope.payload)
        return cls(
            chain_id=envelope.chain_id,
            payload=payload,
            payload_type=envelope.payload_type,
            signature=envelope.signature.hex(),
            signer_public_key=envelope.signer_public_key.hex(),
        )

    def to_envelope(self) -> SignedEnvelope:
        envelope = SignedEnvelope(
            chain_id=self.chain_id,
            payload_type=self.payload_type,
            payload=_canonical_json(self.payload),
            signer_public_key=bytes.fromhex(self.signer_public_key),
            signature=bytes.fromhex(self.signature),
        )
        decode_payload(envelope.payload_type, envelope.payload)
        return envelope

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

    model_type: type[_ContributionPayload | _RelationPayload]
    match artifact:
        case Contribution():
            payload_type, model_type = PayloadType.CONTRIBUTION, _ContributionPayload
        case ContributionRelation():
            payload_type, model_type = PayloadType.CONTRIBUTION_RELATION, _RelationPayload
        case _:
            raise TypeError("artifact must be a Contribution or ContributionRelation")

    try:
        model = model_type.model_validate(artifact, from_attributes=True)
    except ValidationError as error:
        raise CodecError(
            "artifact fields are invalid",
            public_reason=pydantic_public_reason(
                error, "artifact fields are invalid", scope="artifact"
            ),
        ) from error

    return payload_type, _canonical_json(_payload_value(model))


def decode_payload(payload_type: PayloadType, data: bytes) -> Artifact:
    """Decode one canonical knowledge-graph payload."""

    artifact, _ = _decode_payload(payload_type, data)
    return artifact


def _decode_payload(payload_type: PayloadType, data: bytes) -> tuple[Artifact, JSONObject]:
    if not isinstance(data, bytes):
        raise TypeError("payload data must be bytes")

    try:
        model: _ContributionPayload | _RelationPayload
        if payload_type is PayloadType.CONTRIBUTION:
            model = _ContributionPayload.model_validate_json(data)
        elif payload_type is PayloadType.CONTRIBUTION_RELATION:
            model = _RelationPayload.model_validate_json(data)
        else:
            raise CodecError(
                "payload type is not supported",
                public_reason="payload type is not supported",
            )
        artifact = model.to_artifact()
    except CodecError:
        raise
    except (ValidationError, ValidationFailure, TypeError, ValueError) as error:
        raise translate_decode_error(
            error, label="payload fields are invalid", scope="payload"
        ) from error

    value = _payload_value(model)
    if _canonical_json(value) != data:
        raise CodecError(
            "payload is not canonical",
            public_reason=(
                "payload is not canonical JSON "
                "(must be sorted, compact, use UTC 'Z' timestamps, and omit empty files/null lean)"
            ),
        )
    return artifact, value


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
        envelope = model.to_envelope()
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
            decoded_envelopes.append(envelope.to_envelope())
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


def _payload_value(model: _ContributionPayload | _RelationPayload) -> JSONObject:
    # Only files and lean have defaults. Required nulls inside Lean specs stay on the wire.
    value = model.model_dump(mode="json", exclude_defaults=True, exclude={"created_at"})
    value["created_at"] = _encode_datetime(model.created_at)
    return value


def _envelope_value(envelope: SignedEnvelope, *, include_signature: bool) -> JSONObject:
    model = _EnvelopePayload.from_envelope(envelope)
    return model.model_dump(mode="json", exclude=None if include_signature else {"signature"})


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
