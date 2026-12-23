"""Wire format, signing, verification and private key loading tests."""

import os
from collections.abc import Callable
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from multiformats import CID

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    ContributionRelation,
    LeanRole,
    LeanSpec,
    RelationKind,
    SourceFile,
)
from discovery_net.wire import (
    CodecError,
    PayloadType,
    SignedEnvelope,
    SignedTransaction,
    artifact_ref,
    decode_envelope,
    decode_payload,
    decode_transaction,
    encode_envelope,
    encode_payload,
    encode_signing_payload,
    encode_transaction,
    load_ed25519_private_key,
    parse_artifact_ref,
    sign_artifact,
    sign_transaction,
    verify_envelope,
    verify_transaction,
)
from discovery_net.wire.keys import _MAX_PRIVATE_KEY_BYTES

PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
SECOND_PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
PUBLIC_KEY = bytes.fromhex("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8")
CREATED_AT = datetime(2026, 8, 24, 12, 30, tzinfo=UTC)


def sample_contribution() -> Contribution:
    return Contribution(
        kind=ContributionKind.CLAIM,
        title="Riemann hypothesis",
        body="All nontrivial zeros have real part one half.",
        created_at=CREATED_AT,
    )


def area_contribution() -> Contribution:
    return Contribution(
        kind=ContributionKind.MATHEMATICAL_AREA,
        title="Number theory",
        body="The study of integers and arithmetic structures.",
        created_at=CREATED_AT,
    )


def signed(artifact: Contribution | ContributionRelation | None = None) -> SignedEnvelope:
    return sign_artifact(
        chain_id="discovery-net-devnet",
        artifact=artifact if artifact is not None else sample_contribution(),
        private_key=PRIVATE_KEY,
    )


def sample_relation() -> ContributionRelation:
    return ContributionRelation(
        from_contribution=artifact_ref(signed(sample_contribution())),
        to_contribution=artifact_ref(signed(area_contribution())),
        kind=RelationKind.ABOUT,
        created_at=CREATED_AT,
    )


def test_contribution_payload_has_fixed_canonical_encoding() -> None:
    payload_type, payload = encode_payload(sample_contribution())

    assert payload_type is PayloadType.CONTRIBUTION
    assert payload == (
        b'{"body":"All nontrivial zeros have real part one half.",'
        b'"created_at":"2026-08-24T12:30:00Z","kind":"claim",'
        b'"title":"Riemann hypothesis"}'
    )
    assert decode_payload(payload_type, payload) == sample_contribution()


def test_relation_payload_round_trips_with_content_references() -> None:
    relation = sample_relation()
    payload_type, payload = encode_payload(relation)

    assert payload_type is PayloadType.CONTRIBUTION_RELATION
    assert decode_payload(payload_type, payload) == relation
    assert parse_artifact_ref(relation.from_contribution) == relation.from_contribution
    assert parse_artifact_ref(relation.to_contribution) == relation.to_contribution


def test_retired_cites_relation_is_rejected_on_the_wire() -> None:
    payload_type, payload = encode_payload(sample_relation())
    with pytest.raises(CodecError, match="payload fields are invalid"):
        decode_payload(payload_type, payload.replace(b'"about"', b'"cites"'))


def test_retired_discussion_is_rejected_on_the_wire() -> None:
    payload_type, payload = encode_payload(sample_contribution())
    with pytest.raises(CodecError, match="payload fields are invalid"):
        decode_payload(payload_type, payload.replace(b'"claim"', b'"discussion"'))


def test_datetimes_are_normalized_to_utc() -> None:
    offset_time = CREATED_AT.astimezone(timezone(timedelta(hours=-4)))
    shifted = replace(sample_contribution(), created_at=offset_time)

    assert encode_payload(shifted) == encode_payload(sample_contribution())


def test_signed_envelope_has_fixed_signing_bytes_and_round_trips() -> None:
    envelope = signed()
    signing_payload = encode_signing_payload(envelope)
    encoded = encode_envelope(envelope)

    assert signing_payload == (
        b'{"chain_id":"discovery-net-devnet","payload":'
        b'{"body":"All nontrivial zeros have real part one half.",'
        b'"created_at":"2026-08-24T12:30:00Z","kind":"claim",'
        b'"title":"Riemann hypothesis"},"payload_type":"contribution",'
        b'"signer_public_key":"03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"}'
    )
    assert envelope.signature.hex() == (
        "14f5ecc31662002b3732f959e315bde69c2a999df077a66424965b22cabf7d59"
        "67cc56d81a220a151c5f7b4299402fd13657d6bcf5d1155f77a839f072524e0f"
    )
    assert decode_envelope(encoded) == envelope
    assert verify_envelope(envelope)


def test_artifact_reference_is_canonical_cid_for_the_signed_envelope() -> None:
    envelope = signed()
    encoded = encode_envelope(envelope)
    reference = artifact_ref(envelope)
    cid = CID.decode(reference)

    assert reference == "bafkreigkz2z3jl4jrdvvbvacjueivruzvozxerb7ojr6dy4tgnhwbrnuay"
    assert parse_artifact_ref(reference) == reference
    assert cid.version == 1
    assert cid.base.name == "base32"
    assert cid.codec.name == "raw"
    assert cid.hashfun.name == "sha2-256"
    assert cid.raw_digest == sha256(encoded).digest()


def test_artifact_reference_covers_signer_chain_payload_and_signature() -> None:
    envelope = signed()
    second_signer = sign_artifact(
        chain_id="discovery-net-devnet",
        artifact=sample_contribution(),
        private_key=SECOND_PRIVATE_KEY,
    )
    _, changed_payload = encode_payload(replace(sample_contribution(), title="A different title"))

    references = {
        artifact_ref(envelope),
        artifact_ref(second_signer),
        artifact_ref(replace(envelope, chain_id="discovery-net-mainnet")),
        artifact_ref(replace(envelope, payload=changed_payload)),
        artifact_ref(replace(envelope, signature=bytes(64))),
    }

    assert len(references) == 5


def test_envelope_is_immutable_and_validates_fixed_width_fields() -> None:
    envelope = signed()

    with pytest.raises(FrozenInstanceError):
        envelope.chain_id = "other"  # type: ignore[misc]
    assert envelope.signer_public_key == PUBLIC_KEY
    with pytest.raises(ValueError, match="signer_public_key"):
        replace(envelope, signer_public_key=bytes(31))
    with pytest.raises(ValueError, match="signature"):
        replace(envelope, signature=bytes(63))
    with pytest.raises(ValueError, match="chain_id"):
        replace(envelope, chain_id=" ")


def test_signature_covers_chain_signer_and_payload() -> None:
    envelope = signed()
    _, changed_payload = encode_payload(replace(sample_contribution(), title="A different title"))

    assert not verify_envelope(replace(envelope, chain_id="discovery-net-mainnet"))
    assert not verify_envelope(replace(envelope, payload=changed_payload))
    assert not verify_envelope(replace(envelope, signer_public_key=bytes(reversed(PUBLIC_KEY))))
    assert not verify_envelope(replace(envelope, signature=bytes(64)))


def test_signed_transaction_round_trips_and_binds_its_artifacts() -> None:
    envelopes = (signed(), signed(area_contribution()))
    transaction = sign_transaction(envelopes=envelopes, private_key=PRIVATE_KEY)
    encoded = encode_transaction(transaction)

    assert decode_transaction(encoded) == transaction
    assert verify_transaction(transaction)
    assert not verify_transaction(
        replace(transaction, envelopes=tuple(reversed(transaction.envelopes)))
    )
    assert not verify_transaction(replace(transaction, signature=bytes(64)))


def test_signed_transaction_rejects_an_artifact_detached_after_signing() -> None:
    transaction = sign_transaction(
        envelopes=(signed(), signed(area_contribution())),
        private_key=PRIVATE_KEY,
    )

    detached = replace(transaction, envelopes=(transaction.envelopes[0],))

    assert not verify_transaction(detached)


def test_transaction_requires_artifacts_from_one_chain_and_signer() -> None:
    envelope = signed()
    other_signer = sign_artifact(
        chain_id=envelope.chain_id,
        artifact=area_contribution(),
        private_key=SECOND_PRIVATE_KEY,
    )

    with pytest.raises(ValueError, match="at least one"):
        SignedTransaction(envelopes=(), signature=bytes(64))
    with pytest.raises(ValueError, match="one chain"):
        SignedTransaction(
            envelopes=(envelope, replace(envelope, chain_id="another-chain")),
            signature=bytes(64),
        )
    with pytest.raises(ValueError, match="one signer"):
        SignedTransaction(envelopes=(envelope, other_signer), signature=bytes(64))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda data: b" " + data,
        lambda data: data + b"\n",
        lambda data: data.replace(b'"chain_id"', b'"unknown"', 1),
        lambda data: data.replace(b'"chain_id":', b'"chain_id":"duplicate","chain_id":', 1),
    ],
)
def test_decoder_rejects_noncanonical_duplicate_or_unknown_envelope_fields(
    mutate: Callable[[bytes], bytes],
) -> None:
    encoded = encode_envelope(signed())

    with pytest.raises(CodecError):
        decode_envelope(mutate(encoded))


@pytest.mark.parametrize(
    "payload",
    [
        (
            b'{"body":1,"created_at":"2026-08-24T12:30:00Z",'
            b'"kind":"claim","title":"Riemann hypothesis"}'
        ),
        (
            b'{"body":"x","created_at":"2026-08-24T12:30:00",'
            b'"kind":"claim","title":"Riemann hypothesis"}'
        ),
        b'{"body":"x","created_at":"2026-08-24T12:30:00Z","kind":"claim","title":"x","unknown":true}',
        b'{"body":"x","created_at":"2026-08-24T12:30:00Z","kind":"claim"}',
    ],
)
def test_pydantic_rejects_wrong_types_naive_times_extra_and_missing_fields(
    payload: bytes,
) -> None:
    with pytest.raises(CodecError, match="payload fields are invalid"):
        decode_payload(PayloadType.CONTRIBUTION, payload)


def test_payload_decoder_rejects_noncanonical_bytes() -> None:
    payload_type, payload = encode_payload(sample_contribution())

    with pytest.raises(CodecError, match="not canonical"):
        decode_payload(payload_type, payload.replace(b'":"', b'": "', 1))


@pytest.mark.parametrize("value", ["riemann-hypothesis", "550e8400-e29b-41d4-a716-446655440000"])
def test_semantic_names_and_uuids_are_not_artifact_references(value: str) -> None:
    with pytest.raises(ValueError, match="valid CID"):
        parse_artifact_ref(value)


def test_noncanonical_cid_string_is_not_an_artifact_reference() -> None:
    reference = artifact_ref(signed())
    base58_reference = CID.decode(reference).encode("base58btc")

    with pytest.raises(ValueError, match="canonical CIDv1"):
        parse_artifact_ref(base58_reference)


def test_relation_encoding_rejects_a_non_cid_reference() -> None:
    relation = replace(
        sample_relation(),
        from_contribution=ArtifactRef("riemann-hypothesis"),
    )

    with pytest.raises(CodecError, match="artifact fields are invalid"):
        encode_payload(relation)


def test_structured_lean_contribution_round_trips_canonically() -> None:
    dep_ref = artifact_ref(signed(area_contribution()))
    target_ref = artifact_ref(signed(sample_contribution()))
    contribution = Contribution(
        kind=ContributionKind.PROOF,
        title="Trivial Lean theorem",
        body="Proves True.",
        created_at=CREATED_AT,
        files=(
            SourceFile(path="Demo/Helper.lean", content="def helperProp : Prop := True\n"),
            SourceFile(
                path="Demo/Proof.lean",
                content="import Demo.Helper\ntheorem demoProof : helperProp := trivial\n",
            ),
        ),
        lean=LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.PROOF,
            entrypoint="Demo/Proof.lean",
            declaration="demoProof",
            target=target_ref,
            dependencies=(dep_ref,),
        ),
    )

    payload_type, payload = encode_payload(contribution)

    assert payload_type is PayloadType.CONTRIBUTION
    assert decode_payload(payload_type, payload) == contribution

    envelope = signed(contribution)
    assert decode_envelope(encode_envelope(envelope)) == envelope
    assert verify_envelope(envelope)


@pytest.mark.parametrize(
    "noncanonical_payload",
    [
        (
            b'{"body":"All nontrivial zeros have real part one half.",'
            b'"created_at":"2026-08-24T12:30:00Z","files":[],"kind":"claim",'
            b'"title":"Riemann hypothesis"}'
        ),
        (
            b'{"body":"All nontrivial zeros have real part one half.",'
            b'"created_at":"2026-08-24T12:30:00Z","kind":"claim",'
            b'"lean":null,"title":"Riemann hypothesis"}'
        ),
        (
            b'{"body":"All nontrivial zeros have real part one half.",'
            b'"created_at":"2026-08-24T12:30:00Z","files":[],"kind":"claim",'
            b'"lean":null,"title":"Riemann hypothesis"}'
        ),
    ],
)
def test_wire_codec_rejects_explicit_empty_files_or_null_lean_as_noncanonical(
    noncanonical_payload: bytes,
) -> None:
    with pytest.raises(CodecError, match="not canonical"):
        decode_payload(PayloadType.CONTRIBUTION, noncanonical_payload)


def test_wire_codec_omits_lean_when_only_files_are_present() -> None:
    contribution = Contribution(
        kind=ContributionKind.REVIEW,
        title="Script only",
        body="Runs checks.",
        created_at=CREATED_AT,
        files=(SourceFile(path="check.py", content="assert True\n"),),
    )

    payload_type, payload = encode_payload(contribution)

    assert payload_type is PayloadType.CONTRIBUTION
    assert b'"files":' in payload
    assert b'"lean":' not in payload
    assert decode_payload(payload_type, payload) == contribution


def test_lean_spec_encoding_rejects_non_cid_references() -> None:
    contribution = Contribution(
        kind=ContributionKind.PROOF,
        title="Bad CID",
        body="",
        created_at=CREATED_AT,
        files=(SourceFile(path="Demo/Bad.lean", content="theorem t : True := trivial\n"),),
        lean=LeanSpec(
            toolchain="leanprover/lean4:v4.36.0",
            role=LeanRole.PROOF,
            entrypoint="Demo/Bad.lean",
            declaration="t",
            target=ArtifactRef("not-a-cid"),
        ),
    )

    with pytest.raises(CodecError, match="artifact fields are invalid") as error:
        encode_payload(contribution)
    assert error.value.public_reason == "artifact reference must be a valid CID (field 'target')"


def test_codec_error_public_reason_is_fail_closed_and_propagates_cid_diagnostics() -> None:
    assert CodecError("internal failure").public_reason is None

    bad_cid_payload = (
        b'{"created_at":"2026-08-24T12:30:00Z",'
        b'"from_contribution":"SECRET_NOT_A_CID",'
        b'"kind":"about",'
        b'"to_contribution":"' + artifact_ref(signed()).encode() + b'"}'
    )
    with pytest.raises(CodecError) as cid_err:
        decode_payload(PayloadType.CONTRIBUTION_RELATION, bad_cid_payload)
    assert (
        cid_err.value.public_reason
        == "artifact reference must be a valid CID (field 'from_contribution')"
    )
    assert "SECRET_NOT_A_CID" not in (cid_err.value.public_reason or "")

    base58_ref = CID.decode(artifact_ref(signed())).encode("base58btc").encode()
    noncanonical_cid_payload = (
        b'{"created_at":"2026-08-24T12:30:00Z",'
        b'"from_contribution":"' + base58_ref + b'",'
        b'"kind":"about",'
        b'"to_contribution":"' + artifact_ref(signed(area_contribution())).encode() + b'"}'
    )
    with pytest.raises(CodecError) as noncanon_err:
        decode_payload(PayloadType.CONTRIBUTION_RELATION, noncanonical_cid_payload)
    assert (
        noncanon_err.value.public_reason
        == "artifact reference must be canonical CIDv1 raw sha2-256 base32 "
        "(field 'from_contribution')"
    )


def test_codec_error_public_reason_never_reflects_extra_keys_or_bad_inputs() -> None:
    extra_payload = (
        b'{"body":"x","created_at":"2026-08-24T12:30:00Z","kind":"claim",'
        b'"title":"x","SECRET_EXTRA_KEY":true}'
    )
    with pytest.raises(CodecError) as extra_err:
        decode_payload(PayloadType.CONTRIBUTION, extra_payload)
    assert extra_err.value.public_reason == "payload fields are invalid: unexpected field"
    assert "SECRET_EXTRA_KEY" not in (extra_err.value.public_reason or "")

    bad_enum_payload = (
        b'{"body":"x","created_at":"2026-08-24T12:30:00Z","kind":"SECRET_KIND","title":"x"}'
    )
    with pytest.raises(CodecError) as enum_err:
        decode_payload(PayloadType.CONTRIBUTION, bad_enum_payload)
    assert enum_err.value.public_reason == "payload fields are invalid: invalid field 'kind'"
    assert "SECRET_KIND" not in (enum_err.value.public_reason or "")


def test_decode_transaction_preserves_signed_transaction_reasons() -> None:
    sig = b"00" * 64
    with pytest.raises(CodecError) as empty_err:
        decode_transaction(b'{"envelopes":[],"signature":"' + sig + b'"}')
    assert empty_err.value.public_reason == "transaction must contain at least one envelope"

    first_env = encode_envelope(signed())
    other_chain_env = encode_envelope(replace(signed(area_contribution()), chain_id="other-chain"))
    mixed_chain_tx = b'{"envelopes":[' + first_env + b"," + other_chain_env + b'],"signature":"'
    with pytest.raises(CodecError) as chain_err:
        decode_transaction(mixed_chain_tx + sig + b'"}')
    assert chain_err.value.public_reason == "transaction envelopes must use one chain"

    other_signer = sign_artifact(
        chain_id="discovery-net-devnet",
        artifact=area_contribution(),
        private_key=SECOND_PRIVATE_KEY,
    )
    mixed_signer_tx = (
        b'{"envelopes":[' + first_env + b"," + encode_envelope(other_signer) + b'],"signature":"'
    )
    with pytest.raises(CodecError) as signer_err:
        decode_transaction(mixed_signer_tx + sig + b'"}')
    assert signer_err.value.public_reason == "transaction envelopes must have one signer"


def test_decode_transaction_preserves_nested_scrubbed_lean_path_reason() -> None:
    sig = b"00" * 64
    bad_lean_tx = (
        b'{"envelopes":[{"chain_id":"discovery-net-devnet","payload":'
        b'{"body":"","created_at":"2026-08-24T12:30:00Z",'
        b'"files":[{"content":"def x := 1","path":"Topic/Bad-SecretPath.lean"}],'
        b'"kind":"definition","lean":{"assumptions":[],"declaration":null,"dependencies":[],'
        b'"entrypoint":"Topic/Bad-SecretPath.lean","role":"context","target":null,'
        b'"toolchain":"leanprover/lean4:v4.36.0"},"title":"Bad"},'
        b'"payload_type":"contribution","signature":"' + sig + b'",'
        b'"signer_public_key":"' + PUBLIC_KEY.hex().encode() + b'"}],'
        b'"signature":"' + sig + b'"}'
    )
    with pytest.raises(CodecError) as nested_err:
        decode_transaction(bad_lean_tx)
    assert nested_err.value.public_reason is not None
    assert "invalid module segment" in nested_err.value.public_reason
    assert "SecretPath" not in nested_err.value.public_reason
    assert not nested_err.value.public_reason.startswith("envelope ")

    # Multi-envelope transaction prefixes failing inner envelope with its index.
    good_env = encode_envelope(signed())
    bad_env = (
        b'{"chain_id":"discovery-net-devnet","payload":'
        b'{"body":"","created_at":"2026-08-24T12:30:00Z","kind":"claim","title":"   "},'
        b'"payload_type":"contribution","signature":"' + sig + b'",'
        b'"signer_public_key":"' + PUBLIC_KEY.hex().encode() + b'"}'
    )
    batch_tx = b'{"envelopes":[' + good_env + b"," + bad_env + b'],"signature":"' + sig + b'"}'
    with pytest.raises(CodecError) as batch_err:
        decode_transaction(batch_tx)
    assert batch_err.value.public_reason == "envelope 1: title must not be blank"

    # Canonical JSON hint mentions UTC 'Z' timestamps.
    _, payload = encode_payload(sample_contribution())
    with pytest.raises(CodecError) as noncanon_err:
        decode_payload(PayloadType.CONTRIBUTION, payload.replace(b'":"', b'": "', 1))
    assert "UTC 'Z' timestamps" in (noncanon_err.value.public_reason or "")


def test_transaction_code_lives_in_wire_and_matches_node_reexport() -> None:
    from discovery_net.node import TransactionCode as NodeTransactionCode
    from discovery_net.wire import TransactionCode as WireTransactionCode

    assert WireTransactionCode is NodeTransactionCode
    assert [int(code) for code in WireTransactionCode] == list(range(8))


def test_load_ed25519_private_key_hygiene_and_toctou_size_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    good = tmp_path / "good.pem"
    good.write_bytes(pem)
    good.chmod(0o600)
    loaded = load_ed25519_private_key(good)
    assert loaded.public_key().public_bytes_raw() == key.public_key().public_bytes_raw()

    link = tmp_path / "link.pem"
    link.symlink_to(good)
    with pytest.raises(ValueError, match="symlink"):
        load_ed25519_private_key(link)
    with pytest.raises(ValueError, match="regular file"):
        load_ed25519_private_key(tmp_path)
    if os.name == "posix":
        loose = tmp_path / "loose.pem"
        loose.write_bytes(pem)
        loose.chmod(0o644)
        with pytest.raises(ValueError, match="overly permissive"):
            load_ed25519_private_key(loose)

    oversized = tmp_path / "big.pem"
    oversized.write_bytes(b"x" * (_MAX_PRIVATE_KEY_BYTES + 1))
    oversized.chmod(0o600)
    with pytest.raises(ValueError, match="exceeds"):
        load_ed25519_private_key(oversized)

    real_fstat = os.fstat
    monkeypatch.setattr(
        os,
        "fstat",
        lambda fd: type("_Stat", (), {"st_mode": real_fstat(fd).st_mode, "st_size": 64})(),
    )
    with pytest.raises(ValueError, match="exceeds"):
        load_ed25519_private_key(oversized)
