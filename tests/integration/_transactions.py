# Creates deterministic signed transactions for live integration scenarios.

from dataclasses import replace
from datetime import UTC, datetime

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.knowledge_graph import Contribution, ContributionKind
from discovery_net.wire import encode_transaction, sign_artifact, sign_transaction


def private_key(key_offset: int = 0) -> Ed25519PrivateKey:
    """Return one deterministic test signer."""
    return Ed25519PrivateKey.from_private_bytes(
        bytes((index + key_offset) % 256 for index in range(32))
    )


def problem_contribution(title: str) -> Contribution:
    """Return one deterministic mathematical problem artifact."""
    return Contribution(
        kind=ContributionKind.CLAIM,
        title=title,
        body=f"Body for {title}",
        created_at=datetime(2026, 8, 25, 22, tzinfo=UTC),
    )


def signed_transaction(
    chain_id: str,
    title: str,
    *,
    key_offset: int = 0,
) -> bytes:
    """Return one deterministic valid transaction for the requested chain."""
    signer = private_key(key_offset)
    envelope = sign_artifact(
        chain_id=chain_id,
        artifact=problem_contribution(title),
        private_key=signer,
    )
    return encode_transaction(sign_transaction(envelopes=(envelope,), private_key=signer))


def invalid_signature_transaction(chain_id: str) -> bytes:
    """Return a canonical envelope whose authorship signature is invalid."""
    private_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    envelope = sign_artifact(
        chain_id=chain_id,
        artifact=Contribution(
            kind=ContributionKind.CLAIM,
            title="Invalid signature",
            body="This signature has been replaced.",
            created_at=datetime(2026, 8, 25, 22, tzinfo=UTC),
        ),
        private_key=private_key,
    )
    transaction = sign_transaction(envelopes=(envelope,), private_key=private_key)
    return encode_transaction(replace(transaction, signature=bytes(64)))
