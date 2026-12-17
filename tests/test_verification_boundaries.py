"""Import-boundary, neutral ledger reader, and verification facade characterization tests."""

from __future__ import annotations

import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.inspector.sources import (
    ArtifactLedgerReader as InspectorLedgerReader,
)
from discovery_net.inspector.sources import (
    ArtifactLedgerUpdate as InspectorLedgerUpdate,
)
from discovery_net.inspector.sqlite_ledger_reader import (
    SQLiteArtifactLedgerReader as InspectorSQLiteReader,
)
from discovery_net.knowledge_graph import Contribution, ContributionKind
from discovery_net.ledger import (
    ArtifactLedgerEntry,
    ArtifactLedgerReader,
    ArtifactLedgerSnapshot,
    ArtifactLedgerUpdate,
    SQLiteArtifactLedgerReader,
)
from discovery_net.node import (
    ArtifactLedgerEntry as NodeArtifactLedgerEntry,
)
from discovery_net.node import (
    ArtifactLedgerSnapshot as NodeArtifactLedgerSnapshot,
)
from discovery_net.node import SQLiteArtifactLedgerStore
from discovery_net.verification import (
    ContributionLookup,
    ContributionSource,
    FailureKind,
    LeanVerifier,
    ResourcePolicy,
    VerificationResult,
    VerificationStatus,
)
from discovery_net.wire import sign_artifact, sign_transaction

_PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))


def _imported_modules_for(import_stmt: str) -> set[str]:
    code = f"{import_stmt}\nimport sys\nfor name in sorted(sys.modules):\n    print(name)\n"
    output = subprocess.check_output([sys.executable, "-c", code], text=True)
    return {line.strip() for line in output.splitlines() if line.strip()}


def _signed_entry(title: str, *, height: int, tx_index: int = 0) -> ArtifactLedgerEntry:
    contribution = Contribution(
        kind=ContributionKind.DEFINITION,
        title=title,
        body="test body",
        created_at=datetime(2026, 12, 16, 12, height, tzinfo=UTC),
    )
    envelope = sign_artifact(
        chain_id="discovery-net-test",
        artifact=contribution,
        private_key=_PRIVATE_KEY,
    )
    tx = sign_transaction(envelopes=(envelope,), private_key=_PRIVATE_KEY)
    return ArtifactLedgerEntry(transaction=tx, height=height, transaction_index=tx_index)


def test_import_boundaries_ledger_reader_stays_isolated() -> None:
    """Importing the neutral ledger reader must not load node, gRPC, Inspector, or verification."""
    loaded = _imported_modules_for("import discovery_net.ledger.reader")
    forbidden = (
        "discovery_net.node",
        "discovery_net.inspector",
        "discovery_net.verification",
        "discovery_net.entrypoints",
        "grpc",
    )
    for prefix in forbidden:
        assert not any(mod == prefix or mod.startswith(f"{prefix}.") for mod in loaded), prefix


def test_import_boundaries_certificates_stays_pure() -> None:
    """Pure verification types must not pull in sqlite3, subprocess, node, or Inspector."""
    loaded = _imported_modules_for("import discovery_net.verification.certificates")
    forbidden = (
        "sqlite3",
        "subprocess",
        "discovery_net.node",
        "discovery_net.inspector",
        "discovery_net.entrypoints",
        "grpc",
    )
    for prefix in forbidden:
        assert not any(mod == prefix or mod.startswith(f"{prefix}.") for mod in loaded), prefix


def test_import_boundaries_verification_package_avoids_node_and_inspector() -> None:
    """Importing `discovery_net.verification` must not pull in Inspector, GraphQL, or node/gRPC."""
    loaded = _imported_modules_for("import discovery_net.verification")
    forbidden = (
        "discovery_net.node",
        "discovery_net.inspector",
        "discovery_net.entrypoints",
        "grpc",
    )
    for prefix in forbidden:
        assert not any(mod == prefix or mod.startswith(f"{prefix}.") for mod in loaded), prefix


def test_compatibility_reexports_preserve_class_identity() -> None:
    """Re-exported ledger types in Inspector and node must keep exact class identity."""
    assert InspectorSQLiteReader is SQLiteArtifactLedgerReader
    assert InspectorLedgerUpdate is ArtifactLedgerUpdate
    assert InspectorLedgerReader is ArtifactLedgerReader
    assert NodeArtifactLedgerEntry is ArtifactLedgerEntry
    assert NodeArtifactLedgerSnapshot is ArtifactLedgerSnapshot
    assert all(
        symbol is not None
        for symbol in (
            ContributionLookup,
            ContributionSource,
            FailureKind,
            LeanVerifier,
            ResourcePolicy,
            VerificationResult,
            VerificationStatus,
        )
    )


def test_neutral_ledger_reader_tracks_identity_and_detects_replacement(tmp_path: Path) -> None:
    """SQLiteArtifactLedgerReader must support incremental reads and detect DB replacement."""
    ledger_path = tmp_path / "ledger.sqlite"
    store = SQLiteArtifactLedgerStore(path=ledger_path)
    entry1 = _signed_entry("First", height=1)
    entry2 = _signed_entry("Second", height=2)
    store.save(ArtifactLedgerSnapshot(height=1, entries=(entry1,)))

    reader = SQLiteArtifactLedgerReader(path=ledger_path)
    first_update = reader.updates_since(0)
    assert first_update.height == 1
    assert len(first_update.entries) == 1
    assert first_update.identity is not None
    assert not first_update.reset_required

    store.save(ArtifactLedgerSnapshot(height=2, entries=(entry1, entry2)))
    second_update = reader.updates_since(1, previous_identity=first_update.identity)
    assert second_update.height == 2
    assert len(second_update.entries) == 1
    assert not second_update.reset_required

    # Replace the entire database with a divergent history at an equal height.
    replaced_path = tmp_path / "replaced.sqlite"
    alt1 = _signed_entry("Alt First", height=1)
    alt2 = _signed_entry("Alt Second", height=2)
    SQLiteArtifactLedgerStore(path=replaced_path).save(
        ArtifactLedgerSnapshot(height=2, entries=(alt1, alt2))
    )
    replaced_path.replace(ledger_path)

    reload_update = reader.updates_since(2, previous_identity=second_update.identity)
    assert reload_update.reset_required
    assert reload_update.height == 2
    assert len(reload_update.entries) == 2


def test_lean_verifier_is_lazy_and_validates_policy() -> None:
    """Constructing LeanVerifier must not probe Lean and must validate policy parameters."""
    with LeanVerifier(lean_binary="/nonexistent/lean-binary", timeout_seconds=10.0) as verifier:
        assert isinstance(verifier, LeanVerifier)
    with pytest.raises(ValueError, match="lean_binary"):
        LeanVerifier(lean_binary="   ")
    with pytest.raises(ValueError, match="timeout_seconds"):
        ResourcePolicy(timeout_seconds=0.0)
    with pytest.raises(ValueError, match="total_timeout_seconds"):
        ResourcePolicy(total_timeout_seconds=-1.0)
