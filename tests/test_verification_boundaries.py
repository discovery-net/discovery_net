"""Check the public SDK and the import cost of evidence-only consumers."""

import subprocess
import sys

from discovery_net.verification import LeanVerifier, VerificationResult, VerificationStatus


def test_sdk_and_reader_compatibility() -> None:
    from discovery_net.inspector.sqlite_ledger_reader import SQLiteArtifactLedgerReader
    from discovery_net.ledger import reader
    from discovery_net.verification import lean4

    assert SQLiteArtifactLedgerReader is reader.SQLiteArtifactLedgerReader
    assert lean4.LeanVerifier is LeanVerifier
    assert lean4.VerificationResult is VerificationResult
    assert lean4.VerificationStatus is VerificationStatus
    with LeanVerifier(lean_binary="unavailable-for-import-test") as verifier:
        verifier.close()


def test_reading_results_does_not_load_runtime() -> None:
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import sys
from discovery_net.verification import VerificationStatus
for mod in ('inspector', 'node', 'verification.lean4', 'verification.workers.pool'):
    assert 'discovery_net.' + mod not in sys.modules, mod
""",
        ],
        check=True,
    )
