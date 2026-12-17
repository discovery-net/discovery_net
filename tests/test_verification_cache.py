"""A cache read is snapshot-specific and never initializes local state."""

from pathlib import Path

from discovery_net.knowledge_graph import ArtifactRef as R
from discovery_net.verification.cache.reader import Scope, read
from discovery_net.verification.certificates import VerificationStatus as Status
from tests.test_verification_evidence import cert


def _assert_mixed_scope(path: Path, current: Scope, other: Scope, *, current_first: bool) -> None:
    from dataclasses import replace

    from discovery_net.verification.cache.certificates import CachePolicy, Store
    from discovery_net.verification.evaluation import evaluate

    db = Store(CachePolicy(path))
    rows = [cert("a"), cert("b"), cert("proof", "b", "a")]
    for scope in [current, other] if current_first else [other, current]:
        entries = rows if scope == current else [*rows, cert("w", "a")]
        evidence = tuple(replace(c, environment=scope.environment) for c in entries)
        db.publish(scope, evidence, evaluate(R("proof"), evidence), "test")
    refs = [R("a"), R("proof")]
    assert read(path, refs, current).results[R("proof")].status == Status.CONDITIONAL
    assert read(path, refs, other).results[R("proof")].status == Status.VERIFIED


def test_missing_and_mixed_snapshots(tmp_path: Path) -> None:
    assert not read(tmp_path / "empty", [R("a")]).results
    assert not list(tmp_path.iterdir())
    current = Scope("ledger", "test")
    others = [Scope("ledger", "old"), Scope("fork", "test"), Scope("earlier", "test")]
    for i, other in enumerate(others):
        for current_first in [True, False]:
            _assert_mixed_scope(
                tmp_path / f"{i}-{current_first}",
                current,
                other,
                current_first=current_first,
            )
