"""Regression controls for bounded execution and typed exhaustion."""

import os
import shutil
import sys
import time
from pathlib import Path

import pytest

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    SourceFile,
)
from discovery_net.verification import FailureKind, LeanVerifier, VerificationStatus
from discovery_net.verification.certificates import _UnverifiableError
from discovery_net.verification.process_limits import Limits, run
from tests.test_lean4_verifier import _register

live = pytest.mark.skipif(not shutil.which("lean"), reason="requires Lean")


def samples(store: dict[ArtifactRef, Contribution]) -> list[ArtifactRef]:
    return [
        _register(
            store,
            kind=ContributionKind.PROOF,
            title=name,
            role=LeanRole.PROOF,
            toolchain="leanprover/lean4:v4.36.0",
            entrypoint="Example.lean",
            declaration=name,
            files=(SourceFile(path="Example.lean", content=f"theorem {name} : {body}\n"),),
        )
        for name, body in (
            ("lemmaOne", "True := trivial"),
            ("natId", "1 + 0 = (1 : Nat) := rfl"),
            ("allId", "∀ n : Nat, n = n := fun _ => rfl"),
        )
    ]


@live
def test_heartbeat_is_inconclusive() -> None:
    store: dict[ArtifactRef, Contribution] = {}
    refs = samples(store)
    with LeanVerifier(checker_max_heartbeats=1) as tight, LeanVerifier() as full:
        for ref in refs:
            low = tight.verify(ref, store)
            assert low.status == VerificationStatus.UNVERIFIABLE, low
            assert low.failure_kind == FailureKind.BUDGET_EXHAUSTED
            assert full.verify(ref, store).status == VerificationStatus.VERIFIED


def test_drains_both_streams(tmp_path: Path) -> None:
    with pytest.raises(_UnverifiableError) as err:
        run(
            (sys.executable, "-c", "import sys; print('a'*800); print('b'*800,file=sys.stderr)"),
            tmp_path,
            dict(os.environ),
            "test",
            time.monotonic() + 10,
            Limits(max_output_bytes=1024),
        )
    assert err.value.failure_kind == FailureKind.OUTPUT_LIMIT


def test_linux_controls(tmp_path: Path) -> None:
    """Run only on provisioned CI Linux. Check kernel views in the delegated subtree."""
    if sys.platform != "linux":
        return
    from discovery_net.verification.sandbox import _wrap_with_os_sandbox, delegated, scratch_root

    with pytest.raises(_UnverifiableError) as missing, delegated(tmp_path, 1 << 28, 8, True):
        pytest.fail("ordinary filesystem accepted")
    assert missing.value.failure_kind == FailureKind.SANDBOX_UNAVAILABLE
    quota = 128 << 20
    scratch = scratch_root(quota, True)
    assert scratch
    with delegated(None, 1 << 28, 8, True) as group:
        assert group
        assert (group / "memory.max").read_text().strip() == str(1 << 28)
        assert (group / "pids.max").read_text().strip() == "8"
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    (tmp_path / "private").touch()
    code = """import os,socket,sys
from pathlib import Path
root=Path(sys.argv[1])
assert not (root.parent/'private').exists()
assert not os.access(root,os.W_OK)
assert set(os.listdir('/proc/net')) and [n for i,n in socket.if_nameindex()]==['lo']
fs=os.statvfs('.')
assert 0<fs.f_blocks*fs.f_frsize<=128<<20
assert not os.access('/tmp',os.W_OK)
"""
    cmd = _wrap_with_os_sandbox(
        ("/usr/bin/python3", "-c", code, str(inputs)),
        writable_dir=scratch,
        ro_deps_dir=inputs,
        sysroot=inputs,
    )
    assert (
        run(
            cmd,
            scratch,
            {"PATH": "/usr/bin:/bin"},
            "controls",
            time.monotonic() + 10,
            Limits(),
            isolated=True,
        )[0]
        == 0
    )
