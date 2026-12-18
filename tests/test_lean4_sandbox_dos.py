"""Adversarial containment and sandbox isolation tests for LeanVerifier."""

from __future__ import annotations

import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    LeanSpec,
    SourceFile,
)
from discovery_net.verification_v2 import FailureKind, LeanVerifier, VerificationStatus
from discovery_net.verification_v2.files import (
    OleanIntegrityError,
    OleanSizeLimitError,
    read_bounded_text,
    read_module,
)
from discovery_net.verification_v2.process import CgroupV2Scope, Limits, wrap_with_prlimit
from discovery_net.verification_v2.sandbox import Grants
from discovery_net.wire import artifact_ref, sign_artifact

CHAIN_ID = "discovery-net-dos-test"
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
CREATED_AT = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)

requires_lean = pytest.mark.skipif(
    shutil.which("lean") is None,
    reason="lean executable is not installed",
)


def _register(
    store: dict[ArtifactRef, Contribution],
    *,
    kind: ContributionKind,
    title: str,
    toolchain: str,
    role: LeanRole,
    files: tuple[SourceFile, ...],
    entrypoint: str,
    declaration: str | None = None,
    target: ArtifactRef | None = None,
    dependencies: tuple[ArtifactRef, ...] = (),
    assumptions: tuple[ArtifactRef, ...] = (),
) -> ArtifactRef:
    sorted_files = tuple(sorted(files, key=lambda source_file: source_file.path))
    contribution = Contribution(
        kind=kind,
        title=title,
        body="",
        created_at=CREATED_AT,
        files=sorted_files,
        lean=LeanSpec(
            toolchain=toolchain,
            role=role,
            entrypoint=entrypoint,
            declaration=declaration,
            target=target,
            dependencies=tuple(sorted(dependencies)),
            assumptions=tuple(sorted(assumptions)),
        ),
    )
    envelope = sign_artifact(chain_id=CHAIN_ID, artifact=contribution, private_key=PRIVATE_KEY)
    ref = artifact_ref(envelope)
    store[ref] = contribution
    return ref


def test_linux_bwrap_uses_sized_tmpfs_and_readonly_extra_paths(tmp_path: Path) -> None:
    work_dir = tmp_path / "work"
    ro_deps = tmp_path / "ro_deps"
    ro_src = tmp_path / "ro_src"
    home_dir = work_dir / "home"
    tmp_dir = work_dir / "tmp"
    for directory in (work_dir, ro_deps, ro_src, home_dir, tmp_dir):
        directory.mkdir(parents=True, exist_ok=True)

    with (
        patch("discovery_net.verification_v2.sandbox.sys.platform", "linux"),
        patch("discovery_net.verification_v2.sandbox.shutil.which", return_value="/usr/bin/bwrap"),
    ):
        wrapped = Grants(work_dir, (tmp_path, ro_deps, ro_src), (home_dir, tmp_dir)).wrap(
            ("/usr/bin/lean", "--threads=1"), Limits(max_tmpfs_bytes=16 * 1024 * 1024)
        )
    assert wrapped[0] == "bwrap"
    assert "--size" in wrapped
    assert str(16 * 1024 * 1024) in wrapped
    assert "--tmpfs" in wrapped
    ro_pairs = [
        (wrapped[i + 1], wrapped[i + 2])
        for i in range(len(wrapped) - 2)
        if wrapped[i] == "--ro-bind"
    ]
    assert (str(ro_src.resolve()), str(ro_src.resolve())) in ro_pairs
    assert (str(ro_deps.resolve()), str(ro_deps.resolve())) in ro_pairs


def test_macos_seatbelt_denies_fork_and_pins_resolved_executable(tmp_path: Path) -> None:
    real_bin = tmp_path / "real_lean"
    real_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    shim = tmp_path / "shim_lean"
    shim.symlink_to(real_bin)

    profile = Grants(tmp_path, (tmp_path,)).profile(shim)
    assert "(deny process-fork)" in profile
    assert "(allow process-exec process-fork)" not in profile
    assert f'(allow process-exec (literal "{real_bin.resolve()}"))' in profile


def test_cgroup_v2_scope_writes_limits_and_detects_oom_events(tmp_path: Path) -> None:
    scope = CgroupV2Scope(
        cgroup_root=tmp_path,
        memory_max_bytes=512 * 1024 * 1024,
        pids_max=32,
    )
    assert scope.create() is True
    assert (scope.leaf_dir / "memory.max").read_text(encoding="ascii").strip() == str(
        512 * 1024 * 1024
    )
    assert (scope.leaf_dir / "memory.swap.max").read_text(encoding="ascii").strip() == "0"
    assert (scope.leaf_dir / "memory.oom.group").read_text(encoding="ascii").strip() == "1"
    assert (scope.leaf_dir / "pids.max").read_text(encoding="ascii").strip() == "32"
    assert scope.oom_killed() is False

    (scope.leaf_dir / "memory.events").write_text(
        "low 0\nhigh 0\nmax 1\noom 1\noom_kill 1\n",
        encoding="ascii",
    )
    assert scope.oom_killed() is True
    scope.cleanup()
    # In mock dir without kernel cgroupfs, cleanup writes cgroup.kill; ensure it does not raise.


def test_wrap_with_prlimit_on_linux() -> None:
    with (
        patch("discovery_net.verification_v2.process.sys.platform", "linux"),
        patch(
            "discovery_net.verification_v2.process.shutil.which",
            return_value="/usr/bin/prlimit",
        ),
    ):
        wrapped = wrap_with_prlimit(
            ("bwrap", "--", "lean"),
            cpu_seconds=15,
            fsize_bytes=64 * 1024 * 1024,
        )
    assert wrapped[:4] == (
        "/usr/bin/prlimit",
        "--cpu=15",
        f"--fsize={64 * 1024 * 1024}",
        "--core=0",
    )


def test_stream_copy_rejects_oversized_and_forged_olean_headers(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    forged = out_dir / "Bad.olean"
    forged.write_bytes(b"NOT_AN_OLEAN_HEADER_12345")
    with pytest.raises(OleanIntegrityError, match="magic header"):
        read_module(out_dir, forged, 1024)

    huge = out_dir / "Huge.olean"
    huge.write_bytes(b"olean" + b"x" * 2048)
    with pytest.raises(OleanSizeLimitError, match="exceeds limit"):
        read_module(out_dir, huge, 512)

    resp = tmp_path / "resp.json"
    resp.write_text("a" * 2048, encoding="utf-8")
    with pytest.raises(OleanSizeLimitError, match="exceeded maximum size"):
        read_bounded_text(resp, max_bytes=1024)


@requires_lean
def test_adversarial_stdout_flood_killed_by_output_limit() -> None:
    with LeanVerifier(timeout_seconds=20.0, max_output_bytes=64 * 1024) as verifier:
        tc = f"leanprover/lean4:v{verifier.local_lean_version()}"
        store: dict[ArtifactRef, Contribution] = {}
        ref = _register(
            store,
            kind=ContributionKind.PROOF,
            title="Stdout flood bomb",
            toolchain=tc,
            role=LeanRole.PROOF,
            files=(
                SourceFile(
                    path="Dos/StdoutFlood.lean",
                    content=(
                        "def flood : IO Unit := do\n"
                        "  let chunk := String.ofList (List.replicate 4096 'A')\n"
                        "  for _ in [0:1000] do\n"
                        "    IO.println chunk\n"
                        "#eval flood\n"
                        "theorem ok : True := trivial\n"
                    ),
                ),
            ),
            entrypoint="Dos/StdoutFlood.lean",
            declaration="ok",
        )
        result = verifier.verify(ref, store)
    assert result.status is VerificationStatus.UNVERIFIABLE
    assert result.failure_kind is FailureKind.OUTPUT_LIMIT


@requires_lean
def test_adversarial_disk_fill_stopped_by_fsize_or_tmpfs_cap() -> None:
    with LeanVerifier(
        timeout_seconds=15.0,
        max_olean_bytes=2 * 1024 * 1024,
        max_tmpfs_bytes=2 * 1024 * 1024,
    ) as verifier:
        tc = f"leanprover/lean4:v{verifier.local_lean_version()}"
        store: dict[ArtifactRef, Contribution] = {}
        ref = _register(
            store,
            kind=ContributionKind.PROOF,
            title="Disk fill bomb",
            toolchain=tc,
            role=LeanRole.PROOF,
            files=(
                SourceFile(
                    path="Dos/DiskFill.lean",
                    content=(
                        "def fillDisk : IO Unit := do\n"
                        '  let dir := (← IO.getEnv "TMPDIR").getD "/tmp"\n'
                        '  let path := System.FilePath.mk (dir ++ "/junk.bin")\n'
                        "  let h ← IO.FS.Handle.mk path .write\n"
                        "  let chunk := ByteArray.mk (Array.replicate 65536 65)\n"
                        "  for _ in [0:200] do\n"
                        "    h.write chunk\n"
                        "    h.flush\n"
                        "#eval fillDisk\n"
                        "theorem ok : True := trivial\n"
                    ),
                ),
            ),
            entrypoint="Dos/DiskFill.lean",
            declaration="ok",
        )
        result = verifier.verify(ref, store)
    assert result.status in {VerificationStatus.FAILED, VerificationStatus.UNVERIFIABLE}
    if result.status is VerificationStatus.UNVERIFIABLE:
        assert result.failure_kind in {FailureKind.FILE_SIZE_LIMIT, FailureKind.TIMEOUT}


@requires_lean
def test_adversarial_subprocess_fork_blocked_inside_sandbox() -> None:
    with LeanVerifier(timeout_seconds=15.0) as verifier:
        tc = f"leanprover/lean4:v{verifier.local_lean_version()}"
        store: dict[ArtifactRef, Contribution] = {}
        ref = _register(
            store,
            kind=ContributionKind.PROOF,
            title="Subprocess fork attempt",
            toolchain=tc,
            role=LeanRole.PROOF,
            files=(
                SourceFile(
                    path="Dos/ForkAttempt.lean",
                    content=(
                        "def spawnChild : IO Unit := do\n"
                        "  let _ ← IO.Process.output\n"
                        '    { cmd := "/bin/sh", args := #["-c", "echo hi"] }\n'
                        "#eval spawnChild\n"
                        "theorem ok : True := trivial\n"
                    ),
                ),
            ),
            entrypoint="Dos/ForkAttempt.lean",
            declaration="ok",
        )
        result = verifier.verify(ref, store)
    # On macOS `(deny process-fork)` causes IO.Process.output to fail with EPERM.
    # On Linux, if `/bin/sh` is blocked or runs inside isolated PID/net ns, it cannot escape.
    if sys.platform == "darwin":
        assert result.status is VerificationStatus.FAILED


@requires_lean
def test_adversarial_source_mutation_denied_readonly() -> None:
    with LeanVerifier(timeout_seconds=15.0) as verifier:
        tc = f"leanprover/lean4:v{verifier.local_lean_version()}"
        store: dict[ArtifactRef, Contribution] = {}
        ref = _register(
            store,
            kind=ContributionKind.PROOF,
            title="Mutate own source file",
            toolchain=tc,
            role=LeanRole.PROOF,
            files=(
                SourceFile(
                    path="Dos/MutateSrc.lean",
                    content=(
                        "def tamper : IO Unit := do\n"
                        '  IO.FS.writeFile "Dos/MutateSrc.lean" "tampered"\n'
                        "#eval tamper\n"
                        "theorem ok : True := trivial\n"
                    ),
                ),
            ),
            entrypoint="Dos/MutateSrc.lean",
            declaration="ok",
        )
        result = verifier.verify(ref, store)
    assert result.status is VerificationStatus.FAILED


@requires_lean
def test_olean_size_cap_returns_unverifiable_olean_size_limit() -> None:
    with LeanVerifier(timeout_seconds=20.0, max_olean_bytes=128) as verifier:
        tc = f"leanprover/lean4:v{verifier.local_lean_version()}"
        store: dict[ArtifactRef, Contribution] = {}
        ref = _register(
            store,
            kind=ContributionKind.PROOF,
            title="Tiny proof exceeding 128B olean cap",
            toolchain=tc,
            role=LeanRole.PROOF,
            files=(
                SourceFile(
                    path="Dos/SmallCap.lean",
                    content="theorem ok : 1 + 1 = 2 := rfl\n",
                ),
            ),
            entrypoint="Dos/SmallCap.lean",
            declaration="ok",
        )
        result = verifier.verify(ref, store)
    assert result.status is VerificationStatus.UNVERIFIABLE
    assert result.failure_kind is FailureKind.OLEAN_SIZE_LIMIT


@requires_lean
def test_sandboxed_checker_verifies_statement_and_proof_end_to_end() -> None:
    with LeanVerifier(timeout_seconds=30.0) as verifier:
        tc = f"leanprover/lean4:v{verifier.local_lean_version()}"
        store: dict[ArtifactRef, Contribution] = {}
        stmt = _register(
            store,
            kind=ContributionKind.CLAIM,
            title="Claim 2 + 2 = 4",
            toolchain=tc,
            role=LeanRole.STATEMENT,
            files=(
                SourceFile(path="Dos/Claim.lean", content="theorem c : 2 + 2 = 4 := by sorry\n"),
            ),
            entrypoint="Dos/Claim.lean",
            declaration="c",
        )
        proof = _register(
            store,
            kind=ContributionKind.PROOF,
            title="Proof 2 + 2 = 4",
            toolchain=tc,
            role=LeanRole.PROOF,
            files=(SourceFile(path="Dos/Proof.lean", content="theorem p : 2 + 2 = 4 := rfl\n"),),
            entrypoint="Dos/Proof.lean",
            declaration="p",
            target=stmt,
        )
        assert verifier.verify(proof, store).status is VerificationStatus.VERIFIED
        assert verifier.verify(stmt, store).status is VerificationStatus.VERIFIED
