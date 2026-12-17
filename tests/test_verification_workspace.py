"""Unit tests for CompilationWorkspace, SessionStorageLayout, and lifecycle cleanup."""

from __future__ import annotations

import logging
import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from discovery_net.knowledge_graph import SourceFile
from discovery_net.verification.artifacts import (
    LeanModuleLayout,
    copy_regular_file_nofollow,
    file_sha256,
    set_tree_readonly,
    set_tree_writable,
)
from discovery_net.verification.certificates import (
    OleanEntry,
    PipelineCounters,
    VerificationFailure,
)
from discovery_net.verification.workspace import (
    CompilationWorkspace,
    SessionStorageLayout,
    compilation_workspace,
)


def _open_fd_count() -> int:
    fd_dir = Path("/dev/fd")
    if fd_dir.is_dir():
        return len(list(fd_dir.iterdir()))
    return 0


def test_workspace_derived_paths_and_containment(tmp_path: Path) -> None:
    """Derived paths must follow the single layout and keep inputs outside writable work."""
    workspace = CompilationWorkspace(root=tmp_path / "ws")
    assert workspace.sources == workspace.root / "ro_src"
    assert workspace.dependencies == workspace.root / "ro_deps"
    assert workspace.work == workspace.root / "work"
    assert workspace.output == workspace.work / "out"
    assert workspace.home == workspace.work / "home"
    assert workspace.temporary == workspace.work / "tmp"

    for writable in (workspace.output, workspace.home, workspace.temporary):
        assert writable.is_relative_to(workspace.work)
    assert not workspace.sources.is_relative_to(workspace.work)
    assert not workspace.dependencies.is_relative_to(workspace.work)

    layout = LeanModuleLayout.from_source_path("Alpha/Beta.lean")
    assert workspace.source_file(layout) == workspace.sources / "Alpha" / "Beta.lean"
    assert workspace.output_olean(layout) == workspace.output / "Alpha" / "Beta.olean"


def test_session_storage_layout_and_trusted_slots_stay_distinct(tmp_path: Path) -> None:
    """Trusted session storage slots must separate compiled, sealed, and checker paths."""
    storage = SessionStorageLayout(root=tmp_path / "session")
    storage.prepare()
    assert storage.trusted_oleans_dir.is_dir()

    slot_a = storage.slot_for(0, "artifact-ref-aaaa1111")
    slot_b = storage.slot_for(1, "artifact-ref-bbbb2222")
    assert slot_a.root != slot_b.root
    assert slot_a.checker_work_dir != slot_b.checker_work_dir
    assert slot_a.compiled_dir == slot_a.root / "compiled"
    assert slot_a.sealed_dir == slot_a.root / "sealed"
    assert slot_a.checker_home == slot_a.checker_work_dir / "checker_home"
    assert slot_a.checker_temporary == slot_a.checker_work_dir / "checker_tmp"
    assert slot_a.checker_request_path == slot_a.checker_work_dir / "checker_request.json"
    assert slot_a.checker_response_path == slot_a.checker_work_dir / "checker_response.json"
    assert slot_a.verified_deps_dir == slot_a.checker_work_dir / "verified_deps_for_seal"

    layout = LeanModuleLayout.from_source_path("Pkg/Stmt.lean")
    assert slot_a.sealed_olean_path(layout) == slot_a.sealed_dir / "Pkg" / "Stmt.olean"
    slot_a.prepare()
    slot_a.prepare_checker_dirs()
    assert slot_a.root.is_dir()
    assert slot_a.checker_home.is_dir()
    assert slot_a.checker_temporary.is_dir()


def test_concurrent_workspaces_remain_isolated(tmp_path: Path) -> None:
    """Two active compilation workspaces must have independent roots, sources, and outputs."""
    src_a = (SourceFile(path="A.lean", content="def a := 1\n"),)
    src_b = (SourceFile(path="B.lean", content="def b := 2\n"),)
    counters = PipelineCounters()

    with (
        compilation_workspace(src_a, (), parent_dir=tmp_path, counters=counters) as ws_a,
        compilation_workspace(src_b, (), parent_dir=tmp_path, counters=counters) as ws_b,
    ):
        assert ws_a.root != ws_b.root
        assert (ws_a.sources / "A.lean").is_file()
        assert not (ws_a.sources / "B.lean").exists()
        assert (ws_b.sources / "B.lean").is_file()
        assert not (ws_b.sources / "A.lean").exists()
        (ws_a.output / "marker.txt").write_text("a", encoding="utf-8")
        assert not (ws_b.output / "marker.txt").exists()
        root_a, root_b = ws_a.root, ws_b.root

    assert counters.workspace_allocations == 2
    assert not root_a.exists()
    assert not root_b.exists()


def test_workspace_cleans_up_on_success_and_keeps_trusted_output(tmp_path: Path) -> None:
    """Workspace teardown must remove temporary roots while keeping copied trusted outputs."""
    storage = SessionStorageLayout(root=tmp_path / "session")
    storage.prepare()
    slot = storage.slot_for(0, "ref-1")
    slot.prepare()
    layout = LeanModuleLayout.from_source_path("Pkg/Mod.lean")
    src = (SourceFile(path="Pkg/Mod.lean", content="def x := 1\n"),)

    with compilation_workspace(src, (), parent_dir=tmp_path) as workspace:
        ws_root = workspace.root
        untrusted_out = workspace.output_olean(layout)
        untrusted_out.parent.mkdir(parents=True, exist_ok=True)
        untrusted_out.write_bytes(b"compiled-olean-bytes")
        trusted_dst = layout.olean_path(slot.compiled_dir)
        trusted_dst.parent.mkdir(parents=True, exist_ok=True)
        size_bytes, digest = copy_regular_file_nofollow(
            untrusted_out,
            trusted_dst,
            root_dir=workspace.output,
            rel_path=layout.rel_path,
        )

    assert not ws_root.exists()
    assert trusted_dst.is_file()
    assert trusted_dst.read_bytes() == b"compiled-olean-bytes"
    assert size_bytes == len(b"compiled-olean-bytes")
    assert digest == file_sha256(trusted_dst)


def test_workspace_cleans_up_after_compilation_exception_and_restores_permissions(
    tmp_path: Path,
) -> None:
    """An exception inside the workspace must still restore read-only inputs and remove root."""
    src = (SourceFile(path="Pkg/Main.lean", content="theorem t : True := trivial\n"),)
    captured_root: list[Path] = []

    with (
        pytest.raises(RuntimeError, match="compile boom"),
        compilation_workspace(src, (), parent_dir=tmp_path) as workspace,
    ):
        captured_root.append(workspace.root)
        staged = workspace.sources / "Pkg" / "Main.lean"
        assert not os.access(staged, os.W_OK)
        raise RuntimeError("compile boom")

    assert len(captured_root) == 1
    assert not captured_root[0].exists()


def test_workspace_cleans_up_on_partial_initialization_failure(tmp_path: Path) -> None:
    """Failures during staging before yielding must still remove the partially built root."""
    parent = tmp_path / "ws_parent"
    parent.mkdir()
    missing_dep = OleanEntry(
        module="Dep.Missing",
        path=tmp_path / "does_not_exist.olean",
        sha256="0" * 64,
    )
    src = (SourceFile(path="Main.lean", content="def x := 1\n"),)

    with (
        pytest.raises(FileNotFoundError),
        compilation_workspace(src, (missing_dep,), parent_dir=parent),
    ):
        pytest.fail("workspace should not yield when dependency staging fails")

    assert list(parent.iterdir()) == []


def test_workspace_cleanup_failure_logs_and_propagates_on_normal_exit(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Cleanup failure on normal exit must log a warning and propagate the OSError."""
    src = (SourceFile(path="Main.lean", content="def x := 1\n"),)
    created_roots: list[Path] = []
    with (
        caplog.at_level(logging.WARNING, logger="discovery_net.verification.workspace"),
        patch(
            "discovery_net.verification.workspace.shutil.rmtree", side_effect=OSError("disk busy")
        ),
        pytest.raises(OSError, match="disk busy"),
        compilation_workspace(src, (), parent_dir=tmp_path) as workspace,
    ):
        created_roots.append(workspace.root)

    assert any("disk busy" in record.message for record in caplog.records)
    set_tree_writable(created_roots[0])


def test_workspace_cleanup_failure_preserves_primary_exception(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Cleanup failure during unwinding must preserve the primary exception and attach a note."""
    src = (SourceFile(path="Main.lean", content="def x := 1\n"),)
    created_roots: list[Path] = []
    with (
        caplog.at_level(logging.WARNING, logger="discovery_net.verification.workspace"),
        patch(
            "discovery_net.verification.workspace.shutil.rmtree",
            side_effect=OSError("cleanup failed too"),
        ),
        pytest.raises(RuntimeError, match="primary failure") as exc_info,
        compilation_workspace(src, (), parent_dir=tmp_path) as workspace,
    ):
        created_roots.append(workspace.root)
        raise RuntimeError("primary failure")

    assert any("cleanup failed too" in note for note in getattr(exc_info.value, "__notes__", ()))
    assert any("cleanup failed too" in record.message for record in caplog.records)
    set_tree_writable(created_roots[0])


def test_permission_helpers_do_not_follow_untrusted_symlinks(tmp_path: Path) -> None:
    """Marking or restoring workspace permissions must never mutate external symlink targets."""
    external = tmp_path / "external_secret.txt"
    external.write_text("outside", encoding="utf-8")
    os.chmod(external, 0o600)

    tree = tmp_path / "tree"
    tree.mkdir()
    regular = tree / "file.lean"
    regular.write_text("def x := 1\n", encoding="utf-8")
    link = tree / "escape_link"
    link.symlink_to(external)

    set_tree_readonly(tree)
    assert stat.S_IMODE(external.stat().st_mode) == 0o600
    assert stat.S_IMODE(regular.stat().st_mode) == 0o444

    os.chmod(external, 0o400)
    set_tree_writable(tree)
    assert stat.S_IMODE(external.stat().st_mode) == 0o400
    assert stat.S_IMODE(regular.stat().st_mode) == 0o644


def test_copy_regular_file_nofollow_rejects_symlinks_and_avoids_fd_leaks(tmp_path: Path) -> None:
    """`copy_regular_file_nofollow` must reject symlinks/escapes without leaking descriptors."""
    out_dir = tmp_path / "out"
    trusted_dir = tmp_path / "trusted"
    out_dir.mkdir()
    trusted_dir.mkdir()

    outside = tmp_path / "outside.olean"
    outside.write_bytes(b"secret")
    link = out_dir / "Sneaky.olean"
    link.symlink_to(outside)

    good = out_dir / "Good.olean"
    good.write_bytes(b"good-olean")

    before = _open_fd_count()
    with pytest.raises(VerificationFailure, match="regular olean"):
        copy_regular_file_nofollow(
            link, trusted_dir / "Sneaky.olean", root_dir=out_dir, rel_path="Sneaky.lean"
        )
    with pytest.raises(VerificationFailure, match="escaped output directory"):
        copy_regular_file_nofollow(
            outside, trusted_dir / "Outside.olean", root_dir=out_dir, rel_path="Outside.lean"
        )
    size, digest = copy_regular_file_nofollow(
        good, trusted_dir / "Good.olean", root_dir=out_dir, rel_path="Good.lean"
    )
    after = _open_fd_count()

    assert size == len(b"good-olean")
    assert digest == file_sha256(good)
    assert after == before
