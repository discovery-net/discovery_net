"""Unit tests for ExecutionPlan, sandbox invariants, and LeanModuleLayout conventions."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from discovery_net.knowledge_graph import ArtifactRef, LeanRole
from discovery_net.knowledge_graph.models import MAX_LEAN_FILENAME_BYTES
from discovery_net.verification._mathlib import EMPTY_MATHLIB, MathlibInstallation
from discovery_net.verification.artifacts import (
    OLEAN_SIDECAR_SUFFIXES,
    LeanModuleLayout,
    file_sha256,
    materialize_oleans,
    validate_artifact_integrity,
)
from discovery_net.verification.certificates import (
    DEFAULT_COMPILER_FLAGS,
    ArtifactIntegrityError,
    CompiledBundle,
    EvidenceIdentity,
    ExpectedBundleManifest,
    FailureKind,
    OleanEntry,
    OleanSidecar,
    PipelineCounters,
    ResourcePolicy,
    UnverifiableError,
    VerificationFailure,
)
from discovery_net.verification.execution import ExecutionPlan, run_planned_process
from discovery_net.verification.process_limits import (
    ProcessRunRequest,
    resolve_call_timeout,
    run_lean_process,
)
from discovery_net.verification.sandbox import (
    SandboxPaths,
    macos_seatbelt_profile,
    wrap_with_os_sandbox,
)
from discovery_net.verification.toolchain import CheckerRuntime, ToolchainPaths
from discovery_net.verification.workspace import CheckerWorkspace, CompilationWorkspace


def _fake_toolchain(
    tmp_path: Path,
    *,
    with_mathlib: bool = False,
) -> tuple[ToolchainPaths, CheckerRuntime]:
    sysroot = tmp_path / "sysroot"
    libdir = sysroot / "lib" / "lean"
    checker_dir = tmp_path / "checker"
    mathlib_dirs = (
        (tmp_path / "mathlib" / "lib", tmp_path / "batteries" / "lib") if with_mathlib else ()
    )
    mathlib = (
        MathlibInstallation(
            libraries=mathlib_dirs,
            reserved_roots=frozenset({"mathlib", "batteries"}),
            fingerprint="mathlib-fp-v1",
        )
        if with_mathlib
        else EMPTY_MATHLIB
    )
    toolchain = ToolchainPaths(
        version="4.36.0",
        sysroot=sysroot,
        libdir=libdir,
        lean_exe=str(sysroot / "bin" / "lean"),
        mathlib=mathlib,
    )
    runtime = CheckerRuntime(
        checker_dir=checker_dir,
        checker_runner=checker_dir / "RunChecker.lean",
        checker_executable=checker_dir / "discovery_verify_checker",
        checker_digest="checker-digest-v1",
    )
    return toolchain, runtime


def test_compiler_execution_plan_search_order_and_read_import_separation(tmp_path: Path) -> None:
    """Compiler plan must preserve search precedence and keep readable sources non-importable."""
    workspace = CompilationWorkspace(root=tmp_path / "ws")
    toolchain, _runtime = _fake_toolchain(tmp_path, with_mathlib=True)
    policy = ResourcePolicy(timeout_seconds=45.0, total_timeout_seconds=180.0)

    plan = ExecutionPlan.for_compilation(
        workspace=workspace,
        toolchain=toolchain,
        policy=policy,
        timeout_override=12.0,
    )
    assert plan.cwd == workspace.work
    assert plan.search_paths == (
        toolchain.libdir,
        *toolchain.library_paths,
        workspace.dependencies,
        workspace.output,
    )
    # Readable source directory must NOT be added to LEAN_PATH.
    assert workspace.sources not in plan.search_paths
    assert plan.sandbox is not None
    assert plan.sandbox.writable_dir == workspace.work
    assert plan.sandbox.ro_deps_dir == workspace.dependencies
    assert workspace.sources in plan.sandbox.extra_ro_paths
    assert plan.sandbox.library_paths == tuple(p.resolve() for p in toolchain.library_paths)
    assert plan.home == workspace.home
    assert plan.temporary == workspace.temporary
    assert plan.mathlib_configured is True
    assert plan.failure_is_unverifiable is False
    assert plan.effective_timeout_seconds == 12.0

    env = plan.build_env()
    assert env["LEAN_PATH"] == os.pathsep.join(map(str, plan.search_paths))
    assert env["HOME"] == str(workspace.home)
    assert env["TMPDIR"] == str(workspace.temporary)
    assert "LD_LIBRARY_PATH" not in env
    assert "DYLD_LIBRARY_PATH" not in env


def test_checker_execution_plan_is_distinct_from_compiler_plan(tmp_path: Path) -> None:
    """Checker plan must use trusted search order, shared libs, scoped HOME/TMPDIR, no sandbox."""
    checker_ws = CheckerWorkspace(root=tmp_path / "checker_run")
    toolchain, runtime = _fake_toolchain(tmp_path, with_mathlib=False)
    policy = ResourcePolicy(timeout_seconds=30.0)

    plan = ExecutionPlan.for_checker(
        checker_ws=checker_ws,
        toolchain=toolchain,
        runtime=runtime,
        policy=policy,
    )
    assert plan.cwd == runtime.checker_dir
    assert plan.search_paths == (toolchain.libdir, runtime.checker_dir)
    assert plan.home == checker_ws.home
    assert plan.temporary == checker_ws.temporary
    assert plan.shared_lib_dir == toolchain.libdir
    assert plan.sandbox is None
    assert plan.mathlib_configured is False
    assert plan.failure_is_unverifiable is True
    assert plan.effective_timeout_seconds == 30.0
    assert checker_ws.root in plan.redact_paths
    assert runtime.checker_dir in plan.redact_paths

    env = plan.build_env()
    assert env["HOME"] == str(checker_ws.home)
    assert env["TMPDIR"] == str(checker_ws.temporary)
    assert env["LD_LIBRARY_PATH"] == str(toolchain.libdir)
    assert env["DYLD_LIBRARY_PATH"] == str(toolchain.libdir)


def test_sandbox_probe_plan_mirrors_compilation_isolation(tmp_path: Path) -> None:
    """Sandbox probe must exercise the same writable/read-only mounts as compilation."""
    workspace = CompilationWorkspace(root=tmp_path / "probe_ws")
    toolchain, _runtime = _fake_toolchain(tmp_path)
    policy = ResourcePolicy(timeout_seconds=60.0)

    plan = ExecutionPlan.for_sandbox_probe(
        workspace=workspace,
        sysroot=toolchain.sysroot,
        libdir=toolchain.libdir,
        policy=policy,
    )
    assert plan.cwd == workspace.work
    assert plan.search_paths == (toolchain.libdir,)
    assert plan.sandbox is not None
    assert plan.sandbox.writable_dir == workspace.work
    assert plan.sandbox.ro_deps_dir == workspace.dependencies
    assert plan.sandbox.extra_ro_paths == (workspace.sources,)
    assert plan.sandbox.sysroot == toolchain.sysroot.resolve()
    assert plan.failure_is_unverifiable is True
    assert plan.effective_timeout_seconds == 15.0


def test_sandbox_wrappers_keep_sources_and_deps_readonly(tmp_path: Path) -> None:
    """Darwin Seatbelt and Linux bwrap must grant write access strictly to `workspace.work`."""
    workspace = CompilationWorkspace(root=tmp_path / "ws")
    toolchain, _runtime = _fake_toolchain(tmp_path, with_mathlib=True)
    paths = SandboxPaths(
        writable_dir=workspace.work,
        ro_deps_dir=workspace.dependencies,
        sysroot=toolchain.sysroot,
        library_paths=toolchain.library_paths,
        extra_ro_paths=(workspace.sources,),
    )

    profile = macos_seatbelt_profile(paths)
    assert f'(allow file-write* (subpath "{workspace.work}") (literal "/dev/null"))' in profile
    assert f'(subpath "{workspace.sources}")' in profile
    assert f'(subpath "{workspace.dependencies}")' in profile

    # Control characters in paths must be rejected instead of breaking Seatbelt syntax.
    bad_paths = SandboxPaths(
        writable_dir=tmp_path / "bad\nws",
        ro_deps_dir=workspace.dependencies,
        sysroot=toolchain.sysroot,
    )
    with pytest.raises(ValueError, match="control character"):
        macos_seatbelt_profile(bad_paths)

    bwrap_cmd = wrap_with_os_sandbox(
        ("lean", "--version"),
        paths=paths,
        platform="linux",
        which=lambda name: "/usr/bin/bwrap" if name == "bwrap" else None,
    )
    rw_binds = [bwrap_cmd[i + 1] for i, token in enumerate(bwrap_cmd) if token == "--bind"]
    ro_binds = [bwrap_cmd[i + 1] for i, token in enumerate(bwrap_cmd) if token == "--ro-bind"]
    assert rw_binds == [str(workspace.work)]
    assert str(workspace.sources) in ro_binds
    assert str(workspace.dependencies) in ro_binds
    assert str(toolchain.sysroot.resolve()) in ro_binds
    for lib in paths.library_paths:
        assert str(lib) in ro_binds


def test_sandbox_wrapper_fails_closed_when_unavailable(tmp_path: Path) -> None:
    """Missing OS sandbox must raise SANDBOX_UNAVAILABLE unless allow_unsandboxed=True."""
    workspace = CompilationWorkspace(root=tmp_path / "ws")
    toolchain, _runtime = _fake_toolchain(tmp_path)
    paths = SandboxPaths(
        writable_dir=workspace.work,
        ro_deps_dir=workspace.dependencies,
        sysroot=toolchain.sysroot,
    )
    with pytest.raises(UnverifiableError) as exc_info:
        wrap_with_os_sandbox(
            ("lean", "--version"),
            paths=paths,
            allow_unsandboxed=False,
            platform="linux",
            which=lambda _name: None,
        )
    assert exc_info.value.failure_kind is FailureKind.SANDBOX_UNAVAILABLE
    assert wrap_with_os_sandbox(
        ("lean", "--version"),
        paths=paths,
        allow_unsandboxed=True,
        platform="linux",
        which=lambda _name: None,
    ) == ("lean", "--version")


def test_timeout_override_preserves_overall_deadline(tmp_path: Path) -> None:
    """Per-attempt timeout must clamp to overall deadline and report BUDGET_EXHAUSTED."""
    timeout, clamped = resolve_call_timeout(
        timeout_seconds=30.0, deadline=110.0, label="test", clock=lambda: 100.0
    )
    assert (timeout, clamped) == (10.0, True)

    timeout2, clamped2 = resolve_call_timeout(
        timeout_seconds=5.0, deadline=150.0, label="test", clock=lambda: 100.0
    )
    assert (timeout2, clamped2) == (5.0, False)

    req = ProcessRunRequest(
        args=(sys.executable, "-c", "import time; time.sleep(5)"),
        cwd=tmp_path,
        env={},
        label="deadline test",
        timeout_seconds=10.0,
        deadline=100.05,
        failure_is_unverifiable=False,
    )
    with pytest.raises(UnverifiableError) as budget_exc:
        run_lean_process(req, clock=lambda: 100.0)
    assert budget_exc.value.failure_kind is FailureKind.BUDGET_EXHAUSTED


def test_planned_process_redacts_workspace_paths_in_diagnostics(tmp_path: Path) -> None:
    """Compiler failure diagnostics must redact temporary workspace paths."""
    workspace = CompilationWorkspace(root=tmp_path / "secret_ws")
    workspace.initialize()
    toolchain, _runtime = _fake_toolchain(tmp_path)
    policy = ResourcePolicy(timeout_seconds=10.0, allow_unsandboxed=True)
    plan = ExecutionPlan.for_compilation(workspace=workspace, toolchain=toolchain, policy=policy)
    script = f"import sys; sys.stderr.write('boom at {workspace.sources}/Bad.lean'); sys.exit(1)"
    with (
        patch(
            "discovery_net.verification.execution.wrap_with_os_sandbox",
            side_effect=lambda a, **_: a,
        ),
        pytest.raises(VerificationFailure) as exc_info,
    ):
        run_planned_process((sys.executable, "-c", script), plan, label="redaction test")
    assert str(workspace.root) not in str(exc_info.value)
    assert "<sandbox>" in str(exc_info.value)


def test_lean_module_layout_conventions_max_length_and_invalid_paths(tmp_path: Path) -> None:
    """`LeanModuleLayout` must handle nested modules, companions, max lengths, and invalid paths."""
    nested = LeanModuleLayout.from_source_path("Alpha/Beta/Gamma.lean")
    assert nested.module_name == "Alpha.Beta.Gamma"
    assert nested.root_segment == "Alpha"
    assert LeanModuleLayout.from_module_name("Alpha.Beta.Gamma") == nested
    assert nested.olean_path(tmp_path) == tmp_path.resolve() / "Alpha" / "Beta" / "Gamma.olean"
    assert nested.companion_paths(tmp_path) == (
        (".server", tmp_path.resolve() / "Alpha" / "Beta" / "Gamma.olean.server"),
        (".private", tmp_path.resolve() / "Alpha" / "Beta" / "Gamma.olean.private"),
    )

    # Maximum supported filename length (232 bytes for `.lean`; companions stay <= 241 bytes).
    max_stem = "A" * (MAX_LEAN_FILENAME_BYTES - len(".lean"))
    max_layout = LeanModuleLayout.from_source_path(f"Pkg/{max_stem}.lean")
    assert len(max_layout.source_rel_path.name.encode("utf-8")) == MAX_LEAN_FILENAME_BYTES
    for _suffix, comp_path in max_layout.companion_paths(tmp_path):
        assert len(comp_path.name.encode("utf-8")) <= 255

    with pytest.raises(ValueError, match="must not exceed"):
        LeanModuleLayout.from_source_path(f"Pkg/{max_stem}B.lean")

    for bad_path in (
        "../Escape.lean",
        "/Abs.lean",
        "Foo\\Bar.lean",
        "Plain.txt",
        "Lean/Shadow.lean",
        "DiscoveryVerify/Hijack.lean",
    ):
        with pytest.raises(ValueError):
            LeanModuleLayout.from_source_path(bad_path)

    with pytest.raises(ValueError, match="unsupported Lean module companion suffix"):
        nested.companion_path(tmp_path, ".bogus")


def _write_entry(
    root: Path,
    module: str,
    *,
    body: bytes = b"olean-payload",
    with_companions: bool = False,
) -> OleanEntry:
    layout = LeanModuleLayout.from_module_name(module)
    olean_path = layout.olean_path(root)
    olean_path.parent.mkdir(parents=True, exist_ok=True)
    olean_path.write_bytes(body)
    sidecars: list[OleanSidecar] = []
    if with_companions:
        for suffix in OLEAN_SIDECAR_SUFFIXES:
            comp_path = layout.companion_path(root, suffix)
            comp_bytes = f"sidecar-{suffix}".encode()
            comp_path.write_bytes(comp_bytes)
            sidecars.append(
                OleanSidecar(
                    suffix=suffix,
                    path=comp_path,
                    sha256=file_sha256(comp_path),
                    size_bytes=len(comp_bytes),
                )
            )
    return OleanEntry(
        module=module,
        path=olean_path,
        sha256=file_sha256(olean_path),
        sidecars=tuple(sidecars),
        size_bytes=len(body),
    )


def _manifest_for(
    self_entries: tuple[OleanEntry, ...],
    *,
    dep_entries: tuple[OleanEntry, ...] = (),
    build_digest: str = "build-digest-1",
    checker_digest: str = "checker-v1",
    role: LeanRole = LeanRole.PROOF,
    entrypoint_module: str | None = None,
) -> ExpectedBundleManifest:
    identity = EvidenceIdentity(
        artifact_digest="artifact-digest-1",
        toolchain_digest="toolchain-digest-1",
        mathlib_digest=None,
        checker_digest=checker_digest,
        compiler_flags=DEFAULT_COMPILER_FLAGS,
        dependency_digests=tuple(entry.sha256 for entry in dep_entries),
    )
    ep = entrypoint_module or self_entries[-1].module
    return ExpectedBundleManifest(
        artifact_ref=ArtifactRef("a" * 64),
        identity=identity,
        build_digest=build_digest,
        role=role,
        declaration="p",
        target_ref=None,
        target_identity_digest=None,
        target_declaration=None,
        expected_dep_entries=tuple((entry.module, entry.sha256) for entry in dep_entries),
        expected_self_modules=frozenset(entry.module for entry in self_entries),
        entrypoint_module=ep,
        transitive_assumptions=(),
        assumption_decl_names=frozenset(),
    )


def test_validate_artifact_integrity_accepts_plain_and_module_system(tmp_path: Path) -> None:
    """Integrity validation must accept valid plain, module-system, and sealed bundles."""
    plain = _write_entry(tmp_path / "plain", "Pkg.Plain", with_companions=False)
    modsys = _write_entry(tmp_path / "modsys", "Pkg.Sub.ModSys", with_companions=True)
    sealed = _write_entry(tmp_path / "sealed", "Pkg.Plain", body=b"sealed-olean")
    counters = PipelineCounters()

    plain_manifest = _manifest_for((plain,), role=LeanRole.STATEMENT)
    checked_plain = validate_artifact_integrity(
        CompiledBundle(
            build_digest=plain_manifest.build_digest,
            dep_oleans=(),
            self_oleans=(plain,),
            sealed_entrypoint=sealed,
            sealed_checker_digest="checker-v1",
        ),
        plain_manifest,
        require_sealed=True,
        counters=counters,
    )
    assert checked_plain.self_oleans == (plain,)
    assert checked_plain.sealed_entrypoint == sealed

    modsys_manifest = _manifest_for((modsys,), dep_entries=(plain,))
    checked_modsys = validate_artifact_integrity(
        CompiledBundle(
            build_digest=modsys_manifest.build_digest,
            dep_oleans=(plain,),
            self_oleans=(modsys,),
        ),
        modsys_manifest,
        counters=counters,
    )
    assert checked_modsys.self_oleans == (modsys,)
    assert counters.integrity_checks == 2


def test_validate_artifact_integrity_rejects_tampered_unlisted_and_mismatched_bundles(
    tmp_path: Path,
) -> None:
    """Corrupt, missing, zero-size, unlisted companions, or manifest mismatches must fail closed."""
    plain = _write_entry(tmp_path / "plain", "Pkg.Plain", with_companions=False)
    modsys = _write_entry(tmp_path / "modsys", "Pkg.Sub.ModSys", with_companions=True)
    modsys_manifest = _manifest_for((modsys,))
    plain_manifest = _manifest_for((plain,))

    # 1. Tampered companion digest
    server_path = modsys.sidecars[0].path
    server_path.write_bytes(b"tampered")
    with pytest.raises(ArtifactIntegrityError, match=r"\.server"):
        validate_artifact_integrity(
            CompiledBundle(
                build_digest=modsys_manifest.build_digest, dep_oleans=(), self_oleans=(modsys,)
            ),
            modsys_manifest,
        )

    # 2. Missing companion file
    server_path.unlink()
    with pytest.raises(ArtifactIntegrityError, match=r"\.server"):
        validate_artifact_integrity(
            CompiledBundle(
                build_digest=modsys_manifest.build_digest, dep_oleans=(), self_oleans=(modsys,)
            ),
            modsys_manifest,
        )

    # 3. Non-adjacent companion file
    stray = tmp_path / "stray.olean.server"
    stray.write_bytes(b"sidecar-.server")
    bad_sidecar = OleanSidecar(".server", stray, file_sha256(stray), stray.stat().st_size)
    bad_entry = OleanEntry(plain.module, plain.path, plain.sha256, (bad_sidecar,), plain.size_bytes)
    with pytest.raises(ArtifactIntegrityError, match="not adjacent"):
        validate_artifact_integrity(
            CompiledBundle(
                build_digest=plain_manifest.build_digest, dep_oleans=(), self_oleans=(bad_entry,)
            ),
            plain_manifest,
        )

    # 4. Unlisted companion present on disk next to an entry claiming no sidecars
    unlisted_companion = LeanModuleLayout.from_module_name(plain.module).companion_path(
        tmp_path / "plain", ".server"
    )
    unlisted_companion.write_bytes(b"rogue-server-sidecar")
    with pytest.raises(ArtifactIntegrityError, match="unlisted"):
        validate_artifact_integrity(
            CompiledBundle(
                build_digest=plain_manifest.build_digest, dep_oleans=(), self_oleans=(plain,)
            ),
            plain_manifest,
        )
    unlisted_companion.unlink()

    # 5. Zero-byte declared size must not bypass size validation
    zero_size_entry = OleanEntry(plain.module, plain.path, plain.sha256, (), size_bytes=0)
    with pytest.raises(ArtifactIntegrityError, match="invalid expected size"):
        validate_artifact_integrity(
            CompiledBundle(
                build_digest=plain_manifest.build_digest,
                dep_oleans=(),
                self_oleans=(zero_size_entry,),
            ),
            plain_manifest,
        )

    # 6. Mismatched module name vs path
    mismatched = OleanEntry("Pkg.OtherName", plain.path, plain.sha256, (), plain.size_bytes)
    mismatched_manifest = _manifest_for((mismatched,))
    with pytest.raises(ArtifactIntegrityError, match="does not match"):
        validate_artifact_integrity(
            CompiledBundle(
                build_digest=mismatched_manifest.build_digest,
                dep_oleans=(),
                self_oleans=(mismatched,),
            ),
            mismatched_manifest,
        )

    # 7. Wrong build_digest
    with pytest.raises(ArtifactIntegrityError, match="build digest"):
        validate_artifact_integrity(
            CompiledBundle(build_digest="wrong-digest", dep_oleans=(), self_oleans=(plain,)),
            plain_manifest,
        )

    # 8. Missing/extra self modules vs manifest
    extra_manifest = _manifest_for((plain, _write_entry(tmp_path / "extra", "Pkg.Extra")))
    with pytest.raises(ArtifactIntegrityError, match="self modules do not match"):
        validate_artifact_integrity(
            CompiledBundle(
                build_digest=extra_manifest.build_digest, dep_oleans=(), self_oleans=(plain,)
            ),
            extra_manifest,
        )

    # 9. Wrong upstream (module, sha256)
    other_dep = _write_entry(tmp_path / "other_dep", "Pkg.Dep", body=b"dep-v1")
    wrong_dep_manifest = _manifest_for((plain,), dep_entries=(other_dep,))
    tampered_dep = _write_entry(tmp_path / "tampered_dep", "Pkg.Dep", body=b"dep-v2")
    with pytest.raises(ArtifactIntegrityError, match="dependency modules"):
        validate_artifact_integrity(
            CompiledBundle(
                build_digest=wrong_dep_manifest.build_digest,
                dep_oleans=(tampered_dep,),
                self_oleans=(plain,),
            ),
            wrong_dep_manifest,
        )

    # 10. Sealed entrypoint produced by an older checker digest must be rejected
    sealed = _write_entry(tmp_path / "sealed2", "Pkg.Plain", body=b"sealed-v1")
    v2_manifest = _manifest_for((plain,), role=LeanRole.STATEMENT, checker_digest="checker-v2")
    with pytest.raises(ArtifactIntegrityError, match="different checker"):
        validate_artifact_integrity(
            CompiledBundle(
                build_digest=v2_manifest.build_digest,
                dep_oleans=(),
                self_oleans=(plain,),
                sealed_entrypoint=sealed,
                sealed_checker_digest="checker-v1",
            ),
            v2_manifest,
            require_sealed=True,
        )


def test_cold_and_warm_materialization_produce_equivalent_layouts(tmp_path: Path) -> None:
    """Materializing fresh compiled entries and restored entries must yield identical trees."""
    fresh_root = tmp_path / "fresh"
    entry = _write_entry(fresh_root, "Geo.Lines.Proof", body=b"abc123", with_companions=True)

    cold_target = tmp_path / "cold_deps"
    materialize_oleans(cold_target, (entry,))

    # Reconstruct an entry as a warm cache restoration would and materialize again.
    layout = LeanModuleLayout.from_module_name(entry.module)
    restored_olean = layout.olean_path(cold_target)
    restored_entry = OleanEntry(
        module=entry.module,
        path=restored_olean,
        sha256=file_sha256(restored_olean),
        sidecars=tuple(
            OleanSidecar(
                suffix=suffix,
                path=layout.companion_path(cold_target, suffix),
                sha256=file_sha256(layout.companion_path(cold_target, suffix)),
                size_bytes=layout.companion_path(cold_target, suffix).stat().st_size,
            )
            for suffix in OLEAN_SIDECAR_SUFFIXES
        ),
        size_bytes=restored_olean.stat().st_size,
    )
    warm_target = tmp_path / "warm_deps"
    materialize_oleans(warm_target, (restored_entry,))

    def _tree_digests(root: Path) -> dict[str, str]:
        return {
            str(path.relative_to(root)): file_sha256(path)
            for path in sorted(root.rglob("*"))
            if path.is_file()
        }

    assert _tree_digests(cold_target) == _tree_digests(warm_target)
