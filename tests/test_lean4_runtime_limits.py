"""Regression tests for V01 (CI shell), V02 (typed kernel limits), and V08 (bounded runtime)."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    LeanSpec,
    SourceFile,
)
from discovery_net.verification import FailureKind, LeanVerifier, VerificationStatus
from discovery_net.verification.certificates import UnverifiableError, VerificationFailure
from discovery_net.verification.checker import parse_checker_response_text
from discovery_net.verification.compiler import copy_regular_file_nofollow
from discovery_net.verification.process_limits import (
    ProcessRunRequest,
    redact_diagnostic,
    resolve_default_cgroup_root,
    run_lean_process,
    verify_linux_cgroup_root,
)
from discovery_net.verification.sandbox import SandboxPaths, wrap_with_os_sandbox

_REPO_ROOT = Path(__file__).resolve().parents[1]
_TOOLCHAIN = "leanprover/lean4:v4.36.0"


def _contribution(
    *,
    kind: ContributionKind,
    title: str,
    lean: LeanSpec,
    files: tuple[SourceFile, ...],
) -> Contribution:
    return Contribution(
        kind=kind,
        title=title,
        body="regression test artifact",
        created_at=datetime(2026, 12, 16, 12, 0, tzinfo=UTC),
        files=files,
        lean=lean,
    )


def _extract_ci_shell_blocks(workflow_text: str) -> list[str]:
    blocks: list[str] = []
    lines = workflow_text.splitlines()
    idx = 0
    while idx < len(lines):
        match = re.match(r"^(\s+)run:\s*([|>][-+]?)\s*$", lines[idx])
        if match is None:
            idx += 1
            continue
        base_indent = len(match.group(1))
        idx += 1
        body: list[str] = []
        while idx < len(lines):
            line = lines[idx]
            if line.strip() and (len(line) - len(line.lstrip(" "))) <= base_indent:
                break
            body.append(line)
            idx += 1
        non_empty = [line for line in body if line.strip()]
        if not non_empty:
            continue
        strip_n = min(len(line) - len(line.lstrip(" ")) for line in non_empty)
        blocks.append("\n".join(line[strip_n:] if len(line) >= strip_n else "" for line in body))
    return blocks


def test_v01_ci_workflow_and_linux_sandbox_script_pass_bash_syntax() -> None:
    """V01: Linux setup script and every YAML shell block must parse cleanly under `bash -n`."""
    script = _REPO_ROOT / "scripts" / "ci" / "setup_linux_lean_sandbox.sh"
    assert script.is_file()
    script_check = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
    assert script_check.returncode == 0, script_check.stderr

    workflow = _REPO_ROOT / ".github" / "workflows" / "ci.yml"
    blocks = _extract_ci_shell_blocks(workflow.read_text(encoding="utf-8"))
    assert blocks
    for block in blocks:
        # Substitute GitHub Actions expressions with benign shell tokens before syntax parsing.
        sanitized = re.sub(r"\$\{\{[^}]*\}\}", "GHA_EXPR", block)
        result = subprocess.run(
            ["bash", "-n"],
            input=sanitized,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, f"bash -n failed:\n{result.stderr}\n---\n{sanitized}"


def test_v02_checker_distinguishes_heartbeat_exhaustion_from_rejection() -> None:
    """V02: Three valid Lean proofs fail closed as HEARTBEAT_LIMIT at 1 hb and pass at 200M."""
    proof_cases = (
        ("lemmaOne", "theorem lemmaOne : True := trivial\n", "LemmaOne.lean"),
        ("natIdentity", "theorem natIdentity (n : Nat) : n + 0 = n := by omega\n", "NatId.lean"),
        (
            "quantEq",
            "theorem quantEq : ∀ (a b : Nat), a + b = b + a := by intro a b; omega\n",
            "QuantEq.lean",
        ),
    )
    tight_verifier = LeanVerifier(checker_max_heartbeats=1)
    adequate_verifier = LeanVerifier(checker_max_heartbeats=200_000_000)
    try:
        for decl, code, filename in proof_cases:
            ref = ArtifactRef(f"bafkrei{decl.lower():a<52}"[:59])
            contrib = _contribution(
                kind=ContributionKind.PROOF,
                title=decl,
                lean=LeanSpec(
                    toolchain=_TOOLCHAIN,
                    entrypoint=filename,
                    role=LeanRole.PROOF,
                    declaration=decl,
                ),
                files=(SourceFile(path=filename, content=code),),
            )
            store = {ref: contrib}
            tight_result = tight_verifier.verify(ref, store)
            assert tight_result.status is VerificationStatus.UNVERIFIABLE, tight_result
            assert tight_result.failure_kind is FailureKind.HEARTBEAT_LIMIT

            ok_result = adequate_verifier.verify(ref, store)
            assert ok_result.status is VerificationStatus.VERIFIED, ok_result

        # Negative control: genuine type mismatch must still return FAILED.
        stmt_ref = ArtifactRef("bafkreistatementtargetaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        bad_proof_ref = ArtifactRef("bafkreimismatchedproofaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        stmt = _contribution(
            kind=ContributionKind.CLAIM,
            title="Target True",
            lean=LeanSpec(
                toolchain=_TOOLCHAIN,
                entrypoint="Target.lean",
                role=LeanRole.STATEMENT,
                declaration="targetProp",
            ),
            files=(
                SourceFile(path="Target.lean", content="theorem targetProp : 1 = 2 := by sorry\n"),
            ),
        )
        bad_proof = _contribution(
            kind=ContributionKind.PROOF,
            title="Wrong Proof",
            lean=LeanSpec(
                toolchain=_TOOLCHAIN,
                entrypoint="Wrong.lean",
                role=LeanRole.PROOF,
                declaration="wrongProof",
                target=stmt_ref,
            ),
            files=(
                SourceFile(path="Wrong.lean", content="theorem wrongProof : True := trivial\n"),
            ),
        )
        mismatch = adequate_verifier.verify(
            bad_proof_ref, {stmt_ref: stmt, bad_proof_ref: bad_proof}
        )
        assert mismatch.status is VerificationStatus.FAILED
    finally:
        tight_verifier.close()
        adequate_verifier.close()


def test_typed_checker_response_dispatch_never_relies_on_prose() -> None:
    """Typed checker outcomes must map strictly without substring heuristics."""
    with pytest.raises(UnverifiableError) as hb_exc:
        parse_checker_response_text('{"ok": false, "outcome": "heartbeat_limit", "reason": "x"}')
    assert hb_exc.value.failure_kind is FailureKind.HEARTBEAT_LIMIT

    with pytest.raises(UnverifiableError) as rec_exc:
        parse_checker_response_text('{"ok": false, "outcome": "recursion_limit", "reason": "x"}')
    assert rec_exc.value.failure_kind is FailureKind.RECURSION_LIMIT

    with pytest.raises(VerificationFailure, match="mismatch"):
        parse_checker_response_text('{"ok": false, "outcome": "rejected", "reason": "mismatch"}')

    with pytest.raises(UnverifiableError) as bad_exc:
        parse_checker_response_text('{"ok": false, "reason": "missing outcome"}')
    assert bad_exc.value.failure_kind is FailureKind.CHECKER_MALFORMED


def test_bounded_stream_collector_kills_runaway_output_and_redacts_paths(tmp_path: Path) -> None:
    """Runaway stdout/stderr must terminate immediately with OUTPUT_LIMIT."""
    request = ProcessRunRequest(
        args=(sys.executable, "-c", "print('A' * 200000)"),
        cwd=tmp_path,
        env=dict(os.environ),
        label="output flood test",
        timeout_seconds=10.0,
        deadline=None,
        failure_is_unverifiable=True,
        max_output_bytes=8192,
        redact_paths=(tmp_path,),
    )
    with pytest.raises(UnverifiableError) as exc_info:
        run_lean_process(request)
    assert exc_info.value.failure_kind is FailureKind.OUTPUT_LIMIT
    assert redact_diagnostic(f"error at {tmp_path}/secret.lean", redact_paths=(tmp_path,)) == (
        "error at <work>/secret.lean"
    )


def test_deadline_clamped_timeout_raises_budget_exhausted_not_timeout(tmp_path: Path) -> None:
    """When remaining session budget clamps a call timeout, classify as BUDGET_EXHAUSTED."""
    now = 100.0
    ticks = iter((now, now, now + 0.01, now + 0.2, now + 0.5))
    request = ProcessRunRequest(
        args=(sys.executable, "-c", "import time; time.sleep(5)"),
        cwd=tmp_path,
        env=dict(os.environ),
        label="clamped timeout test",
        timeout_seconds=60.0,
        deadline=now + 0.05,
        failure_is_unverifiable=True,
    )
    with pytest.raises(UnverifiableError) as exc_info:
        run_lean_process(request, clock=lambda: next(ticks, now + 1.0))
    assert exc_info.value.failure_kind is FailureKind.BUDGET_EXHAUSTED


def test_streaming_olean_copy_enforces_size_cap(tmp_path: Path) -> None:
    """copy_regular_file_nofollow must reject oversized files while streaming."""
    src = tmp_path / "big.olean"
    dst = tmp_path / "out.olean"
    src.write_bytes(b"x" * 2048)
    with pytest.raises(UnverifiableError) as exc_info:
        copy_regular_file_nofollow(src, dst, root_dir=tmp_path, rel_path="Big.lean", max_bytes=1024)
    assert exc_info.value.failure_kind is FailureKind.OLEAN_SIZE_LIMIT
    assert not dst.exists()


def test_v08_linux_cgroup_root_fails_closed_when_unavailable(tmp_path: Path) -> None:
    """V08: Missing or unconfigured cgroup v2 controls must fail closed with SANDBOX_UNAVAILABLE."""
    missing_dir = tmp_path / "no_cgroup"
    with pytest.raises(UnverifiableError) as exc_info:
        verify_linux_cgroup_root(missing_dir)
    assert exc_info.value.failure_kind is FailureKind.SANDBOX_UNAVAILABLE


def _python_sandbox_spec(
    ro_dir: Path,
    rw_dir: Path,
) -> tuple[str, SandboxPaths, dict[str, str]]:
    python_exe = Path(sys.executable).resolve()
    python_sysroot = Path(sys.base_prefix).resolve()
    extra_ro = () if python_exe.is_relative_to(python_sysroot) else (python_exe.parent,)
    paths = SandboxPaths(
        writable_dir=rw_dir,
        ro_deps_dir=ro_dir,
        sysroot=python_sysroot,
        extra_ro_paths=extra_ro,
    )
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    ld_library_path = os.environ.get("LD_LIBRARY_PATH")
    if ld_library_path:
        env["LD_LIBRARY_PATH"] = ld_library_path
    return str(python_exe), paths, env


def _assert_linux_bwrap_isolation(
    *,
    python_exe: str,
    sandbox_paths: SandboxPaths,
    sandbox_env: dict[str, str],
    cgroup_root: Path,
    ro_dir: Path,
    rw_dir: Path,
    secret_file: Path,
) -> None:
    ro_file = ro_dir / "input.txt"
    ro_file.write_text("allowed", encoding="utf-8")
    isolation_script = (
        "import os, pathlib, socket\n"
        "assert os.getpid() <= 2, f'unexpected pid {os.getpid()}'\n"
        f"assert pathlib.Path({str(ro_file)!r}).read_text() == 'allowed'\n"
        f"assert not pathlib.Path({str(secret_file)!r}).exists(), 'host secret leaked'\n"
        "try:\n"
        f"    pathlib.Path({str(ro_dir / 'escape.txt')!r}).write_text('x')\n"
        "except OSError:\n"
        "    pass\n"
        "else:\n"
        "    raise AssertionError('ro_deps_dir was writable')\n"
        "sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "try:\n"
        "    sock.connect(('192.0.2.1', 80))\n"
        "except OSError:\n"
        "    pass\n"
        "else:\n"
        "    raise AssertionError('network namespace was not isolated')\n"
        "finally:\n"
        "    sock.close()\n"
        f"pathlib.Path({str(rw_dir / 'ok.txt')!r}).write_text('written')\n"
        "print('isolated')\n"
    )
    args = wrap_with_os_sandbox(
        (python_exe, "-c", isolation_script),
        paths=sandbox_paths,
        allow_unsandboxed=False,
    )
    out = run_lean_process(
        ProcessRunRequest(
            args=args,
            cwd=rw_dir,
            env=sandbox_env,
            label="live linux sandbox isolation",
            timeout_seconds=10.0,
            deadline=None,
            failure_is_unverifiable=True,
            cgroup_root=cgroup_root,
        )
    )
    assert "isolated" in out
    assert (rw_dir / "ok.txt").read_text(encoding="utf-8") == "written"


def _assert_linux_cgroup_memory_limit(
    *,
    python_exe: str,
    sandbox_paths: SandboxPaths,
    sandbox_env: dict[str, str],
    cgroup_root: Path,
    rw_dir: Path,
) -> None:
    oom_script = (
        "buf = bytearray(128 * 1024 * 1024)\n"
        "for offset in range(0, len(buf), 4096):\n"
        "    buf[offset] = 1\n"
        "print('unexpected_survival')\n"
    )
    oom_args = wrap_with_os_sandbox(
        (python_exe, "-c", oom_script),
        paths=sandbox_paths,
        allow_unsandboxed=False,
    )
    with pytest.raises(UnverifiableError) as oom_exc:
        run_lean_process(
            ProcessRunRequest(
                args=oom_args,
                cwd=rw_dir,
                env=sandbox_env,
                label="live linux cgroup memory limit",
                timeout_seconds=10.0,
                deadline=None,
                failure_is_unverifiable=True,
                memory_max_bytes=48 * 1024 * 1024,
                cgroup_root=cgroup_root,
            )
        )
    assert oom_exc.value.failure_kind is FailureKind.OOM_KILL


def _assert_linux_cgroup_pids_limit(
    *,
    python_exe: str,
    sandbox_paths: SandboxPaths,
    sandbox_env: dict[str, str],
    cgroup_root: Path,
    rw_dir: Path,
) -> None:
    pids_script = (
        "import os, time\n"
        "children = []\n"
        "hit_limit = False\n"
        "try:\n"
        "    for _ in range(20):\n"
        "        try:\n"
        "            pid = os.fork()\n"
        "        except OSError:\n"
        "            hit_limit = True\n"
        "            break\n"
        "        if pid == 0:\n"
        "            time.sleep(2)\n"
        "            os._exit(0)\n"
        "        children.append(pid)\n"
        "finally:\n"
        "    for pid in children:\n"
        "        try:\n"
        "            os.kill(pid, 9)\n"
        "            os.waitpid(pid, 0)\n"
        "        except OSError:\n"
        "            pass\n"
        "assert hit_limit, f'expected pids.max limit, forked {len(children)}'\n"
        "print('pids_enforced')\n"
    )
    pids_args = wrap_with_os_sandbox(
        (python_exe, "-c", pids_script),
        paths=sandbox_paths,
        allow_unsandboxed=False,
    )
    pids_out = run_lean_process(
        ProcessRunRequest(
            args=pids_args,
            cwd=rw_dir,
            env=sandbox_env,
            label="live linux cgroup pids limit",
            timeout_seconds=10.0,
            deadline=None,
            failure_is_unverifiable=True,
            max_pids=8,
            cgroup_root=cgroup_root,
        )
    )
    assert "pids_enforced" in pids_out


def test_v08_live_linux_sandbox_and_cgroup_enforcement(tmp_path: Path) -> None:
    """V08: On Linux CI (when DISCOVERY_NET_REQUIRE_LINUX_SANDBOX=1), prove real bwrap + cgroup."""
    require_linux = os.environ.get("DISCOVERY_NET_REQUIRE_LINUX_SANDBOX") == "1"
    if not sys.platform.startswith("linux"):
        if require_linux:
            pytest.fail("DISCOVERY_NET_REQUIRE_LINUX_SANDBOX=1 set on non-Linux host")
        pytest.skip("live Linux bwrap + cgroup v2 enforcement runs on Linux CI")

    cgroup_root = resolve_default_cgroup_root()
    if cgroup_root is None:
        pytest.fail("DISCOVERY_NET_CGROUP_ROOT must be set for Linux sandbox verification")
    verify_linux_cgroup_root(cgroup_root)

    ro_dir = tmp_path / "ro"
    rw_dir = tmp_path / "rw"
    ro_dir.mkdir()
    rw_dir.mkdir()
    secret_file = tmp_path / "host_secret.txt"
    secret_file.write_text("top-secret", encoding="utf-8")

    python_exe, sandbox_paths, sandbox_env = _python_sandbox_spec(ro_dir, rw_dir)
    _assert_linux_bwrap_isolation(
        python_exe=python_exe,
        sandbox_paths=sandbox_paths,
        sandbox_env=sandbox_env,
        cgroup_root=cgroup_root,
        ro_dir=ro_dir,
        rw_dir=rw_dir,
        secret_file=secret_file,
    )
    _assert_linux_cgroup_memory_limit(
        python_exe=python_exe,
        sandbox_paths=sandbox_paths,
        sandbox_env=sandbox_env,
        cgroup_root=cgroup_root,
        rw_dir=rw_dir,
    )
    _assert_linux_cgroup_pids_limit(
        python_exe=python_exe,
        sandbox_paths=sandbox_paths,
        sandbox_env=sandbox_env,
        cgroup_root=cgroup_root,
        rw_dir=rw_dir,
    )
