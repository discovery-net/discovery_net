"""Host-independent conformance tests. Only the opt-in Linux suite exercises isolation."""

import os
import selectors
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from discovery_net.verification_v2 import LimitExceeded
from discovery_net.verification_v2.api import Engine
from discovery_net.verification_v2.execution import _gate, _host, _supervisor, linux
from discovery_net.verification_v2.execution.admission import OperatorDomain
from discovery_net.verification_v2.execution.policy import (
    CPU_USEC,
    OUTPUT_BYTES,
    RETAIN_BYTES,
    Fixture,
    Installation,
    Role,
    Stop,
)
from discovery_net.verification_v2.resources import AdmissionBusy, AdmissionUnavailable

from .v2_integration._synthetic import B, SyntheticExecution, request


def _directory(path: Path) -> Path:
    path.mkdir(mode=0o700)
    return path.resolve()


def test_busy_precedes_preparation_across_processes_and_engines(tmp_path: Path) -> None:
    directory = _directory(tmp_path / "operator")
    first = Engine(SyntheticExecution(B), domain=OperatorDomain(directory))
    second_port = SyntheticExecution(B)
    second = Engine(second_port, domain=OperatorDomain(directory))
    graph = request(B, B)
    script = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from verification_v2.execution.admission import OperatorDomain
from verification_v2.resources import AdmissionBusy
try:
    with OperatorDomain(Path(sys.argv[2])).admit():
        raise AssertionError("cross-process acquisition")
except AdmissionBusy:
    pass
"""
    root = Path(linux.__file__).resolve().parents[2]
    with first.operation(), patch("discovery_net.verification_v2.api.build_index") as prepare:
        with pytest.raises(AdmissionBusy), second.operation():
            pytest.fail("losing caller began preparation")
        assert second.verify(graph) == LimitExceeded("admission_busy", "work")
        assert second.verify_local(graph) == LimitExceeded("admission_busy", "work")
        subprocess.run(
            [sys.executable, "-I", "-S", "-c", script, str(root), str(directory)],
            timeout=5,
            check=True,
        )
        prepare.assert_not_called()
        assert not second_port.calls
    with second.operation():
        pass


def test_uncertain_host_keeps_domain_quarantined(tmp_path: Path) -> None:
    directory = _directory(tmp_path / "operator")
    with OperatorDomain(directory).reserve_host():
        assert (directory / "unreconciled").exists()
    with pytest.raises(InterruptedError), OperatorDomain(directory).reserve_host():
        raise InterruptedError
    engine = Engine(SyntheticExecution(B), domain=OperatorDomain(directory))
    with pytest.raises(AdmissionUnavailable), engine.operation():
        pytest.fail("quarantined domain admitted another request")
    assert engine.verify(request(B, B)) == LimitExceeded("admission", "sandbox_unavailable")


def test_unsafe_domains_fail_closed(tmp_path: Path) -> None:
    directory = _directory(tmp_path / "operator")
    link = tmp_path / "link"
    link.symlink_to(directory)
    directory.chmod(0o755)
    for candidate in (directory, link, tmp_path / "missing", Path(".")):
        with pytest.raises(AdmissionUnavailable), OperatorDomain(candidate).admit():
            pytest.fail("expected fail-closed admission")


def test_no_fallback_or_implicit_setup(tmp_path: Path) -> None:
    directory = _directory(tmp_path / "operator")
    host = Installation(tmp_path, tmp_path, tmp_path, "")
    result = linux.run_fixture(OperatorDomain(directory), host, Role.CHECKER, Fixture.ISOLATION)
    assert result.stop is Stop.UNAVAILABLE
    assert not list(directory.iterdir())


def test_only_one_role_grant_and_no_ambient_mounts(tmp_path: Path) -> None:
    host = Installation(tmp_path, tmp_path, tmp_path / "probe", "")
    for role, own, other in (
        (Role.COMPILER, "/source", "/target"),
        (Role.CHECKER, "/target", "/source"),
    ):
        args = _host.command(host, role, Fixture.ISOLATION)
        assert own in args and other not in args
        assert args.count("--bind") == 1 and args.count("--ro-bind") == 2
        assert args[args.index("--remount-ro") + 1] == "/"
        assert not {"--dev", "--proc", "--share-net", "--unshare-user-try"}.intersection(args)
        assert {"--disable-userns", "--clearenv", "--cap-drop", "--die-with-parent"} <= set(args)
        for name in ("pid", "user", "net", "ipc", "uts"):
            assert f"--unshare-{name}" in args


@pytest.mark.parametrize("token", [b"", b"0"])
def test_gate_eof_or_incorrect_token_cannot_launch(token: bytes) -> None:
    probe = subprocess.run(
        [sys.executable, "-I", "-S", _gate.__file__],
        input=token,
        timeout=5,
        capture_output=True,
    )
    # A process-wide fork hook can write diagnostics before Python starts.
    # The gate must exit deliberately before reading the absent launch argv.
    assert probe.returncode == 1 and b"Traceback" not in probe.stderr


def test_group_reads_kernel_controls_and_usage(tmp_path: Path) -> None:
    group = _host.Group(tmp_path)
    (tmp_path / "cpu.stat").write_text("usage_usec 0\n")
    (tmp_path / "pids.events").write_text("max 0\n")
    (tmp_path / "memory.events").write_text("max 0\noom_kill 0\n")
    (tmp_path / "cgroup.events").write_text("populated 0\n")
    group.configure()
    group.place(17)
    assert (tmp_path / "cgroup.procs").read_text() == "17"
    assert (tmp_path / "memory.swap.max").read_text() == "0"
    assert (tmp_path / "memory.oom.group").read_text() == "1"
    assert (tmp_path / "cpu.max").read_text() == "50000 100000"
    (tmp_path / "cpu.stat").write_text(f"usage_usec {CPU_USEC}\n")
    assert group.usage().stop is Stop.CPU
    (tmp_path / "pids.events").write_text("max 1\n")
    assert group.usage().stop is Stop.PIDS
    (tmp_path / "memory.events").write_text("max 4\noom_kill 1\n")
    assert group.usage().stop is Stop.MEMORY
    with patch.object(Path, "read_text", return_value="max"), pytest.raises(OSError):
        group.configure()
    with patch.object(Path, "read_text", return_value="18"), pytest.raises(OSError):
        group.place(17)


def test_bounded_collection_does_not_follow_or_block(tmp_path: Path) -> None:
    root = _directory(tmp_path / "job")
    _host.stage(root)
    out = root / "work/out"
    receipt = out / "receipt"
    assert _host.collect(root) is Stop.INVALID
    os.mkfifo(receipt)
    assert _host.collect(root) is Stop.INVALID
    receipt.unlink()
    receipt.write_bytes(b"ok")
    assert _host.collect(root) is Stop.COMPLETED
    outside = tmp_path / "outside"
    outside.hardlink_to(receipt)
    assert _host.collect(root) is Stop.INVALID
    receipt.unlink()
    receipt.symlink_to(outside)
    assert _host.collect(root) is Stop.INVALID
    receipt.unlink()
    out.rmdir()
    outside_dir = _directory(tmp_path / "untouched")
    (outside_dir / "receipt").write_bytes(b"ok")
    out.symlink_to(outside_dir)
    assert _host.collect(root) is Stop.INVALID
    _host.discard(root, time.monotonic() + 1)
    assert (outside_dir / "receipt").read_bytes() == b"ok"


def test_bounded_concurrent_drain_counts_discarded_bytes() -> None:
    size = OUTPUT_BYTES // 2 + 1

    # Drive two independent pipes with known bytes. Libraries loaded by
    # unrelated tests can log to a child's stderr between fork and exec.
    def writer(value: str) -> subprocess.Popen[bytes]:
        script = f"import sys; sys.stdout.write({value!r}*{size})"
        return subprocess.Popen([sys.executable, "-I", "-S", "-c", script], stdout=subprocess.PIPE)

    capture = _supervisor._Capture()
    with writer("a") as out, writer("b") as err, selectors.DefaultSelector() as selector:
        assert out.stdout is not None and err.stdout is not None
        selector.register(out.stdout, selectors.EVENT_READ, "stdout")
        selector.register(err.stdout, selectors.EVENT_READ, "stderr")
        deadline = time.monotonic() + 5
        while selector.get_map():
            assert time.monotonic() < deadline
            capture.drain(selector)
        assert out.wait(timeout=1) == err.wait(timeout=1) == 0
    assert capture.stdout == b"a" * RETAIN_BYTES
    assert capture.stderr == b"b" * RETAIN_BYTES
    assert capture.total == size * 2 > OUTPUT_BYTES


@pytest.mark.parametrize("reason", [Stop.CANCELLED, Stop.DEADLINE])
def test_publication_rechecks_even_if_supervisor_already_exited(reason: Stop) -> None:
    script = """print('["fixture_completed",123,0,"",""]')"""
    control = linux.RunControl(cancelled=lambda: reason is Stop.CANCELLED)
    deadline = time.monotonic() + (3 if reason is Stop.CANCELLED else -1)
    proc = subprocess.Popen(
        [sys.executable, "-I", "-S", "-c", script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    assert proc.wait(timeout=2) == 0
    assert linux._watch(proc, deadline, control).stop is reason


def test_failed_reconciliation_never_collects(tmp_path: Path) -> None:
    host = Installation(tmp_path, tmp_path, tmp_path / "probe", "")
    job = _supervisor._Job(host, Role.CHECKER, Fixture.ISOLATION, os.getpid(), time.monotonic() + 1)
    with (
        patch.object(subprocess, "Popen"),
        patch.object(_host.Group, "place"),
        patch.object(_supervisor, "_release", return_value=None),
        patch.object(_supervisor, "_monitor", return_value=Stop.COMPLETED),
        patch.object(_supervisor, "_reap", side_effect=TimeoutError),
        patch.object(_supervisor, "collect") as collect,
    ):
        with pytest.raises(_supervisor._Unreconciled):
            _supervisor._run(job, _host.Group(tmp_path))
        collect.assert_not_called()
