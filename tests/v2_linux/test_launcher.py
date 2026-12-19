"""Exercise S1, S2, S3 and S6 against a disposable, explicitly delegated host."""

import hashlib
import os
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

from discovery_net.verification_v2.execution.admission import OperatorDomain
from discovery_net.verification_v2.execution.linux import RunControl, run_fixture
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


@pytest.fixture(scope="module")
def host(tmp_path_factory: pytest.TempPathFactory) -> Installation:
    if not {"DN_V2_CGROUP", "DN_V2_SCRATCH"}.intersection(os.environ):
        pytest.skip("requires opt-in delegated Linux fixture host")
    assert sys.platform == "linux" and os.geteuid() != 0
    group = Path(os.environ["DN_V2_CGROUP"])
    scratch = Path(os.environ["DN_V2_SCRATCH"])
    probe = tmp_path_factory.mktemp("fixture").resolve() / "probe"
    source = Path(__file__).with_name("fixture.c")
    subprocess.run(
        ["cc", "-Wall", "-Wextra", "-Werror", "-O2", "-static", "-o", probe, source],
        timeout=30,
        check=True,
    )
    probe.chmod(0o500)
    return Installation(group, scratch, probe, hashlib.sha256(probe.read_bytes()).hexdigest())


def _clean(host: Installation) -> bool:
    return not (host.delegation / "v2-fixture").exists() and not any(host.scratch.iterdir())


def _domain(tmp_path: Path) -> OperatorDomain:
    directory = tmp_path.resolve() / "operator"
    directory.mkdir(mode=0o700)
    return OperatorDomain(directory)


@pytest.mark.parametrize("role", tuple(Role))
def test_real_launch(
    host: Installation, tmp_path: Path, role: Role, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DN_V2_TEST_CANARY", "must not be inherited")
    result = run_fixture(_domain(tmp_path), host, role, Fixture.ISOLATION)
    assert result.stop is Stop.COMPLETED, result
    assert result.cpu_usec > 0 and _clean(host)


@pytest.mark.parametrize(
    ("fixture", "stop"),
    [
        (Fixture.SPACE, Stop.SPACE),
        (Fixture.INODES, Stop.INODES),
        (Fixture.FILE, Stop.FILE),
        (Fixture.PIDS, Stop.PIDS),
        (Fixture.MEMORY, Stop.MEMORY),
        (Fixture.CPU, Stop.CPU),
        (Fixture.OUTPUT, Stop.OUTPUT),
        (Fixture.SLEEP, Stop.DEADLINE),
        (Fixture.FIFO, Stop.INVALID),
        (Fixture.MISSING, Stop.INVALID),
    ],
)
def test_enforcement(host: Installation, tmp_path: Path, fixture: Fixture, stop: Stop) -> None:
    domain = _domain(tmp_path)
    started = time.monotonic()
    result = run_fixture(domain, host, Role.COMPILER, fixture)
    assert result.stop is stop, result
    assert time.monotonic() - started < 6
    if fixture is Fixture.CPU:
        assert result.cpu_usec >= CPU_USEC
    if fixture is Fixture.OUTPUT:
        assert result.total_output > OUTPUT_BYTES
        assert len(result.stderr) == len(result.stdout) == RETAIN_BYTES
    with domain.admit():
        assert _clean(host)


def test_partial_setup_and_wrong_pin(host: Installation, tmp_path: Path) -> None:
    domain = _domain(tmp_path)
    no_controllers = host.delegation / "v2-no-controllers"
    no_controllers.mkdir()
    try:
        for bad in (replace(host, delegation=no_controllers), replace(host, probe_sha256="bad")):
            result = run_fixture(domain, bad, Role.CHECKER, Fixture.ISOLATION)
            assert result.stop is Stop.UNAVAILABLE
            assert _clean(bad)
    finally:
        no_controllers.rmdir()
    with domain.admit():
        assert _clean(host)


def test_cancel_after_placement_and_fork(host: Installation, tmp_path: Path) -> None:
    domain = _domain(tmp_path)
    leaf = host.delegation / "v2-fixture"

    def cancel() -> bool:
        if not (host.scratch / "job/work/started").exists():
            return False
        assert len((leaf / "cgroup.procs").read_text().split()) >= 2
        with pytest.raises(AdmissionBusy):
            run_fixture(domain, host, Role.CHECKER, Fixture.ISOLATION)
        return True

    result = run_fixture(domain, host, Role.COMPILER, Fixture.SLEEP, RunControl(cancelled=cancel))
    assert result.stop is Stop.CANCELLED and _clean(host)


def test_owner_loss_reaps_tree_and_quarantines(host: Installation, tmp_path: Path) -> None:
    domain = _domain(tmp_path)
    script = """
import sys
from pathlib import Path
from discovery_net.verification_v2.execution.admission import OperatorDomain
from discovery_net.verification_v2.execution.linux import run_fixture
from discovery_net.verification_v2.execution.policy import Fixture, Installation, Role
host = Installation(*map(Path, sys.argv[2:5]), sys.argv[5])
run_fixture(OperatorDomain(Path(sys.argv[1])), host, Role.CHECKER, Fixture.SLEEP)
"""
    args: list[str | Path] = [
        tmp_path.resolve() / "operator",
        host.delegation,
        host.scratch,
        host.probe,
        host.probe_sha256,
    ]
    with subprocess.Popen([sys.executable, "-c", script, *args]) as owner:
        try:
            deadline = time.monotonic() + 2.5
            while not (host.scratch / "job/work/started").exists():
                assert owner.poll() is None and time.monotonic() < deadline
                time.sleep(0.01)
        finally:
            owner.kill()
            owner.wait(timeout=1)
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        try:
            with pytest.raises(AdmissionUnavailable), domain.admit():
                pytest.fail("owner loss incorrectly cleared quarantine")
            break
        except AdmissionBusy:
            time.sleep(0.01)
    else:
        pytest.fail("supervisor did not release the admission lock")
    assert _clean(host)
