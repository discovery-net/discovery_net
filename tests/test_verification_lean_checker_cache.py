"""Native Lean checker reuse across independently owned build directories."""

from contextlib import closing
from pathlib import Path

import pytest

from discovery_net.verification import Budget, Limits
from discovery_net.verification.lean import LeanCheckerConfig
from discovery_net.verification.lean._runner import _HostCommandSpec, _ProcessExited
from discovery_net.verification.lean._toolchain import (
    _DiscoveredLean,
    _NativeChecker,
    _ToolchainManager,
)

_DEFAULT_LIMITS = Limits.default()


class _Host:
    """Fake toolchain with unique link outputs and a record of probed bytes."""

    def __init__(self, root: Path) -> None:
        self.cache = root / "cache"
        self.links = 0
        self.probes: list[bytes] = []
        self.fail_next_probe = False
        (root / "bin").mkdir()
        (root / "lib").mkdir()
        (root / "bin" / "lean").touch()
        (root / "bin" / "leanc").touch()
        self.lean = _DiscoveredLean("4.36.0", root, root / "lib", str(root / "bin" / "lean"))

    def run(self, spec: _HostCommandSpec, *, budget: Budget) -> _ProcessExited:
        budget.charge(1)
        command = Path(spec.args[0])
        if command.name == "leanc":
            self.links += 1
            output = Path(spec.args[spec.args.index("-o") + 1])
            output.write_bytes(f"native {self.links}".encode())
            output.chmod(0o700)
        elif command.name != "lean":
            assert command.parent == spec.cwd and not command.is_relative_to(self.cache)
            self.probes.append(command.read_bytes())
            if self.fail_next_probe:
                self.fail_next_probe = False
                return _ProcessExited(1, b"", b"", 0)
        return _ProcessExited(0, b"", b"", 0)

    def warm(self, source: bytes = b"checker", *, limits: Limits = _DEFAULT_LIMITS) -> Path:
        config = LeanCheckerConfig(checker_cache_dir=self.cache)
        manager = _ToolchainManager(config, checker_source=source, workspace_base=self.lean.sysroot)
        with closing(manager):
            manager._runner = self
            manager._discovered = self.lean
            info = manager.ensure(Budget(limits))
            assert isinstance(info.checker, _NativeChecker)
            assert not (info.checker.path.stat().st_mode & 0o222)
            assert not (info.checker_dir / "RunChecker.lean").exists()
        assert not info.checker_dir.exists()
        return info.checker_dir


def test_reuse_probes_private_copy_and_invalidates_changed_source(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    first = host.warm()
    (entry,) = host.cache.iterdir()
    assert entry.is_file() and not entry.is_symlink()
    assert not (entry.stat().st_mode & 0o177)
    assert host.warm() != first
    assert host.links == 1
    assert host.probes == [b"native 1", b"native 1"]
    (tmp_path / "bin" / "leanc").write_bytes(b"updated compiler")
    host.warm()
    assert host.probes[-1] == b"native 2"
    host.warm(source=b"edited checker")
    assert host.probes[-1] == b"native 3"


@pytest.mark.parametrize(
    "damage", ["corruption", "symlink", "public directory", "public file", "directory"]
)
def test_invalid_cache_rebuilds_before_probe(tmp_path: Path, damage: str) -> None:
    host = _Host(tmp_path)
    host.warm()
    (entry,) = host.cache.iterdir()
    if damage == "symlink":
        original = entry.rename(tmp_path / "original")
        entry.symlink_to(original)
    elif damage == "public directory":
        host.cache.chmod(0o755)
    elif damage == "public file":
        entry.chmod(0o644)
    elif damage == "directory":
        entry.unlink()
        entry.mkdir()
    else:
        data = bytearray(entry.read_bytes())
        data[len(data) // 2] ^= 1
        entry.write_bytes(data)
    host.warm()
    assert host.probes == [b"native 1", b"native 2"]


def test_tight_memory_skips_cache_io_and_keeps_probed_build(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.warm()
    (entry,) = host.cache.iterdir()
    entry.write_bytes(b"stale" * 20)
    host.warm(limits=Limits.default(transient_bytes=4))
    assert host.probes == [b"native 1", b"native 2"]
    assert entry.read_bytes() == b"stale" * 20


def test_failed_cached_probe_rebuilds_and_replaces_entry(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.warm()
    host.fail_next_probe = True
    host.warm()
    host.warm()
    assert host.probes == [b"native 1", b"native 1", b"native 2", b"native 2"]
