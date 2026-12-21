"""Tests for verification_v2.storage.DiskCheckStore durability, security, and integration."""

import gc
import hashlib
import inspect
import os
import sqlite3
import stat
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, suppress
from pathlib import Path
from types import FrameType
from typing import Any

import pytest

from discovery_net.verification_v2 import (
    AssessmentResult,
    AssessmentStatus,
    Claim,
    Definition,
    Limits,
    LocalEngine,
    Proof,
    Ref,
    Source,
    VerificationContext,
    VerificationRequest,
)
from discovery_net.verification_v2.budget import Budget, BudgetExceeded
from discovery_net.verification_v2.checking import open_session
from discovery_net.verification_v2.checking.backends import (
    Bundle,
    CheckedBundle,
    CheckKey,
    CheckRequest,
    CompileResult,
    Dispute,
    ReplayResult,
)
from discovery_net.verification_v2.models import Checked, Rejected
from discovery_net.verification_v2.storage import DiskCheckStore
from tests.check_store_contract import CheckStoreContractTests, StoreFactory

_TC = "leanprover/lean4:v4.12.0"

_DISK_ISOLATION_SCRIPT = """
import importlib.util
import sys
import tempfile
import types
from pathlib import Path

pkg_root = Path(sys.argv[1])
v2_dir = pkg_root / "verification_v2"

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

v2_pkg = types.ModuleType("_v2_disk_iso")
v2_pkg.__path__ = [str(v2_dir)]
sys.modules["_v2_disk_iso"] = v2_pkg

checking_pkg = types.ModuleType("_v2_disk_iso.checking")
checking_pkg.__path__ = [str(v2_dir / "checking")]
sys.modules["_v2_disk_iso.checking"] = checking_pkg

budget_mod = load("_v2_disk_iso.budget", v2_dir / "budget.py")
models_mod = load("_v2_disk_iso.models", v2_dir / "models.py")
backends_mod = load("_v2_disk_iso.checking.backends", v2_dir / "checking" / "backends.py")

storage_pkg = types.ModuleType("_v2_disk_iso.storage")
storage_pkg.__path__ = [str(v2_dir / "storage")]
sys.modules["_v2_disk_iso.storage"] = storage_pkg

submods = (
    "_accounting", "_eviction", "_memory",
    "_disk_blobs", "_disk_schema", "_disk_index", "_disk_commit", "_disk",
)
for sub in submods:
    load(f"_v2_disk_iso.storage.{sub}", v2_dir / "storage" / f"{sub}.py")
storage_mod = load("_v2_disk_iso.storage", v2_dir / "storage" / "__init__.py")

with tempfile.TemporaryDirectory() as td:
    root = Path(td) / "disk_store"
    budget = budget_mod.Budget(budget_mod.Limits(work=100, transient_bytes=4096, seconds=30.0))
    key = backends_mod.CheckKey(b"iso-k")
    rec = backends_mod.CheckedBundle(
        models_mod.Checked(b"inst", b"type"),
        backends_mod.Bundle(b"disk-payload"),
    )
    with storage_mod.DiskCheckStore(root, max_bytes=4096, max_entries=8) as store:
        assert store.commit(key, rec, budget=budget) == rec
    with storage_mod.DiskCheckStore(root, max_bytes=4096, max_entries=8) as reopened:
        with reopened.pin(key, budget=budget) as seen:
            assert seen == rec
        dispute = reopened.commit(key, models_mod.Rejected("conflict"), budget=budget)
        assert isinstance(dispute, backends_mod.Dispute)
    with storage_mod.DiskCheckStore(root, max_bytes=4096, max_entries=8) as reopened2:
        with reopened2.pin(key, budget=budget) as seen_d:
            assert seen_d == dispute

for mod_name in list(sys.modules):
    top = mod_name.split(".")[0]
    if top in {"_v2_disk_iso", "builtins"} or top in sys.stdlib_module_names:
        continue
    assert top in {"__main__", "_frozen_importlib", "_frozen_importlib_external"}, mod_name
"""

_CHILD_LOCK_SCRIPT = """
import sys
from pathlib import Path
from discovery_net.verification_v2.storage import DiskCheckStore

root = Path(sys.argv[1])
store = DiskCheckStore(root)
print("LOCKED", flush=True)
sys.stdin.readline()
store.close()
print("CLOSED", flush=True)
"""


def _budget(work: int = 10_000, transient_bytes: int = 1024 * 1024) -> Budget:
    return Budget(Limits(work=work, transient_bytes=transient_bytes, seconds=60.0))


def _checked(inst: bytes = b"i", ctype: bytes = b"t", bundle: bytes = b"b") -> CheckedBundle:
    return CheckedBundle(Checked(inst, ctype), Bundle(bundle))


def _blob_path(root: Path, payload: bytes) -> Path:
    digest = hashlib.sha256(payload).hexdigest()
    return root / "blobs" / digest[:2] / f"{digest}.bin"


def _peek(store: DiskCheckStore, key: CheckKey) -> object:
    with store.pin(key, budget=_budget()) as seen:
        return seen


class TestDiskCheckStoreContract(CheckStoreContractTests):
    """Runs the full black-box ``CheckStore`` contract against ``DiskCheckStore``."""

    @pytest.fixture
    def make_store(self, tmp_path: Path) -> Iterator[StoreFactory]:
        created: list[DiskCheckStore] = []
        counter = 0

        def _factory(
            *, max_bytes: int = 64 * 1024 * 1024, max_entries: int = 65_536
        ) -> DiskCheckStore:
            nonlocal counter
            counter += 1
            store = DiskCheckStore(
                tmp_path / f"store_{counter}", max_bytes=max_bytes, max_entries=max_entries
            )
            created.append(store)
            return store

        yield _factory
        for store in created:
            store.close()


# --- Group 1: Constructor, limits, slots, context manager & close lifecycle ---


@pytest.mark.parametrize("bad_value", [0, -1, -100, True, False, 1 << 63])
def test_constructor_rejects_invalid_limits(tmp_path: Path, bad_value: int) -> None:
    with pytest.raises(ValueError, match="max_bytes"):
        DiskCheckStore(tmp_path / "s1", max_bytes=bad_value)
    with pytest.raises(ValueError, match="max_entries"):
        DiskCheckStore(tmp_path / "s2", max_entries=bad_value)


@pytest.mark.parametrize("bad_root", ["", "bad\x00path", "surrogate-\ud800"])
def test_constructor_rejects_invalid_root_strings(bad_root: str) -> None:
    with pytest.raises(ValueError):
        DiskCheckStore(bad_root)


def test_constructor_defaults_slots_and_public_surface(tmp_path: Path) -> None:
    sig = inspect.signature(DiskCheckStore.__init__)
    params = sig.parameters
    assert params["max_bytes"].kind is inspect.Parameter.KEYWORD_ONLY
    assert params["max_entries"].kind is inspect.Parameter.KEYWORD_ONLY
    assert params["max_bytes"].default == 1024 * 1024 * 1024
    assert params["max_entries"].default == 65_536
    public_attrs = {name for name in dir(DiskCheckStore) if not name.startswith("_")}
    assert public_attrs == {"close", "commit", "pin"}
    root = tmp_path / "surface"
    with DiskCheckStore(root) as store:
        assert not hasattr(store, "__dict__")
        cm = store.pin(CheckKey(b"k"), budget=_budget())
        assert isinstance(cm, AbstractContextManager)


def test_close_idempotency_post_close_errors_and_finalizer(tmp_path: Path) -> None:
    root = tmp_path / "close_life"
    store = DiskCheckStore(root, max_bytes=4096, max_entries=8)
    key, rec = CheckKey(b"k"), _checked(b"i", b"t", b"data")
    assert store.commit(key, rec, budget=_budget()) == rec
    with store.pin(key, budget=_budget()) as seen:
        assert seen == rec
        store.close()
        store.close()
    with pytest.raises(RuntimeError):
        store.commit(key, rec, budget=_budget())
    with pytest.raises(RuntimeError), store.pin(key, budget=_budget()):
        pass
    with pytest.raises(RuntimeError), store:
        pass
    assert (root / ".lock").exists()

    leaked: DiskCheckStore | None = DiskCheckStore(root)
    assert leaked is not None
    leaked = None
    gc.collect()
    with DiskCheckStore(root) as reopened, reopened.pin(key, budget=_budget()) as seen:
        assert seen == rec


# --- Group 2: Restart persistence, LRU order, tighter compaction, CAS & orphan GC ---


def test_restart_persists_checked_rejected_disputes_and_binary_keys(tmp_path: Path) -> None:
    root = tmp_path / "persist"
    k_empty, k_bin, k_rej, k_disp = (
        CheckKey(b""),
        CheckKey(b"\x00\xff\x01"),
        CheckKey(b"rej"),
        CheckKey(b"disp"),
    )
    r_empty = _checked(b"", b"", b"")
    r_bin = _checked(b"\x00\x01", b"\xff", b"\xde\xad\xbe\xef")
    r_rej = Rejected("échec-🔥")
    with DiskCheckStore(root, max_bytes=4096, max_entries=16) as store:
        assert store.commit(k_empty, r_empty, budget=_budget()) == r_empty
        assert store.commit(k_bin, r_bin, budget=_budget()) == r_bin
        assert store.commit(k_rej, r_rej, budget=_budget()) == r_rej
        assert store.commit(k_disp, _checked(b"a", b"b", b"c"), budget=_budget())
        dispute = store.commit(k_disp, Rejected("conflict"), budget=_budget())
        assert isinstance(dispute, Dispute)
    with DiskCheckStore(root, max_bytes=4096, max_entries=16) as reopened:
        for key, expected in (
            (k_empty, r_empty),
            (k_bin, r_bin),
            (k_rej, r_rej),
            (k_disp, dispute),
        ):
            assert _peek(reopened, key) == expected


def test_lru_order_persists_across_restart(tmp_path: Path) -> None:
    root = tmp_path / "lru_restart"
    k1, k2, k3 = CheckKey(b"k1"), CheckKey(b"k2"), CheckKey(b"k3")
    r1, r2, r3 = (
        _checked(b"1", b"t", b"b1"),
        _checked(b"2", b"t", b"b2"),
        _checked(b"3", b"t", b"b3"),
    )
    with DiskCheckStore(root, max_bytes=4096, max_entries=2) as store:
        store.commit(k1, r1, budget=_budget())
        store.commit(k2, r2, budget=_budget())
        with store.pin(k1, budget=_budget()) as seen:
            assert seen == r1
    with DiskCheckStore(root, max_bytes=4096, max_entries=2) as reopened:
        reopened.commit(k3, r3, budget=_budget())
        with reopened.pin(k1, budget=_budget()) as v1:
            assert v1 == r1
        with reopened.pin(k2, budget=_budget()) as v2:
            assert v2 is None
        with reopened.pin(k3, budget=_budget()) as v3:
            assert v3 == r3


def test_reopen_with_tighter_limits_compacts_lru_and_preserves_disputes(tmp_path: Path) -> None:
    root = tmp_path / "compact"
    k1, k2, k3, k4 = CheckKey(b"k1"), CheckKey(b"k2"), CheckKey(b"k3"), CheckKey(b"k4")
    r1 = _checked(b"1", b"t", b"a" * 30)
    r3 = _checked(b"3", b"t", b"c" * 30)
    r4 = _checked(b"4", b"t", b"d" * 30)
    with DiskCheckStore(root, max_bytes=4096, max_entries=10) as store:
        store.commit(k1, r1, budget=_budget())
        store.commit(k2, _checked(b"2", b"t", b"b" * 30), budget=_budget())
        dispute = store.commit(k2, Rejected("bad"), budget=_budget())
        store.commit(k3, r3, budget=_budget())
        store.commit(k4, r4, budget=_budget())
    with DiskCheckStore(root, max_bytes=4096, max_entries=2) as compacted:
        for key, expected in ((k2, dispute), (k4, r4), (k1, None), (k3, None)):
            assert _peek(compacted, key) == expected
    assert not _blob_path(root, b"a" * 30).exists()
    assert not _blob_path(root, b"c" * 30).exists()
    assert _blob_path(root, b"d" * 30).exists()
    with DiskCheckStore(root, max_bytes=16, max_entries=10) as tiny:
        with tiny.pin(k2, budget=_budget()) as vd:
            assert vd == dispute
        with tiny.pin(k4, budget=_budget()) as v4:
            assert v4 is None
    assert not _blob_path(root, b"d" * 30).exists()


def test_cas_dedup_refcounting_and_single_slot_eviction(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    shared_payload = b"identical-cas-payload"
    blob = _blob_path(root, shared_payload)
    k1, k2, k3 = CheckKey(b"k1"), CheckKey(b"k2"), CheckKey(b"k3")
    with DiskCheckStore(root, max_bytes=4096, max_entries=2) as store:
        r2 = _checked(b"2", b"t", shared_payload)
        store.commit(k1, _checked(b"1", b"t", shared_payload), budget=_budget())
        store.commit(k2, r2, budget=_budget())
        assert list((root / "blobs").rglob("*.bin")) == [blob]
        store.commit(k3, _checked(b"3", b"t", b"distinct"), budget=_budget())
        assert blob.exists()
        with store.pin(k2, budget=_budget()) as seen:
            assert seen == r2
        store.commit(CheckKey(b"k4"), _checked(b"4", b"t", b"d2"), budget=_budget())
        store.commit(CheckKey(b"k5"), _checked(b"5", b"t", b"d3"), budget=_budget())
        assert not blob.exists()

    single_root = tmp_path / "cas_single"
    with DiskCheckStore(single_root, max_bytes=4096, max_entries=1) as single:
        single.commit(k1, _checked(b"1", b"t", shared_payload), budget=_budget())
        r2 = _checked(b"2", b"t", shared_payload)
        single.commit(k2, r2, budget=_budget())
        assert _blob_path(single_root, shared_payload).exists()
        with single.pin(k2, budget=_budget()) as seen:
            assert seen == r2


def test_startup_sweeps_orphan_tmp_and_blob_files(tmp_path: Path) -> None:
    root = tmp_path / "orphans"
    live_payload = b"live-blob"
    key, rec = CheckKey(b"live"), _checked(b"i", b"t", live_payload)
    with DiskCheckStore(root, max_bytes=4096, max_entries=8) as store:
        store.commit(key, rec, budget=_budget())
    orphan_tmp = root / "tmp" / "dead.1234.abcd.tmp"
    orphan_tmp.write_bytes(b"partial")
    orphan_shard = root / "blobs" / "ff"
    orphan_shard.mkdir(exist_ok=True)
    orphan_bin = orphan_shard / ("f" * 64 + ".bin")
    orphan_bin.write_bytes(b"stale")
    stray_top = root / "blobs" / "stray.txt"
    stray_top.write_bytes(b"junk")
    with DiskCheckStore(root, max_bytes=4096, max_entries=8) as reopened:
        assert not orphan_tmp.exists()
        assert not orphan_bin.exists()
        assert not stray_top.exists()
        assert _blob_path(root, live_payload).exists()
        with reopened.pin(key, budget=_budget()) as seen:
            assert seen == rec


# --- Group 3: Corruption detection, self-healing & POSIX hardening ---


def _tamper_blob(blob: Path, payload: bytes, mode: str) -> None:
    if mode == "bitflip":
        data = bytearray(blob.read_bytes())
        data[0] ^= 0xFF
        blob.write_bytes(bytes(data))
    elif mode == "truncate":
        blob.write_bytes(payload[:5])
    elif mode == "extend":
        blob.write_bytes(payload + b"extra")
    else:
        blob.unlink()


@pytest.mark.parametrize("mode", ["bitflip", "truncate", "extend", "delete"])
@pytest.mark.parametrize("live", [False, True])
def test_corrupt_blob_self_heals_offline_and_live(tmp_path: Path, mode: str, live: bool) -> None:
    root = tmp_path / f"corrupt_{mode}_{live}"
    key, payload = CheckKey(b"k"), b"trusted-bundle-bytes-0123456789"
    rec, blob = _checked(b"i", b"t", payload), _blob_path(root, payload)
    with DiskCheckStore(root, max_bytes=4096, max_entries=8) as store:
        store.commit(key, rec, budget=_budget())
        if live:
            _tamper_blob(blob, payload, mode)
            assert _peek(store, key) is None
            assert not blob.exists()
            assert store.commit(key, rec, budget=_budget()) == rec
            assert _peek(store, key) == rec
            return
    _tamper_blob(blob, payload, mode)
    with DiskCheckStore(root, max_bytes=4096, max_entries=8) as reopened:
        assert _peek(reopened, key) is None
        assert not blob.exists()
        assert reopened.commit(key, rec, budget=_budget()) == rec
        assert _peek(reopened, key) == rec


def test_matching_commit_over_corrupt_blob_self_heals(tmp_path: Path) -> None:
    root = tmp_path / "heal_on_commit"
    key, payload = CheckKey(b"k"), b"original-payload"
    rec = _checked(b"i", b"t", payload)
    with DiskCheckStore(root, max_bytes=4096, max_entries=8) as store:
        store.commit(key, rec, budget=_budget())
        _blob_path(root, payload).write_bytes(b"CORRUPTED-LENGTH")
        replacement = _checked(b"i", b"t", b"fresh-valid-bundle")
        assert store.commit(key, replacement, budget=_budget()) == replacement
        with store.pin(key, budget=_budget()) as seen:
            assert seen == replacement


def test_corrupt_shared_cas_blob_preserves_pinned_sibling_for_dispute(tmp_path: Path) -> None:
    root = tmp_path / "pinned_corrupt"
    payload = b"shared-payload-xyz"
    k1, k2 = CheckKey(b"k1"), CheckKey(b"k2")
    r1, r2 = _checked(b"1", b"t", payload), _checked(b"2", b"t", payload)
    with DiskCheckStore(root, max_bytes=4096, max_entries=8) as store:
        store.commit(k1, r1, budget=_budget())
        store.commit(k2, r2, budget=_budget())
        with store.pin(k1, budget=_budget()) as held:
            assert held == r1
            _blob_path(root, payload).write_bytes(b"corrupted-now!!!!!")
            assert _peek(store, k2) is None
            dispute = store.commit(k1, Rejected("conflict"), budget=_budget())
            assert dispute == Dispute(r1.checked, Rejected("conflict"))
        assert _peek(store, k1) == dispute


def test_root_lock_index_and_subdir_symlinks_and_fifos_rejected(tmp_path: Path) -> None:
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    decoy = tmp_path / "decoy.txt"
    decoy.write_bytes(b"secret")

    sym_root = tmp_path / "sym_root"
    sym_root.symlink_to(real_dir)
    with pytest.raises(OSError):
        DiskCheckStore(sym_root)

    file_root = tmp_path / "file_root"
    file_root.write_bytes(b"not a dir")
    with pytest.raises(OSError):
        DiskCheckStore(file_root)

    for name, target in (
        (".lock", decoy),
        ("index.sqlite3", decoy),
        ("index.sqlite3-wal", decoy),
        ("index.sqlite3-shm", decoy),
        ("index.sqlite3-journal", decoy),
        ("blobs", real_dir),
    ):
        bad_root = tmp_path / f"sym_{name.strip('.')}"
        bad_root.mkdir()
        (bad_root / name).symlink_to(target)
        with pytest.raises(OSError):
            DiskCheckStore(bad_root)

    fifo_root = tmp_path / "lock_fifo"
    fifo_root.mkdir()
    os.mkfifo(fifo_root / ".lock")
    with pytest.raises(OSError):
        DiskCheckStore(fifo_root)
    assert decoy.read_bytes() == b"secret"


def _plant_blob_attack(bp: Path, kind: str, decoy: Path, tmp_path: Path, idx: int) -> None:
    if kind == "hardlink":
        os.link(bp, tmp_path / f"extra_link_{idx}")
        return
    bp.unlink()
    if kind == "symlink":
        bp.symlink_to(decoy)
    elif kind == "fifo":
        os.mkfifo(bp)
    else:
        bp.mkdir()


def test_live_blob_and_shard_symlink_fifo_dir_hardlink_rejected(tmp_path: Path) -> None:
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    decoy = tmp_path / "decoy.txt"
    decoy.write_bytes(b"secret")
    root = tmp_path / "live_attacks"
    with DiskCheckStore(root, max_bytes=4096, max_entries=16) as store:
        for idx, kind in enumerate(("symlink", "fifo", "dir", "hardlink")):
            payload = f"payload-{idx}-{kind}".encode()
            key = CheckKey(f"k-{kind}".encode())
            store.commit(key, _checked(b"i", b"t", payload), budget=_budget())
            _plant_blob_attack(_blob_path(root, payload), kind, decoy, tmp_path, idx)
            assert _peek(store, key) is None
        shard_payload, shard_key = b"shard-target-payload", CheckKey(b"k-shard")
        store.commit(shard_key, _checked(b"i", b"t", shard_payload), budget=_budget())
        bp = _blob_path(root, shard_payload)
        shard_dir = bp.parent
        bp.unlink()
        shard_dir.rmdir()
        shard_dir.symlink_to(real_dir)
        assert _peek(store, shard_key) is None
    assert decoy.read_bytes() == b"secret"


def test_private_permissions_0700_and_0600(tmp_path: Path) -> None:
    root = tmp_path / "perms"
    payload = b"perm-check-payload"
    with DiskCheckStore(root, max_bytes=4096, max_entries=8) as store:
        store.commit(CheckKey(b"k"), _checked(b"i", b"t", payload), budget=_budget())
        bp = _blob_path(root, payload)
        for directory in (root, root / "blobs", root / "tmp", bp.parent):
            assert stat.S_IMODE(os.lstat(directory).st_mode) == 0o700
        for file_path in (root / ".lock", root / "index.sqlite3", bp):
            assert stat.S_IMODE(os.lstat(file_path).st_mode) == 0o600


def test_corrupt_sqlite_files_fail_closed(tmp_path: Path) -> None:
    garbage_root = tmp_path / "garbage_db"
    garbage_root.mkdir()
    (garbage_root / "index.sqlite3").write_bytes(b"not a sqlite database" * 16)
    with pytest.raises(OSError):
        DiskCheckStore(garbage_root)

    empty_root = tmp_path / "empty_db"
    empty_root.mkdir()
    (empty_root / "index.sqlite3").write_bytes(b"")
    with pytest.raises(ValueError):
        DiskCheckStore(empty_root)

    wal_root = tmp_path / "orphan_wal"
    wal_root.mkdir()
    (wal_root / "index.sqlite3-wal").write_bytes(b"orphan")
    with pytest.raises(OSError):
        DiskCheckStore(wal_root)


def test_schema_version_and_refcount_mismatch_fail_closed_preserving_disputes(
    tmp_path: Path,
) -> None:
    ver_root = tmp_path / "bad_version"
    key = CheckKey(b"disp")
    with DiskCheckStore(ver_root) as store:
        store.commit(key, _checked(b"1"), budget=_budget())
        dispute = store.commit(key, Rejected("boom"), budget=_budget())
    conn = sqlite3.connect(str(ver_root / "index.sqlite3"))
    conn.execute("PRAGMA user_version = 99")
    conn.close()
    with pytest.raises(ValueError, match="user_version=99"):
        DiskCheckStore(ver_root)
    conn = sqlite3.connect(str(ver_root / "index.sqlite3"))
    conn.execute("PRAGMA user_version = 1")
    conn.close()
    with DiskCheckStore(ver_root) as restored, restored.pin(key, budget=_budget()) as seen:
        assert seen == dispute

    ref_root = tmp_path / "bad_refcount"
    with DiskCheckStore(ref_root) as store:
        store.commit(CheckKey(b"k"), _checked(b"1", b"t", b"xyz"), budget=_budget())
    conn = sqlite3.connect(str(ref_root / "index.sqlite3"))
    conn.execute("UPDATE blobs SET ref_count = 5")
    conn.commit()
    conn.close()
    with pytest.raises(OSError, match="ref_count"):
        DiskCheckStore(ref_root)


# --- Group 4: Budget metering, concurrency, lock ordering & cross-process flock ---


def test_transient_bytes_budget_exceeded_zero_leak_and_no_lru_refresh(tmp_path: Path) -> None:
    root = tmp_path / "transient_limit"
    k1, k2, k3 = CheckKey(b"k1"), CheckKey(b"k2"), CheckKey(b"k3")
    r1 = _checked(b"1", b"t", b"a" * 512)
    r2 = _checked(b"2", b"t", b"b" * 512)
    r3 = _checked(b"3", b"t", b"c" * 512)
    with DiskCheckStore(root, max_bytes=4096, max_entries=2) as store:
        store.commit(k1, r1, budget=_budget())
        store.commit(k2, r2, budget=_budget())
        tight = Budget(Limits(work=10, transient_bytes=128, seconds=30.0))
        with pytest.raises(BudgetExceeded) as exc_info, store.pin(k1, budget=tight):
            pass
        assert exc_info.value.scope == "operation"
        assert exc_info.value.cause == "transient_bytes"
        assert store._state.index._pins == {}
        store.commit(k3, r3, budget=_budget())
        with store.pin(k1, budget=_budget()) as v1:
            assert v1 is None
        with store.pin(k2, budget=_budget()) as v2:
            assert v2 == r2


def test_multichunk_bundle_work_metering_and_stage_abort_cleans_tmp(tmp_path: Path) -> None:
    root = tmp_path / "chunks"
    key = CheckKey(b"big")
    big_rec = _checked(b"i", b"t", b"x" * (160 * 1024))
    with DiskCheckStore(root, max_bytes=1024 * 1024, max_entries=4) as store:
        with pytest.raises(BudgetExceeded) as err:
            store.commit(key, big_rec, budget=_budget(work=2))
        assert err.value.cause == "work"
        assert list((root / "tmp").iterdir()) == []

        stage_checks = 0
        tmp_seen = False

        def _stage_abort_clock() -> float:
            nonlocal stage_checks, tmp_seen
            if list((root / "tmp").iterdir()):
                tmp_seen = True
                stage_checks += 1
                return 100.0 if stage_checks >= 2 else 0.0
            return 0.0

        stage_budget = Budget(
            Limits(work=100, transient_bytes=1024 * 1024, seconds=10.0), _clock=_stage_abort_clock
        )
        with pytest.raises(BudgetExceeded) as stage_err:
            store.commit(key, big_rec, budget=stage_budget)
        assert stage_err.value.cause == "deadline"
        assert tmp_seen
        assert list((root / "tmp").iterdir()) == []
        assert _peek(store, key) is None

        with pytest.raises(BudgetExceeded) as stage_work_err:
            store.commit(key, big_rec, budget=_budget(work=4))
        assert stage_work_err.value.cause == "work"
        assert list((root / "tmp").iterdir()) == []
        assert store.commit(key, big_rec, budget=_budget(work=5)) == big_rec
        with store.pin(key, budget=_budget(work=3, transient_bytes=200 * 1024)) as seen:
            assert seen == big_rec


def test_multichunk_cas_verify_work_metering(tmp_path: Path) -> None:
    root = tmp_path / "cas_chunks"
    big_rec = _checked(b"i", b"t", b"x" * (160 * 1024))
    with DiskCheckStore(root, max_bytes=1024 * 1024, max_entries=4) as store:
        assert store.commit(CheckKey(b"k1"), big_rec, budget=_budget(work=5)) == big_rec
        key2 = CheckKey(b"k2")
        with pytest.raises(BudgetExceeded) as verify_err:
            store.commit(key2, big_rec, budget=_budget(work=4))
        assert verify_err.value.cause == "work"
        assert store.commit(key2, big_rec, budget=_budget(work=5)) == big_rec


def _run_reentrant_clock_check(
    store: DiskCheckStore,
    inner_key: CheckKey,
    rec: CheckedBundle,
    action: Callable[[Budget], object],
) -> None:
    armed, invoked, done = threading.Event(), threading.Event(), threading.Event()
    errors: list[BaseException] = []

    def _inner() -> None:
        try:
            store.commit(inner_key, rec, budget=_budget())
        except BaseException as err:  # lint-reason: propagate thread assertion to test
            errors.append(err)
        finally:
            done.set()

    def _clock() -> float:
        if armed.is_set() and not invoked.is_set():
            invoked.set()
            assert not store._state.lock.locked()
            worker = threading.Thread(target=_inner)
            worker.start()
            assert done.wait(timeout=5.0)
            worker.join(timeout=5.0)
        return 100.0

    budget = Budget(Limits(work=10, transient_bytes=4096, seconds=30.0), _clock=_clock)
    armed.set()
    action(budget)
    assert invoked.is_set() and done.is_set() and errors == []


def test_lock_ordering_never_calls_budget_under_store_lock(tmp_path: Path) -> None:
    root = tmp_path / "lock_order"
    rec = _checked(b"i", b"t", b"bundle-payload")
    key = CheckKey(b"k")
    with DiskCheckStore(root, max_bytes=64 * 1024, max_entries=16) as store:

        def _pin_miss(b: Budget) -> None:
            with store.pin(key, budget=b) as seen:
                assert seen is None

        def _pin_hit(b: Budget) -> None:
            with store.pin(key, budget=b) as seen:
                assert seen == rec

        _run_reentrant_clock_check(store, CheckKey(b"in-miss"), rec, _pin_miss)
        _run_reentrant_clock_check(
            store, CheckKey(b"in-commit"), rec, lambda b: store.commit(key, rec, budget=b) and None
        )
        _run_reentrant_clock_check(
            store, CheckKey(b"in-dup"), rec, lambda b: store.commit(key, rec, budget=b) and None
        )
        _run_reentrant_clock_check(store, CheckKey(b"in-hit"), rec, _pin_hit)


def _make_disk_tracer(
    target_func_name: str, trace_b: threading.Barrier
) -> Callable[[FrameType, str, Any], Any]:
    triggered = threading.local()

    def _tracer(frame: FrameType, event: str, _arg: Any) -> Any:
        if (
            event == "line"
            and frame.f_code.co_name == target_func_name
            and frame.f_code.co_filename.endswith("_disk.py")
            and not getattr(triggered, "done", False)
        ):
            triggered.done = True
            with suppress(threading.BrokenBarrierError):
                trace_b.wait(timeout=2.0)
        return _tracer

    return _tracer


def _run_traced_disk_threads(
    thread_count: int, target_func_name: str, action: Callable[[], object]
) -> None:
    start_b, trace_b = threading.Barrier(thread_count), threading.Barrier(thread_count)

    def _worker() -> None:
        start_b.wait(timeout=5.0)
        sys.settrace(_make_disk_tracer(target_func_name, trace_b))
        try:
            action()
        finally:
            sys.settrace(None)

    prev = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        threads = [threading.Thread(target=_worker) for _ in range(thread_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10.0)
            assert not thread.is_alive()
    finally:
        sys.setswitchinterval(prev)


def _enter_pin_once(
    pin_cm: AbstractContextManager[object], lock: threading.Lock, outcomes: list[str]
) -> None:
    try:
        with pin_cm, lock:
            outcomes.append("entered")
    except RuntimeError:
        with lock:
            outcomes.append("runtime_error")


def test_deterministic_trace_pin_enter_and_exit_races(tmp_path: Path) -> None:
    root = tmp_path / "trace_races"
    key, rec = CheckKey(b"k"), _checked(b"i", b"t", b"payload")
    with DiskCheckStore(root, max_bytes=4096, max_entries=1) as store:
        store.commit(key, rec, budget=_budget())
        outcomes: list[str] = []
        lock = threading.Lock()
        pin_cm = store.pin(key, budget=_budget(work=10))
        _run_traced_disk_threads(4, "__enter__", lambda: _enter_pin_once(pin_cm, lock, outcomes))
        assert outcomes.count("entered") == 1
        assert outcomes.count("runtime_error") == 3

        with store.pin(key, budget=_budget()):
            second_cm = store.pin(key, budget=_budget())
            second_cm.__enter__()
            _run_traced_disk_threads(4, "__exit__", lambda: second_cm.__exit__(None, None, None))
            store.commit(CheckKey(b"evictor"), rec, budget=_budget())
            assert _peek(store, key) == rec
        store.commit(CheckKey(b"evictor"), rec, budget=_budget())
        assert _peek(store, key) is None


def _stress_step(store: DiskCheckStore, tid: int, step: int) -> None:
    key = CheckKey(f"k-{(tid + step) % 16}".encode())
    rec = _checked(f"v{tid % 3}".encode(), b"t", f"b{step % 5}".encode())
    with store.pin(key, budget=_budget()) as seen:
        if seen is None:
            store.commit(key, rec, budget=_budget())
    if step % 9 == 0:
        store.commit(key, Rejected(f"r-{tid % 2}"), budget=_budget())


def _run_stress_worker(
    store: DiskCheckStore,
    tid: int,
    barrier: threading.Barrier,
    errors: list[BaseException],
    err_lock: threading.Lock,
) -> None:
    try:
        barrier.wait(timeout=10.0)
        for step in range(25):
            _stress_step(store, tid, step)
    except BaseException as err:  # lint-reason: propagate worker failure to test
        with err_lock:
            errors.append(err)


def test_eight_thread_stress_and_reopen_integrity(tmp_path: Path) -> None:
    root = tmp_path / "stress_8t"
    errors: list[BaseException] = []
    err_lock = threading.Lock()
    barrier = threading.Barrier(8)
    with DiskCheckStore(root, max_bytes=16 * 1024, max_entries=12) as store:
        threads = [
            threading.Thread(target=_run_stress_worker, args=(store, i, barrier, errors, err_lock))
            for i in range(8)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30.0)
            assert not thread.is_alive()
    assert errors == []
    assert list((root / "tmp").iterdir()) == []
    with DiskCheckStore(root, max_bytes=16 * 1024, max_entries=12):
        pass


def test_cross_process_flock_contention_raises_blocking_io_error(tmp_path: Path) -> None:
    root = tmp_path / "flock_proc"
    repo_root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PYTHONPATH": f"{repo_root / 'src'}:{repo_root}"}
    proc = subprocess.Popen(
        [sys.executable, "-c", _CHILD_LOCK_SCRIPT, str(root)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        assert proc.stdout is not None and proc.stdin is not None
        assert proc.stdout.readline().strip() == "LOCKED"
        os.chmod(root / ".lock", 0o644)
        with pytest.raises(BlockingIOError):
            DiskCheckStore(root)
        assert stat.S_IMODE(os.lstat(root / ".lock").st_mode) == 0o644
        proc.stdin.write("release\n")
        proc.stdin.flush()
        assert proc.stdout.readline().strip() == "CLOSED"
        assert proc.wait(timeout=10.0) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)
    assert (root / ".lock").exists()
    with DiskCheckStore(root) as acquired:
        acquired.commit(CheckKey(b"after"), _checked(b"ok"), budget=_budget())


# --- Group 5: Stdlib-only isolation & full CheckSession / LocalEngine E2E ---


def test_disk_store_stdlib_only_isolation_subprocess() -> None:
    package_root = Path(__file__).resolve().parents[1] / "src" / "discovery_net"
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-c", _DISK_ISOLATION_SCRIPT, str(package_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"


class _E2EFakeChecker:
    def __init__(self, *, forbid_compile: bool = False, variant: bytes = b"v1") -> None:
        self._forbid_compile = forbid_compile
        self._variant = variant
        self.compile_calls: list[Ref] = []
        self.replay_calls: list[Ref] = []

    @property
    def policy_fingerprint(self) -> bytes:
        return b"disk-e2e-policy-v1"

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CompileResult:
        budget.charge(1)
        if self._forbid_compile:
            raise AssertionError(f"unexpected compile for {request.artifact.ref!r}")
        self.compile_calls.append(request.artifact.ref)
        tag = request.artifact.entrypoint.encode("utf-8") + b":" + self._variant
        return CheckedBundle(Checked(b"i:" + tag, b"t:" + tag), Bundle(b"bundle:" + tag))

    def replay(self, request: CheckRequest, bundle: Bundle, *, budget: Budget) -> ReplayResult:
        budget.charge(1)
        self.replay_calls.append(request.artifact.ref)
        tag = request.artifact.entrypoint.encode("utf-8") + b":" + self._variant
        assert bundle == Bundle(b"bundle:" + tag)
        return Checked(b"i:" + tag, b"t:" + tag)


def _e2e_request() -> tuple[Definition, VerificationRequest]:
    defn = Definition(
        ref=Ref("d"),
        toolchain=_TC,
        entrypoint="Def.lean",
        sources=(Source("Def.lean", b"def d := 1\n"),),
    )
    claim = Claim(
        ref=Ref("c"),
        toolchain=_TC,
        entrypoint="Claim.lean",
        sources=(Source("Claim.lean", b"def c := 1\n"),),
        declaration="c",
        dependencies=(Ref("d"),),
    )
    proof = Proof(
        ref=Ref("p"),
        toolchain=_TC,
        entrypoint="Proof.lean",
        sources=(Source("Proof.lean", b"def p := 1\n"),),
        declaration="p",
        target=Ref("c"),
    )
    return defn, VerificationRequest(
        context=VerificationContext((defn, claim, proof)), root=Ref("c")
    )


def test_e2e_check_session_persists_bundle_for_replay_after_restart(tmp_path: Path) -> None:
    root = tmp_path / "e2e_session"
    defn, _ = _e2e_request()
    c1 = _E2EFakeChecker()
    assert c1.policy_fingerprint == b"disk-e2e-policy-v1"
    with (
        DiskCheckStore(root) as store1,
        open_session(checker=c1, store=store1, budget=_budget()) as sess1,
    ):
        res1 = sess1.resolve(defn, defn.sources, policy="reuse", budget=_budget())
    assert isinstance(res1, Checked)
    assert c1.compile_calls == [Ref("d")]
    # Sanity-check forbid_compile guard and replay on fake checker directly.
    c2 = _E2EFakeChecker(forbid_compile=True)
    req_d = CheckRequest(artifact=defn, compilation_order=defn.sources, inputs=())
    with pytest.raises(AssertionError):
        c2.compile_and_check(req_d, budget=_budget())
    assert c2.replay(req_d, Bundle(b"bundle:Def.lean:v1"), budget=_budget()) == res1
    c2.replay_calls.clear()
    with (
        DiskCheckStore(root) as store2,
        open_session(checker=c2, store=store2, budget=_budget()) as sess2,
    ):
        res2 = sess2.resolve(defn, defn.sources, policy="replay", budget=_budget())
    assert res2 == res1
    assert c2.compile_calls == []
    assert c2.replay_calls == [Ref("d")]


def _run_engine_verify(
    root: Path,
    checker: _E2EFakeChecker,
    req: VerificationRequest,
    *,
    mode: Any = "reuse",
) -> AssessmentResult:
    limits = Limits(work=100_000, transient_bytes=4 * 1024 * 1024, seconds=30.0)
    with DiskCheckStore(root) as store:
        engine = LocalEngine(checker=checker, limits=limits, store=store)
        with engine.operation() as verifier:
            out = verifier.verify(req, mode=mode)
        engine.close()
    assert isinstance(out, AssessmentResult)
    return out


def test_e2e_local_engine_warm_reuse_replay_and_durable_dispute_across_restart(
    tmp_path: Path,
) -> None:
    root = tmp_path / "e2e_engine"
    _, req = _e2e_request()

    c1 = _E2EFakeChecker()
    assert _run_engine_verify(root, c1, req, mode="reuse").status is AssessmentStatus.VERIFIED
    assert set(c1.compile_calls) == {Ref("d"), Ref("c"), Ref("p")}

    c2 = _E2EFakeChecker(forbid_compile=True)
    assert _run_engine_verify(root, c2, req, mode="reuse").status is AssessmentStatus.VERIFIED
    assert c2.compile_calls == [] and c2.replay_calls == []
    assert _run_engine_verify(root, c2, req, mode="replay").status is AssessmentStatus.VERIFIED
    assert c2.compile_calls == [] and set(c2.replay_calls) == {Ref("d"), Ref("c"), Ref("p")}

    c3 = _E2EFakeChecker(variant=b"v2-conflict")
    out3 = _run_engine_verify(root, c3, req, mode="rebuild_closure")
    assert out3.status is AssessmentStatus.UNVERIFIABLE

    c4 = _E2EFakeChecker(forbid_compile=True)
    assert _run_engine_verify(root, c4, req, mode="reuse").status is AssessmentStatus.UNVERIFIABLE
    assert c4.compile_calls == []


# --- Group 6: Adversarial regression tests ---


def _make_pausing_budget(pause_on_call: int) -> tuple[Budget, threading.Event, threading.Event]:
    in_pause, resume = threading.Event(), threading.Event()
    calls = 0

    def _clock() -> float:
        nonlocal calls
        calls += 1
        if calls == pause_on_call:
            in_pause.set()
            assert resume.wait(timeout=5.0)
        return 0.0

    budget = Budget(Limits(work=10, transient_bytes=4096, seconds=30.0), _clock=_clock)
    return budget, in_pause, resume


def test_aba_eviction_unlink_runs_under_store_lock_preventing_live_blob_deletion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "aba_unlink"
    payload = b"aba-shared-payload-bytes"
    k1, k2, k3 = CheckKey(b"k1"), CheckKey(b"k2"), CheckKey(b"k3")
    r1, r2, r3 = (
        _checked(b"1", b"t", payload),
        _checked(b"2", b"t", b"other-evictor"),
        _checked(b"3", b"t", payload),
    )
    with DiskCheckStore(root, max_bytes=4096, max_entries=1) as store:
        store.commit(k1, r1, budget=_budget())
        in_unlink, allow_unlink = threading.Event(), threading.Event()
        lock_states: list[bool] = []
        orig_unlink = type(store._state.blobs).unlink_blob

        def _traced_unlink(blob_self: Any, sha256: str) -> None:
            if blob_self is store._state.blobs:
                lock_states.append(store._state.lock.locked())
                in_unlink.set()
                assert allow_unlink.wait(timeout=5.0)
            orig_unlink(blob_self, sha256)

        monkeypatch.setattr(type(store._state.blobs), "unlink_blob", _traced_unlink)
        t_evict = threading.Thread(target=lambda: store.commit(k2, r2, budget=_budget()))
        t_evict.start()
        assert in_unlink.wait(timeout=5.0)
        t_recommit = threading.Thread(target=lambda: store.commit(k3, r3, budget=_budget()))
        t_recommit.start()
        allow_unlink.set()
        t_evict.join(timeout=10.0)
        t_recommit.join(timeout=10.0)
        assert lock_states == [True, True]
        assert _blob_path(root, payload).exists()
        assert _peek(store, k3) == r3


def test_cas_commit_heals_same_size_bitflip_and_pinned_sibling_repro(tmp_path: Path) -> None:
    payload = b"cas-bitflip-payload-0123456789"
    k1, k2 = CheckKey(b"k1"), CheckKey(b"k2")
    r1, r2 = _checked(b"1", b"t", payload), _checked(b"2", b"t", payload)

    r1_root = tmp_path / "cas_repro1"
    with DiskCheckStore(r1_root, max_bytes=4096, max_entries=8) as store:
        store.commit(k1, r1, budget=_budget())
        _tamper_blob(_blob_path(r1_root, payload), payload, "bitflip")
        assert store.commit(k2, r2, budget=_budget()) == r2
        assert _peek(store, k2) == r2
        assert _peek(store, k1) == r1

    r2_root = tmp_path / "cas_repro2"
    with DiskCheckStore(r2_root, max_bytes=4096, max_entries=8) as store:
        store.commit(k1, r1, budget=_budget())
        store.commit(k2, r2, budget=_budget())
        with store.pin(k2, budget=_budget()) as held:
            assert held == r2
            _tamper_blob(_blob_path(r2_root, payload), payload, "bitflip")
            assert store.commit(k1, r1, budget=_budget()) == r1
            assert _peek(store, k1) == r1
            assert _peek(store, k2) == r2


@pytest.mark.parametrize("tamper", ["bitflip", "delete"])
def test_matching_commit_on_pinned_corrupt_key_heals_in_place(tmp_path: Path, tamper: str) -> None:
    root = tmp_path / f"pinned_heal_{tamper}"
    payload = b"pinned-self-heal-payload"
    key = CheckKey(b"k")
    rec = _checked(b"1", b"t", payload)
    diff_bundle = _checked(b"1", b"t", b"different-bundle-bytes!!")
    with DiskCheckStore(root, max_bytes=4096, max_entries=8) as store:
        store.commit(key, rec, budget=_budget())
        with store.pin(key, budget=_budget()) as held:
            assert held == rec
            _tamper_blob(_blob_path(root, payload), payload, tamper)
            assert store.commit(key, diff_bundle, budget=_budget()) == diff_bundle
            assert store.commit(key, rec, budget=_budget()) == rec
            assert _peek(store, key) == rec
        assert _peek(store, key) == rec


def test_matching_commit_does_not_refresh_lru_on_unrelated_replacement(tmp_path: Path) -> None:
    root = tmp_path / "stale_lru"
    k1, k2, k3 = CheckKey(b"k1"), CheckKey(b"k2"), CheckKey(b"k3")
    orig, repl = _checked(b"orig", b"t", b"orig-bundle"), _checked(b"repl", b"t", b"repl-bundle")
    k2_rec, k3_rec = _checked(b"2", b"t", b"b2"), _checked(b"3", b"t", b"b3")
    with DiskCheckStore(root, max_bytes=4096, max_entries=2) as store:
        store.commit(k1, orig, budget=_budget())
        store.commit(k2, k2_rec, budget=_budget())
        pause_budget, in_read, resume_read = _make_pausing_budget(3)
        t_match = threading.Thread(
            target=lambda: store.commit(k1, _checked(b"orig", b"t", b"dup"), budget=pause_budget)
        )
        t_match.start()
        assert in_read.wait(timeout=5.0)
        store.commit(k3, k3_rec, budget=_budget())
        store.commit(k1, repl, budget=_budget())
        assert _peek(store, k3) == k3_rec
        resume_read.set()
        t_match.join(timeout=10.0)
        store.commit(CheckKey(b"k4"), _checked(b"4", b"t", b"b4"), budget=_budget())
        assert _peek(store, k1) is None
        assert _peek(store, k3) == k3_rec


def test_insert_record_rollback_preserves_live_cas_blob(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "rollback_cas"
    payload = b"shared-live-blob-rollback"
    k1, k2 = CheckKey(b"k1"), CheckKey(b"k2")
    r1, r2 = _checked(b"1", b"t", payload), _checked(b"2", b"t", payload)
    with DiskCheckStore(root, max_bytes=4096, max_entries=8) as store:
        store.commit(k1, r1, budget=_budget())
        _tamper_blob(_blob_path(root, payload), payload, "bitflip")

        def _boom(*_args: object, **_kwargs: object) -> tuple[str, ...]:
            raise sqlite3.OperationalError("simulated disk full")

        monkeypatch.setattr(type(store._state.index), "insert_record", _boom)
        with pytest.raises(sqlite3.OperationalError, match="simulated disk full"):
            store.commit(k2, r2, budget=_budget())
        assert _blob_path(root, payload).exists()
        assert _peek(store, k1) == r1


def test_stale_corrupt_pin_does_not_purge_concurrently_healed_inode(tmp_path: Path) -> None:
    root = tmp_path / "stale_inode"
    payload = b"healed-inode-payload-01234"
    k1, k2 = CheckKey(b"k1"), CheckKey(b"k2")
    r1, r2 = _checked(b"1", b"t", payload), _checked(b"2", b"t", payload)
    with DiskCheckStore(root, max_bytes=4096, max_entries=8) as store:
        store.commit(k1, r1, budget=_budget())
        _tamper_blob(_blob_path(root, payload), payload, "bitflip")
        pause_budget, in_read, resume_read = _make_pausing_budget(3)
        seen_box: list[object] = []

        def _pin_old() -> None:
            with store.pin(k1, budget=pause_budget) as seen:
                seen_box.append(seen)

        t_pin = threading.Thread(target=_pin_old)
        t_pin.start()
        assert in_read.wait(timeout=5.0)
        assert store.commit(k2, r2, budget=_budget()) == r2
        resume_read.set()
        t_pin.join(timeout=10.0)
        assert seen_box == [None]
        assert _peek(store, k1) == r1
        assert _peek(store, k2) == r2


def test_pinned_heal_detects_concurrent_contradicting_verdict_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, payload = tmp_path / "pinned_heal_swap", b"shared-payload-verdict-swap"
    kx, k_evict = CheckKey(b"kx"), CheckKey(b"k_evict")
    r1, r2 = _checked(b"v1", b"t", payload), _checked(b"v2", b"t", payload)
    with DiskCheckStore(root, max_bytes=4096, max_entries=1) as store:
        store.commit(kx, r1, budget=_budget())
        in_stage, resume_stage = threading.Event(), threading.Event()
        orig_stage, hook_active = type(store._state.blobs).stage_blob, True

        def _pausing_stage(blob_self: Any, sha: str, bundle: Bundle, budget: Budget) -> Path:
            nonlocal hook_active
            staged = orig_stage(blob_self, sha, bundle, budget)
            if hook_active and blob_self is store._state.blobs:
                hook_active = False
                in_stage.set()
                assert resume_stage.wait(timeout=5.0)
            return staged

        monkeypatch.setattr(type(store._state.blobs), "stage_blob", _pausing_stage)
        out_box: list[object] = []
        with store.pin(kx, budget=_budget()) as held:
            assert held == r1
            _blob_path(root, payload).unlink()
            t_heal = threading.Thread(
                target=lambda: out_box.append(store.commit(kx, r1, budget=_budget()))
            )
            t_heal.start()
            assert in_stage.wait(timeout=5.0)
        store.commit(k_evict, _checked(b"e", b"t", b"evictor"), budget=_budget())
        store.commit(kx, r2, budget=_budget())
        resume_stage.set()
        t_heal.join(timeout=10.0)
        assert out_box == [Dispute(first=r2.checked, second=r1.checked)]
        assert _peek(store, kx) == out_box[0]


def test_dropped_store_with_live_pin_keeps_resources_open_until_pin_gc(tmp_path: Path) -> None:
    root = tmp_path / "live_pin_gc"
    key = CheckKey(b"k")
    rec = _checked(b"i", b"t", b"survives-store-gc")
    with DiskCheckStore(root, max_bytes=4096, max_entries=8) as seed:
        assert seed.commit(key, rec, budget=_budget()) == rec

    pin_cm: AbstractContextManager[object] | None = DiskCheckStore(root).pin(key, budget=_budget())
    gc.collect()
    # Store wrapper was collected, yet _DiskState stays alive while pin_cm exists.
    with pytest.raises(BlockingIOError):
        DiskCheckStore(root)
    assert pin_cm is not None
    with pin_cm as seen:
        assert seen == rec
        with pytest.raises(BlockingIOError):
            DiskCheckStore(root)
    pin_cm = None
    gc.collect()
    with DiskCheckStore(root) as reopened:
        assert _peek(reopened, key) == rec


def test_empty_bundle_retry_respects_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import discovery_net.verification_v2.storage._disk_commit as disk_commit

    root = tmp_path / "empty_retry"
    key = CheckKey(b"empty")
    empty_rec = _checked(b"i", b"t", b"")
    with DiskCheckStore(root, max_bytes=4096, max_entries=8) as store:
        monkeypatch.setattr(
            disk_commit,
            "_try_cas_or_stage_step",
            lambda _state, _pending, _budget: disk_commit._COMMIT_RETRY,
        )
        with pytest.raises(BudgetExceeded) as work_err:
            store.commit(key, empty_rec, budget=_budget(work=2))
        assert work_err.value.cause == "work"

        ticks = 0

        def _advancing_clock() -> float:
            nonlocal ticks
            ticks += 1
            return 0.0 if ticks <= 2 else 100.0

        deadline_budget = Budget(
            Limits(work=100, transient_bytes=4096, seconds=10.0), _clock=_advancing_clock
        )
        with pytest.raises(BudgetExceeded) as dl_err:
            store.commit(key, empty_rec, budget=deadline_budget)
        assert dl_err.value.cause == "deadline"
