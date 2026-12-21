"""Tests for verification_v2.storage.MemoryCheckStore and isolation invariants."""

from __future__ import annotations

import ast
import inspect
import subprocess
import sys
import threading
import tracemalloc
from collections.abc import Callable
from contextlib import AbstractContextManager, suppress
from importlib.util import resolve_name
from pathlib import Path
from types import FrameType
from typing import Any

import pytest

from discovery_net.verification_v2 import storage as storage_module
from discovery_net.verification_v2.budget import Budget, BudgetExceeded, Limits
from discovery_net.verification_v2.checking.backends import (
    Bundle,
    CheckedBundle,
    CheckKey,
    Dispute,
)
from discovery_net.verification_v2.models import Checked, Rejected
from discovery_net.verification_v2.storage import MemoryCheckStore
from tests.check_store_contract import CheckStoreContractTests, StoreFactory

_ALLOWED_INTERNAL = frozenset(
    {
        "discovery_net.verification_v2.budget",
        "discovery_net.verification_v2.checking.backends",
        "discovery_net.verification_v2.models",
        "discovery_net.verification_v2.storage._accounting",
        "discovery_net.verification_v2.storage._disk",
        "discovery_net.verification_v2.storage._disk_blobs",
        "discovery_net.verification_v2.storage._disk_commit",
        "discovery_net.verification_v2.storage._disk_index",
        "discovery_net.verification_v2.storage._disk_schema",
        "discovery_net.verification_v2.storage._eviction",
        "discovery_net.verification_v2.storage._memory",
    }
)

_ISOLATION_SCRIPT = """
import importlib.util
import sys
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

v2_pkg = types.ModuleType("_v2_iso")
v2_pkg.__path__ = [str(v2_dir)]
sys.modules["_v2_iso"] = v2_pkg

checking_pkg = types.ModuleType("_v2_iso.checking")
checking_pkg.__path__ = [str(v2_dir / "checking")]
sys.modules["_v2_iso.checking"] = checking_pkg

budget_mod = load("_v2_iso.budget", v2_dir / "budget.py")
models_mod = load("_v2_iso.models", v2_dir / "models.py")
backends_mod = load("_v2_iso.checking.backends", v2_dir / "checking" / "backends.py")

storage_pkg = types.ModuleType("_v2_iso.storage")
storage_pkg.__path__ = [str(v2_dir / "storage")]
sys.modules["_v2_iso.storage"] = storage_pkg

load("_v2_iso.storage._accounting", v2_dir / "storage" / "_accounting.py")
load("_v2_iso.storage._eviction", v2_dir / "storage" / "_eviction.py")
load("_v2_iso.storage._memory", v2_dir / "storage" / "_memory.py")
load("_v2_iso.storage._disk_blobs", v2_dir / "storage" / "_disk_blobs.py")
load("_v2_iso.storage._disk_schema", v2_dir / "storage" / "_disk_schema.py")
load("_v2_iso.storage._disk_index", v2_dir / "storage" / "_disk_index.py")
load("_v2_iso.storage._disk_commit", v2_dir / "storage" / "_disk_commit.py")
load("_v2_iso.storage._disk", v2_dir / "storage" / "_disk.py")
storage_mod = load("_v2_iso.storage", v2_dir / "storage" / "__init__.py")

store = storage_mod.MemoryCheckStore(max_bytes=1024, max_entries=4)
budget = budget_mod.Budget(budget_mod.Limits(work=100, transient_bytes=1024, seconds=30.0))
key = backends_mod.CheckKey(b"k")
rec = backends_mod.CheckedBundle(
    models_mod.Checked(b"i", b"t"),
    backends_mod.Bundle(b"payload"),
)
assert store.commit(key, rec, budget=budget) == rec
with store.pin(key, budget=budget) as seen:
    assert seen == rec
dispute = store.commit(key, models_mod.Rejected("conflict"), budget=budget)
assert isinstance(dispute, backends_mod.Dispute)

for mod_name in list(sys.modules):
    top = mod_name.split(".")[0]
    if top in {"_v2_iso", "builtins"} or top in sys.stdlib_module_names:
        continue
    assert top in {"__main__", "_frozen_importlib", "_frozen_importlib_external"}, mod_name
"""


def _budget(work: int = 1000) -> Budget:
    return Budget(Limits(work=work, transient_bytes=1024, seconds=30.0))


class TestMemoryCheckStoreContract(CheckStoreContractTests):
    """Runs the shared ``CheckStore`` contract against ``MemoryCheckStore``."""

    @pytest.fixture
    def make_store(self) -> StoreFactory:
        return MemoryCheckStore


@pytest.mark.parametrize("bad_value", [0, -1, -100, True, False])
def test_constructor_rejects_non_positive_or_bool_limits(bad_value: int) -> None:
    with pytest.raises(ValueError, match="max_bytes"):
        MemoryCheckStore(max_bytes=bad_value)
    with pytest.raises(ValueError, match="max_entries"):
        MemoryCheckStore(max_entries=bad_value)


def test_memory_store_accepts_large_unbounded_positive_limits() -> None:
    store = MemoryCheckStore(max_bytes=1 << 64, max_entries=1 << 64)
    key = CheckKey(b"huge-limit")
    rec = CheckedBundle(Checked(b"i", b"t"), Bundle(b"ok"))
    assert store.commit(key, rec, budget=_budget()) is rec
    with store.pin(key, budget=_budget()) as seen:
        assert seen is rec


def test_constructor_defaults_and_keyword_only() -> None:
    sig = inspect.signature(MemoryCheckStore.__init__)
    params = sig.parameters
    assert params["max_bytes"].kind is inspect.Parameter.KEYWORD_ONLY
    assert params["max_entries"].kind is inspect.Parameter.KEYWORD_ONLY
    assert params["max_bytes"].default == 64 * 1024 * 1024
    assert params["max_entries"].default == 65_536
    with pytest.raises(TypeError):
        MemoryCheckStore(1024)  # type: ignore[call-arg]


def test_public_surface_and_no_shadowing_stub() -> None:
    storage_dir = Path(__file__).resolve().parents[1] / "src/discovery_net/verification_v2/storage"
    assert not (storage_dir / "__init__.pyi").exists()
    assert storage_module.__all__ == ["DiskCheckStore", "MemoryCheckStore"]
    public_attrs = {name for name in dir(MemoryCheckStore) if not name.startswith("_")}
    assert public_attrs == {"commit", "pin"}
    store = MemoryCheckStore()
    assert not hasattr(store, "__dict__")
    cm = store.pin(CheckKey(b"k"), budget=_budget())
    assert isinstance(cm, AbstractContextManager)


def _assert_dispute_utf8_sizing(ck: CheckKey) -> None:
    # Dispute exact sizing: key(2) + inst(3) + type(4) + cause_utf8(4) = 13B.
    # Use a 2B bundle so initial ck(11B) + sib(7B) = 18B fits before promotion.
    cb_small = CheckedBundle(Checked(b"iii", b"tttt"), Bundle(b"bb"))
    sib_key = CheckKey(b"s")
    sib = Rejected("z" * 6)  # 1 + 6 = 7B -> fits with 13B dispute in 20B, not in 19B
    s_fit = MemoryCheckStore(max_bytes=20, max_entries=4)
    s_fit.commit(ck, cb_small, budget=_budget())
    s_fit.commit(sib_key, sib, budget=_budget())
    assert isinstance(s_fit.commit(ck, Rejected("éé"), budget=_budget()), Dispute)
    with s_fit.pin(sib_key, budget=_budget()) as seen:
        assert seen == sib
    s_tight = MemoryCheckStore(max_bytes=19, max_entries=4)
    s_tight.commit(ck, cb_small, budget=_budget())
    s_tight.commit(sib_key, sib, budget=_budget())
    assert isinstance(s_tight.commit(ck, Rejected("éé"), budget=_budget()), Dispute)
    with s_tight.pin(sib_key, budget=_budget()) as seen:
        assert seen is None


def test_utf8_and_exact_logical_byte_sizing() -> None:
    # "é" is 2 UTF-8 bytes; "🔥" is 4 UTF-8 bytes.
    key = CheckKey(b"k")
    rec = Rejected("é" * 10 + "🔥" * 5)  # 20 + 20 = 40 bytes (15 chars)
    exact = len(key) + 40
    tight = MemoryCheckStore(max_bytes=exact - 1, max_entries=4)
    assert tight.commit(key, rec, budget=_budget()) is rec
    with tight.pin(key, budget=_budget()) as seen:
        assert seen is None
    fit = MemoryCheckStore(max_bytes=exact, max_entries=4)
    assert fit.commit(key, rec, budget=_budget()) == rec
    with fit.pin(key, budget=_budget()) as seen:
        assert seen == rec

    # CheckedBundle exact sizing: key(2) + inst(3) + type(4) + bundle(10) = 19B.
    ck = CheckKey(b"ck")
    cb = CheckedBundle(Checked(b"iii", b"tttt"), Bundle(b"b" * 10))
    cb_fit = MemoryCheckStore(max_bytes=19, max_entries=4)
    assert cb_fit.commit(ck, cb, budget=_budget()) == cb
    cb_tight = MemoryCheckStore(max_bytes=18, max_entries=4)
    assert cb_tight.commit(ck, cb, budget=_budget()) is cb
    with cb_tight.pin(ck, budget=_budget()) as seen:
        assert seen is None
    _assert_dispute_utf8_sizing(ck)


def test_dispute_promotion_releases_256kib_bundle_memory() -> None:
    store = MemoryCheckStore(max_bytes=1024 * 1024, max_entries=4)
    key = CheckKey(b"heavy")
    tracemalloc.start()
    try:
        before, _ = tracemalloc.get_traced_memory()
        payload = Bundle(bytes(bytearray(256 * 1024)))
        base_refs = sys.getrefcount(payload)
        record = CheckedBundle(Checked(b"i", b"t"), payload)
        assert store.commit(key, record, budget=_budget()) is record
        assert sys.getrefcount(payload) == base_refs + 1
        dispute = store.commit(key, Rejected("bad"), budget=_budget())
        assert isinstance(dispute, Dispute)
        del record
        assert sys.getrefcount(payload) == base_refs
        del payload
        after, _ = tracemalloc.get_traced_memory()
        assert after - before < 16 * 1024
    finally:
        tracemalloc.stop()


def _make_barrier_tracer(
    target_func_name: str, trace_barrier: threading.Barrier
) -> Callable[[FrameType, str, Any], Any]:
    triggered = threading.local()

    def _tracer(frame: FrameType, event: str, _arg: Any) -> Any:
        if (
            event == "line"
            and frame.f_code.co_name == target_func_name
            and frame.f_code.co_filename.endswith("_memory.py")
            and not getattr(triggered, "done", False)
        ):
            triggered.done = True
            with suppress(threading.BrokenBarrierError):
                trace_barrier.wait(timeout=2.0)
        return _tracer

    return _tracer


def _run_traced_threads(
    thread_count: int,
    target_func_name: str,
    action: Callable[[], None],
) -> None:
    barrier = threading.Barrier(thread_count)
    trace_barrier = threading.Barrier(thread_count)

    def _worker() -> None:
        barrier.wait(timeout=5.0)
        sys.settrace(_make_barrier_tracer(target_func_name, trace_barrier))
        try:
            action()
        finally:
            sys.settrace(None)

    prev_interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        threads = [threading.Thread(target=_worker) for _ in range(thread_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5.0)
            assert not thread.is_alive()
    finally:
        sys.setswitchinterval(prev_interval)


def _enter_pin_once(
    pin_cm: AbstractContextManager[object],
    lock: threading.Lock,
    outcomes: list[str],
) -> None:
    try:
        with pin_cm, lock:
            outcomes.append("entered")
    except RuntimeError:
        with lock:
            outcomes.append("runtime_error")
    except BudgetExceeded:
        with lock:
            outcomes.append("budget_exceeded")


def _assert_single_enter_round(store: MemoryCheckStore, key: CheckKey) -> None:
    budget = _budget(work=10)
    pin_cm = store.pin(key, budget=budget)
    outcomes: list[str] = []
    lock = threading.Lock()
    _run_traced_threads(4, "__enter__", lambda: _enter_pin_once(pin_cm, lock, outcomes))
    assert outcomes.count("entered") == 1
    assert outcomes.count("runtime_error") == 3
    assert "budget_exceeded" not in outcomes
    budget.charge(9)
    with pytest.raises(BudgetExceeded):
        budget.charge(1)


def test_deterministic_trace_same_pin_enter_race() -> None:
    store = MemoryCheckStore(max_bytes=1024, max_entries=4)
    key = CheckKey(b"k")
    rec = CheckedBundle(Checked(b"i", b"t"), Bundle(b"b"))
    store.commit(key, rec, budget=_budget())
    for _ in range(10):
        _assert_single_enter_round(store, key)


def test_deterministic_trace_same_pin_exit_race_never_underflows() -> None:
    store = MemoryCheckStore(max_bytes=1024, max_entries=1)
    key = CheckKey(b"k")
    rec = CheckedBundle(Checked(b"i", b"t"), Bundle(b"b"))
    store.commit(key, rec, budget=_budget())
    with store.pin(key, budget=_budget()):
        pin_cm = store.pin(key, budget=_budget())
        pin_cm.__enter__()

        def _exit_once() -> None:
            pin_cm.__exit__(None, None, None)

        _run_traced_threads(4, "__exit__", _exit_once)
        store.commit(CheckKey(b"evictor"), rec, budget=_budget())
        with store.pin(key, budget=_budget()) as seen:
            assert seen == rec
    store.commit(CheckKey(b"evictor"), rec, budget=_budget())
    with store.pin(key, budget=_budget()) as seen:
        assert seen is None


def _run_unlocked_clock_check(
    store: MemoryCheckStore,
    inner_key: CheckKey,
    rec: CheckedBundle,
    action: Callable[[Budget], None],
) -> None:
    armed = threading.Event()
    invoked = threading.Event()
    reentrant_done = threading.Event()
    errors: list[BaseException] = []

    def _reentrant_clock() -> float:
        if armed.is_set() and not invoked.is_set():
            invoked.set()
            assert not store._lock.locked()

            def _inner_commit() -> None:
                try:
                    store.commit(inner_key, rec, budget=_budget())
                except BaseException as err:  # lint-reason: propagate thread assertions to test
                    errors.append(err)
                finally:
                    reentrant_done.set()

            worker = threading.Thread(target=_inner_commit)
            worker.start()
            assert reentrant_done.wait(timeout=3.0)
            worker.join(timeout=3.0)
        return 100.0

    budget = Budget(Limits(work=10, transient_bytes=64, seconds=30.0), _clock=_reentrant_clock)
    assert not invoked.is_set()
    armed.set()
    action(budget)
    assert invoked.is_set()
    assert reentrant_done.is_set()
    assert errors == []
    with store.pin(inner_key, budget=_budget()) as seen:
        assert seen == rec


def test_lock_ordering_never_calls_budget_under_store_lock() -> None:
    store = MemoryCheckStore(max_bytes=1024, max_entries=4)
    key = CheckKey(b"k")
    rec = CheckedBundle(Checked(b"i", b"t"), Bundle(b"b"))

    def _pin_action(budget: Budget) -> None:
        with store.pin(key, budget=budget) as seen:
            assert seen is None

    def _commit_action(budget: Budget) -> None:
        assert store.commit(key, rec, budget=budget) == rec

    _run_unlocked_clock_check(store, CheckKey(b"inner-pin"), rec, _pin_action)
    _run_unlocked_clock_check(store, CheckKey(b"inner-commit"), rec, _commit_action)


def test_oversized_non_ascii_rejected_zero_eviction_and_bounded_alloc() -> None:
    store = MemoryCheckStore(max_bytes=1024, max_entries=4)
    sib_key = CheckKey(b"sib")
    sib_rec = CheckedBundle(Checked(b"s", b"t"), Bundle(b"ok"))
    store.commit(sib_key, sib_rec, budget=_budget())
    huge_key = CheckKey(b"huge")
    huge_rej = Rejected("🔥" * 65_536)
    commit_budget = _budget()
    tracemalloc.start()
    try:
        baseline, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        result = store.commit(huge_key, huge_rej, budget=commit_budget)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert result is huge_rej
    assert peak - baseline < 4_096
    with store.pin(sib_key, budget=_budget()) as seen:
        assert seen is sib_rec
    with store.pin(huge_key, budget=_budget()) as seen:
        assert seen is None


def test_pin_exit_during_budget_charge_closes_cleanly_with_no_leak() -> None:
    store = MemoryCheckStore(max_bytes=1024, max_entries=1)
    key = CheckKey(b"k")
    rec = CheckedBundle(Checked(b"i", b"t"), Bundle(b"b"))
    store.commit(key, rec, budget=_budget())
    armed, in_charge, allow_finish = threading.Event(), threading.Event(), threading.Event()
    errors: list[BaseException] = []

    def _blocking_clock() -> float:
        if armed.is_set():
            in_charge.set()
            assert allow_finish.wait(timeout=3.0)
        return 100.0

    budget = Budget(Limits(work=10, transient_bytes=64, seconds=30.0), _clock=_blocking_clock)
    pin_cm = store.pin(key, budget=budget)
    armed.set()

    def _enter_pin() -> None:
        try:
            pin_cm.__enter__()
        except RuntimeError as err:
            errors.append(err)

    worker = threading.Thread(target=_enter_pin)
    worker.start()
    assert in_charge.wait(timeout=3.0)
    pin_cm.__exit__(None, None, None)
    allow_finish.set()
    worker.join(timeout=3.0)
    assert not worker.is_alive()
    assert len(errors) == 1
    assert isinstance(errors[0], RuntimeError)
    store.commit(CheckKey(b"evictor"), rec, budget=_budget())
    with store.pin(key, budget=_budget()) as seen:
        assert seen is None


def test_pin_exit_before_enter_rejects_enter_with_no_leak() -> None:
    store = MemoryCheckStore(max_bytes=1024, max_entries=1)
    key = CheckKey(b"k")
    rec = CheckedBundle(Checked(b"i", b"t"), Bundle(b"b"))
    store.commit(key, rec, budget=_budget())
    budget = _budget(work=1)
    pin_cm = store.pin(key, budget=budget)
    pin_cm.__exit__(None, None, None)
    with pytest.raises(RuntimeError):
        pin_cm.__enter__()
    budget.charge(1)  # Confirm __enter__ rejected before charging budget.
    store.commit(CheckKey(b"evictor"), rec, budget=_budget())
    with store.pin(key, budget=_budget()) as seen:
        assert seen is None


def test_pin_existing_dispute_skips_pin_counts_and_promoted_pin_cleans_up() -> None:
    store = MemoryCheckStore(max_bytes=1024, max_entries=4)
    key = CheckKey(b"d")
    rec = CheckedBundle(Checked(b"i", b"t"), Bundle(b"b"))
    store.commit(key, rec, budget=_budget())
    with store.pin(key, budget=_budget()):
        assert store._pin_counts == {key: 1}
        assert isinstance(store.commit(key, Rejected("boom"), budget=_budget()), Dispute)
        assert store._pin_counts == {key: 1}
    assert store._pin_counts == {}
    with store.pin(key, budget=_budget()) as seen:
        assert isinstance(seen, Dispute)
        assert store._pin_counts == {}


def _check_import_node(node: ast.Import | ast.ImportFrom, filename: str) -> None:
    package = "discovery_net.verification_v2.storage"
    if isinstance(node, ast.Import):
        for alias in node.names:
            assert alias.name.split(".")[0] in sys.stdlib_module_names, (
                f"{filename} imports {alias.name}"
            )
        return
    if node.level == 0:
        assert node.module is not None
        assert node.module.split(".")[0] in sys.stdlib_module_names, (
            f"{filename} imports {node.module}"
        )
        return
    resolved = resolve_name("." * node.level + (node.module or ""), package)
    assert resolved in _ALLOWED_INTERNAL, f"{filename} imports {resolved}"


def _check_file_imports(py_file: Path) -> None:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import | ast.ImportFrom):
            _check_import_node(node, py_file.name)


def test_memory_store_preserves_object_identity() -> None:
    store = MemoryCheckStore(max_bytes=64, max_entries=4)
    key = CheckKey(b"k")
    first = CheckedBundle(Checked(b"i", b"t"), Bundle(b"original"))
    dup = CheckedBundle(Checked(b"i", b"t"), Bundle(b"replacement"))
    assert store.commit(key, first, budget=_budget()) is first
    assert store.commit(key, dup, budget=_budget()) is first
    with store.pin(key, budget=_budget()) as seen:
        assert seen is first
    huge = CheckedBundle(Checked(b"h", b"t"), Bundle(b"z" * 200))
    assert store.commit(CheckKey(b"over"), huge, budget=_budget()) is huge


def test_storage_import_allowlist() -> None:
    storage_dir = Path(__file__).resolve().parents[1] / "src/discovery_net/verification_v2/storage"
    for py_file in sorted(storage_dir.glob("*.py")):
        _check_file_imports(py_file)


def test_standalone_stdlib_only_isolation() -> None:
    package_root = Path(__file__).resolve().parents[1] / "src" / "discovery_net"
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-c", _ISOLATION_SCRIPT, str(package_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"
