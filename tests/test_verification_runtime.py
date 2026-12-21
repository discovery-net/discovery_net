"""End-to-end and unit tests for discovery_net.verification.runtime."""

import ast
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import FrozenInstanceError, fields
from pathlib import Path
from types import TracebackType
from typing import get_args, get_type_hints

import pytest

import discovery_net.verification as v2
import discovery_net.verification.runtime as rt
from discovery_net.verification import (
    Artifact,
    AssessmentResult,
    AssessmentStatus,
    Axiom,
    Claim,
    Definition,
    Derivation,
    DerivationResult,
    DerivationStatus,
    Discharge,
    InvalidRequest,
    LimitExceeded,
    Limits,
    LocalEngine,
    Proof,
    Ref,
    Refutation,
    Source,
    VerificationContext,
    VerificationRequest,
    Verifier,
)
from discovery_net.verification.budget import Budget, BudgetExceeded
from discovery_net.verification.checking.backends import (
    Bundle,
    CheckedBundle,
    CheckKey,
    CheckRequest,
    CheckStore,
    CompileResult,
    Dispute,
    Record,
    ReplayResult,
)
from discovery_net.verification.models import Checked, Incomplete, Rejected
from discovery_net.verification.runtime._execution import TargetStatus
from discovery_net.verification.runtime._selector import _PremiseResolver, _SequentialSelector
from discovery_net.verification.storage import MemoryCheckStore

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_ROOT = _REPO_ROOT / "src"
_TC = "leanprover/lean4:v4.12.0"
_STD_LIMITS = Limits(work=100_000, transient_bytes=8_000_000, seconds=10.0)


def _mod_file(name: str) -> str:
    safe = name.replace("-", "_").replace(".", "_")
    if not safe or safe[0].isdigit():
        safe = f"M_{safe}"
    if safe.lower() in {"init", "std", "lean", "lake", "mathlib"}:
        safe = f"Art_{safe}"
    return f"{safe}.lean"


def _src(name: str, *, content: bytes = b"def x := 1\n", path: str | None = None) -> Source:
    return Source(path=path if path is not None else _mod_file(name), content=content)


def _defn(
    name: str,
    *,
    deps: tuple[str, ...] = (),
    toolchain: str = _TC,
    sources: tuple[Source, ...] | None = None,
) -> Definition:
    srcs = sources if sources is not None else (_src(name),)
    return Definition(
        ref=Ref(name),
        toolchain=toolchain,
        entrypoint=srcs[0].path,
        sources=srcs,
        dependencies=tuple(Ref(d) for d in deps),
    )


def _claim(
    name: str,
    *,
    deps: tuple[str, ...] = (),
    toolchain: str = _TC,
    sources: tuple[Source, ...] | None = None,
) -> Claim:
    srcs = sources if sources is not None else (_src(name),)
    return Claim(
        ref=Ref(name),
        toolchain=toolchain,
        entrypoint=srcs[0].path,
        sources=srcs,
        declaration=f"decl_{name.replace('-', '_')}",
        dependencies=tuple(Ref(d) for d in deps),
    )


def _axiom(name: str, *, deps: tuple[str, ...] = ()) -> Axiom:
    src = _src(name)
    return Axiom(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=src.path,
        sources=(src,),
        declaration=f"ax_{name.replace('-', '_')}",
        dependencies=tuple(Ref(d) for d in deps),
    )


def _proof(
    name: str,
    *,
    target: str | None = None,
    assumptions: tuple[str, ...] = (),
    deps: tuple[str, ...] = (),
    sources: tuple[Source, ...] | None = None,
) -> Proof:
    srcs = sources if sources is not None else (_src(name),)
    return Proof(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=srcs[0].path,
        sources=srcs,
        declaration=f"pf_{name.replace('-', '_')}",
        dependencies=tuple(Ref(d) for d in deps),
        assumptions=tuple(Ref(a) for a in assumptions),
        target=Ref(target) if target is not None else None,
    )


def _refut(
    name: str,
    target: str,
    *,
    assumptions: tuple[str, ...] = (),
    deps: tuple[str, ...] = (),
    sources: tuple[Source, ...] | None = None,
) -> Refutation:
    srcs = sources if sources is not None else (_src(name),)
    return Refutation(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=srcs[0].path,
        sources=srcs,
        declaration=f"rf_{name.replace('-', '_')}",
        target=Ref(target),
        dependencies=tuple(Ref(d) for d in deps),
        assumptions=tuple(Ref(a) for a in assumptions),
    )


def _req(artifacts: tuple[Artifact, ...], root: str) -> VerificationRequest:
    return VerificationRequest(context=VerificationContext(artifacts), root=Ref(root))


def _ok_bundle(req: CheckRequest) -> CheckedBundle:
    tag = req.artifact.entrypoint.encode("utf-8")
    return CheckedBundle(Checked(b"i:" + tag, b"t:" + tag), Bundle(b"b:" + tag))


class _FakeChecker:
    def __init__(
        self,
        *,
        policy_fingerprint: bytes = b"runtime-test-policy-v1",
        compile_fn: Callable[[CheckRequest, Budget], CompileResult] | None = None,
        replay_fn: Callable[[CheckRequest, Bundle, Budget], ReplayResult] | None = None,
        forbid_compile: bool = False,
    ) -> None:
        self._fingerprint = policy_fingerprint
        self._compile_fn = compile_fn
        self._replay_fn = replay_fn
        self._forbid_compile = forbid_compile
        self._lock = threading.Lock()
        self.compile_calls: list[Ref] = []
        self.replay_calls: list[Ref] = []
        self.in_flight = 0
        self.max_in_flight = 0

    @property
    def policy_fingerprint(self) -> bytes:
        return self._fingerprint

    def _enter(self, calls: list[Ref], ref: Ref) -> None:
        with self._lock:
            calls.append(ref)
            self.in_flight += 1
            self.max_in_flight = max(self.max_in_flight, self.in_flight)

    def _exit(self) -> None:
        with self._lock:
            self.in_flight -= 1

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CompileResult:
        if self._forbid_compile:
            raise AssertionError(f"compile_and_check forbidden for {request.artifact.ref!r}")
        self._enter(self.compile_calls, request.artifact.ref)
        try:
            if self._compile_fn is not None:
                return self._compile_fn(request, budget)
            return _ok_bundle(request)
        finally:
            self._exit()

    def replay(self, request: CheckRequest, bundle: Bundle, *, budget: Budget) -> ReplayResult:
        self._enter(self.replay_calls, request.artifact.ref)
        try:
            if self._replay_fn is not None:
                return self._replay_fn(request, bundle, budget)
            return _ok_bundle(request).checked
        finally:
            self._exit()


class _CountingPin:
    def __init__(
        self, store: "_CountingStore", inner: AbstractContextManager[Record | Dispute | None]
    ) -> None:
        self._store = store
        self._inner = inner

    def __enter__(self) -> Record | Dispute | None:
        value = self._inner.__enter__()
        with self._store._lock:
            self._store.open_pins += 1
            self._store.pin_enters += 1
            self._store.max_open_pins = max(self._store.max_open_pins, self._store.open_pins)
        return value

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        try:
            self._inner.__exit__(exc_type, exc_value, traceback)
        finally:
            with self._store._lock:
                self._store.open_pins -= 1
                self._store.pin_exits += 1


class _CountingStore:
    def __init__(self, inner: MemoryCheckStore | None = None) -> None:
        self._inner = inner if inner is not None else MemoryCheckStore()
        self._lock = threading.Lock()
        self.open_pins = 0
        self.max_open_pins = 0
        self.pin_enters = 0
        self.pin_exits = 0
        self.commit_count = 0
        self.committed_records: dict[CheckKey, Record | Dispute] = {}

    def pin(
        self, key: CheckKey, *, budget: Budget
    ) -> AbstractContextManager[Record | Dispute | None]:
        return _CountingPin(self, self._inner.pin(key, budget=budget))

    def commit(self, key: CheckKey, record: Record, *, budget: Budget) -> Record | Dispute:
        result = self._inner.commit(key, record, budget=budget)
        with self._lock:
            self.commit_count += 1
            self.committed_records[key] = result
        return result

    def assert_balanced(self) -> None:
        assert self.open_pins == 0
        assert self.pin_enters == self.pin_exits


def _engine(
    checker: _FakeChecker | None = None,
    *,
    store: CheckStore | None = None,
    limits: Limits = _STD_LIMITS,
    attempt_limits: Limits | None = None,
) -> tuple[LocalEngine, _FakeChecker, _CountingStore]:
    chk = checker if checker is not None else _FakeChecker()
    st = store if isinstance(store, _CountingStore) else _CountingStore()
    actual_store = store if store is not None else st
    return (
        LocalEngine(checker=chk, limits=limits, store=actual_store, attempt_limits=attempt_limits),
        chk,
        st,
    )


def _verify_once(
    request: VerificationRequest,
    *,
    checker: _FakeChecker | None = None,
    store: CheckStore | None = None,
    limits: Limits = _STD_LIMITS,
    attempt_limits: Limits | None = None,
) -> tuple[rt.VerificationOutcome, _FakeChecker, _CountingStore]:
    eng, chk, st = _engine(checker, store=store, limits=limits, attempt_limits=attempt_limits)
    with eng.operation() as verifier:
        outcome = verifier.verify(request)
    st.assert_balanced()
    return outcome, chk, st


# Group 0: Public exports, stub deletion, import hygiene, and stdlib isolation.


def test_public_exports_and_stubs_deleted() -> None:
    pkg_dir = _SRC_ROOT / "discovery_net" / "verification"
    assert not (pkg_dir / "__init__.pyi").exists()
    assert not (pkg_dir / "runtime" / "__init__.pyi").exists()
    expected_rt = {
        "DerivationOutcome",
        "Engine",
        "InvalidRequest",
        "InvalidRequestCause",
        "LimitCause",
        "LimitExceeded",
        "LimitScope",
        "LimitStage",
        "LocalEngine",
        "VerificationObserver",
        "VerificationOutcome",
        "Verifier",
    }
    assert set(rt.__all__) == expected_rt
    expected_v2_additions = {
        "Blocked",
        "Budget",
        "BudgetExceeded",
        "Checked",
        "Incomplete",
        "InvalidRequestCause",
        "LimitCause",
        "LimitScope",
        "LimitStage",
        "LocalEngine",
        "LocalOutcome",
        "Mode",
        "Observation",
        "Rejected",
        "VerificationObserver",
    }
    assert expected_v2_additions <= set(v2.__all__)
    assert v2.__all__ == sorted(v2.__all__)
    assert len(v2.__all__) == 38
    assert "from __future__ import annotations" not in (pkg_dir / "__init__.py").read_text("utf-8")
    assert "from __future__ import annotations" not in (
        pkg_dir / "runtime" / "__init__.py"
    ).read_text("utf-8")


def test_runtime_type_hints_and_literal_contracts() -> None:
    assert get_type_hints(LocalEngine.__init__)
    assert get_type_hints(LocalEngine.operation)
    assert get_type_hints(Verifier.verify)
    assert get_type_hints(Verifier.verify_derivation)
    assert get_type_hints(InvalidRequest)
    assert get_type_hints(LimitExceeded)
    assert get_args(rt.InvalidRequestCause.__value__) == (
        "invalid_ref",
        "duplicate_ref",
        "unknown_root",
        "unknown_derivation_ref",
        "duplicate_discharge",
        "derivation_cycle",
    )
    assert get_args(rt.LimitStage.__value__) == (
        "admission",
        "validation",
        "planning",
        "checking",
        "evaluation",
    )
    assert get_args(rt.LimitScope.__value__) == ("operation", "call")
    assert get_args(rt.LimitCause.__value__) == (
        "work",
        "transient_bytes",
        "deadline",
        "sandbox_unavailable",
    )
    inv = InvalidRequest("invalid_ref")
    lim = LimitExceeded("checking", "call", "work")
    assert not hasattr(inv, "__dict__")
    assert not hasattr(lim, "__dict__")
    assert len(fields(inv)) == 1
    assert len(fields(lim)) == 3
    with pytest.raises(FrozenInstanceError):
        inv.cause = "unknown_root"  # type: ignore[misc]


def _assert_stdlib_imports(tree: ast.AST) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            assert node.module.split(".", 1)[0] in sys.stdlib_module_names
        if isinstance(node, ast.Import):
            assert all(
                alias.name.split(".", 1)[0] in sys.stdlib_module_names for alias in node.names
            )


def test_runtime_import_allowlist_and_zero_cancel() -> None:
    rt_dir = _SRC_ROOT / "discovery_net" / "verification" / "runtime"
    for path in sorted(rt_dir.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        assert "cancel" not in text.lower(), f"unexpected cancel token in {path}"
        _assert_stdlib_imports(ast.parse(text))


_ISO_SCRIPT = """
import importlib.util, sys, types
src = {src_repr}
before = set(sys.modules)
pkg = types.ModuleType("_v2_iso")
pkg.__path__ = [src + "/discovery_net/verification"]
sys.modules["_v2_iso"] = pkg
spec = importlib.util.spec_from_file_location(
    "_v2_iso.runtime", src + "/discovery_net/verification/runtime/__init__.py",
    submodule_search_locations=[src + "/discovery_net/verification/runtime"],
)
mod = importlib.util.module_from_spec(spec)
sys.modules["_v2_iso.runtime"] = mod
spec.loader.exec_module(mod)
from _v2_iso.budget import Limits
from _v2_iso.checking.backends import Bundle, CheckedBundle
from _v2_iso.evaluation import AssessmentResult, AssessmentStatus
from _v2_iso.models import (
    Checked, Claim, Proof, Ref, Source, VerificationContext, VerificationRequest,
)
class Chk:
    policy_fingerprint = b"iso-v1"
    def compile_and_check(self, req, *, budget):
        tag = req.artifact.entrypoint.encode()
        return CheckedBundle(Checked(b"i:" + tag, b"t:" + tag), Bundle(b"b:" + tag))
    def replay(self, req, bundle, *, budget):
        return self.compile_and_check(req, budget=budget).checked
eng = mod.LocalEngine(checker=Chk(), limits=Limits(10_000, 1_000_000, 5.0))
c = Claim(
    ref=Ref("C"), toolchain="tc", entrypoint="C.lean",
    sources=(Source("C.lean", b"def a := 1\\n"),), declaration="dC",
)
p = Proof(
    ref=Ref("P"), toolchain="tc", entrypoint="P.lean",
    sources=(Source("P.lean", b"def b := 1\\n"),), declaration="dP", target=Ref("C"),
)
with eng.operation() as v:
    res = v.verify(VerificationRequest(context=VerificationContext((c, p)), root=Ref("C")))
assert res == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
added = {{m.split(".", 1)[0] for m in set(sys.modules) - before}}
extra = added - set(sys.stdlib_module_names) - {{"_v2_iso"}}
assert not extra, f"non-stdlib imports: {{sorted(extra)}}"
"""


def test_python_isolated_stdlib_only_roundtrip() -> None:
    script = _ISO_SCRIPT.format(src_repr=repr(str(_SRC_ROOT)))
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout


# Group 1: Engine lifecycle, exclusive execution slot, locking, and close().


def test_engine_construction_zero_io_and_empty_fingerprint() -> None:
    eng, chk, st = _engine()
    assert chk.compile_calls == []
    assert chk.replay_calls == []
    assert st.pin_enters == 0
    assert st.commit_count == 0
    with pytest.raises(ValueError, match="policy_fingerprint"):
        LocalEngine(checker=_FakeChecker(policy_fingerprint=b""), limits=_STD_LIMITS)
    c, p = _claim("C"), _proof("P", target="C")
    eng2 = LocalEngine(checker=_FakeChecker(), limits=_STD_LIMITS)
    with eng.operation() as v1, eng2.operation() as v2_handle:
        assert v1.verify(_req((c, p), "C")) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        assert v2_handle.verify(_req((c, p), "C")) == AssessmentResult(
            AssessmentStatus.VERIFIED, (), ()
        )
    assert len(chk.compile_calls) == 2
    st.assert_balanced()


def test_operation_cumulative_budget_and_context_removal() -> None:
    c, p = _claim("C"), _proof("P", target="C")
    eng, chk, st = _engine(limits=Limits(work=350, transient_bytes=2_000_000, seconds=5.0))
    with eng.operation() as v:
        assert v.verify(_req((c, p), "C")) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        before = len(chk.compile_calls)
        assert v.verify(_req((c, p), "C")) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        assert len(chk.compile_calls) == before
        assert v.verify(_req((c,), "C")) == AssessmentResult(AssessmentStatus.WELL_FORMED, (), ())
        outcomes = (v.verify(_req((c, p), "C")) for _ in range(10))
        hit = next((o for o in outcomes if isinstance(o, LimitExceeded)), None)
    assert isinstance(hit, LimitExceeded)
    assert hit.scope == "operation"
    assert hit.cause == "work"
    with eng.operation() as v_fresh:
        assert v_fresh.verify(_req((c, p), "C")) == AssessmentResult(
            AssessmentStatus.VERIFIED, (), ()
        )
    st.assert_balanced()


def test_operation_work_not_refunded_across_calls() -> None:
    c, p = _claim("C"), _proof("P", target="C")
    seen_charges = 0

    def charge_fn(req: CheckRequest, budget: Budget) -> CheckedBundle:
        nonlocal seen_charges
        seen_charges += 1
        budget.charge(80)
        return _ok_bundle(req)

    eng, _chk, st = _engine(
        _FakeChecker(compile_fn=charge_fn),
        limits=Limits(work=320, transient_bytes=2_000_000, seconds=5.0),
    )
    with eng.operation() as v:
        assert v.verify(_req((c, p), "C")) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        res = v.verify(_req((_claim("C2"),), "C2"))
    assert res == LimitExceeded(stage="checking", scope="operation", cause="work")
    assert seen_charges == 3
    st.assert_balanced()


def test_operation_limits_tightening_and_call_limits_isolated() -> None:
    c, p = _claim("C"), _proof("P", target="C")

    def charge_fn(req: CheckRequest, budget: Budget) -> CheckedBundle:
        if req.artifact.ref == Ref("P"):
            budget.charge(120)
        return _ok_bundle(req)

    eng, _chk, st = _engine(
        _FakeChecker(compile_fn=charge_fn),
        limits=Limits(work=500, transient_bytes=2_000_000, seconds=5.0),
    )
    with eng.operation(limits=Limits(work=1_000, transient_bytes=2_000_000, seconds=5.0)) as v:
        tight = Limits(work=100, transient_bytes=2_000_000, seconds=5.0)
        res = v.verify(_req((c, p), "C"), limits=tight)
        assert res == LimitExceeded(stage="checking", scope="call", cause="work")
        assert v.verify(_req((c, p), "C")) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    st.assert_balanced()


def _hold_engine(
    eng: LocalEngine, entered: threading.Event, req: VerificationRequest
) -> tuple[threading.Thread, list[rt.VerificationOutcome]]:
    out: list[rt.VerificationOutcome] = []

    def worker() -> None:
        with eng.operation() as v:
            out.append(v.verify(req))

    t = threading.Thread(target=worker)
    t.start()
    assert entered.wait(timeout=3.0)
    return t, out


def test_cross_thread_wait_succeeds_when_slot_frees() -> None:
    entered = threading.Event()
    release = threading.Event()

    def block_first(req: CheckRequest, _budget: Budget) -> CheckedBundle:
        if req.artifact.ref == Ref("C1"):
            entered.set()
            assert release.wait(timeout=5.0)
        return _ok_bundle(req)

    eng, chk, st = _engine(_FakeChecker(compile_fn=block_first))
    t1, out1 = _hold_engine(eng, entered, _req((_claim("C1"),), "C1"))
    out2: list[rt.VerificationOutcome] = []
    t2_done = threading.Event()

    def worker2() -> None:
        with eng.operation(limits=Limits(10_000, 2_000_000, 5.0)) as v:
            out2.append(v.verify(_req((_claim("C2"),), "C2")))
        t2_done.set()

    t2 = threading.Thread(target=worker2)
    t2.start()
    assert not t2_done.wait(timeout=0.05)
    release.set()
    t1.join(timeout=3.0)
    t2.join(timeout=3.0)
    assert out1 == [AssessmentResult(AssessmentStatus.WELL_FORMED, (), ())]
    assert out2 == [AssessmentResult(AssessmentStatus.WELL_FORMED, (), ())]
    assert chk.max_in_flight == 1
    st.assert_balanced()


def test_cross_thread_wait_times_out_to_admission_limit_exceeded() -> None:
    entered = threading.Event()
    release = threading.Event()

    def block(req: CheckRequest, _budget: Budget) -> CheckedBundle:
        if req.artifact.ref == Ref("C1"):
            entered.set()
            assert release.wait(timeout=5.0)
        return _ok_bundle(req)

    eng, chk, st = _engine(_FakeChecker(compile_fn=block))
    t1, out1 = _hold_engine(eng, entered, _req((_claim("C1"),), "C1"))
    c2, p2 = _claim("C2"), _proof("P2", target="C2")
    with eng.operation(limits=Limits(10_000, 1_000_000, 0.05)) as denied:
        res1 = denied.verify(_req((c2, p2), "C2"))
        res2 = denied.verify_derivation(_req((c2, p2), "C2"), Derivation(Ref("P2")))
    assert res1 == LimitExceeded("admission", "operation", "deadline")
    assert res2 == LimitExceeded("admission", "operation", "deadline")
    with pytest.raises(RuntimeError):
        denied.verify(_req((c2,), "C2"))
    release.set()
    t1.join(timeout=3.0)
    assert out1 == [AssessmentResult(AssessmentStatus.WELL_FORMED, (), ())]
    assert Ref("C2") not in chk.compile_calls
    with eng.operation() as v3:
        assert v3.verify(_req((c2, p2), "C2")) == AssessmentResult(
            AssessmentStatus.VERIFIED, (), ()
        )
    st.assert_balanced()


def test_same_thread_reentry_raises_without_deadlock() -> None:
    eng: LocalEngine | None = None
    reentry_errors: list[Exception] = []

    def check_fn(req: CheckRequest, _budget: Budget) -> CheckedBundle:
        assert eng is not None
        try:
            with eng.operation():
                pass
        except RuntimeError as exc:
            reentry_errors.append(exc)
        return _ok_bundle(req)

    eng, _chk, st = _engine(_FakeChecker(compile_fn=check_fn))
    with eng.operation() as v:
        with pytest.raises(RuntimeError), eng.operation():
            pass
        assert v.verify(_req((_claim("C"),), "C")) == AssessmentResult(
            AssessmentStatus.WELL_FORMED, (), ()
        )
    assert len(reentry_errors) == 1
    with eng.operation() as v2_handle:
        assert v2_handle.verify(_req((_claim("C"),), "C")) == AssessmentResult(
            AssessmentStatus.WELL_FORMED, (), ()
        )
    st.assert_balanced()


def test_close_is_idempotent_wakes_waiters_and_preserves_active_call() -> None:
    entered = threading.Event()
    release = threading.Event()

    def block(req: CheckRequest, _budget: Budget) -> CheckedBundle:
        entered.set()
        assert release.wait(timeout=5.0)
        return _ok_bundle(req)

    eng, _chk, st = _engine(_FakeChecker(compile_fn=block))
    t1, out1 = _hold_engine(eng, entered, _req((_claim("C1"),), "C1"))
    waiter_exc: list[BaseException] = []

    def waiter() -> None:
        try:
            with eng.operation():
                pass
        except RuntimeError as exc:
            waiter_exc.append(exc)

    t2 = threading.Thread(target=waiter)
    t2.start()
    time.sleep(0.03)
    eng.close()
    eng.close()
    t2.join(timeout=3.0)
    assert len(waiter_exc) == 1 and isinstance(waiter_exc[0], RuntimeError)
    with pytest.raises(RuntimeError), eng.operation():
        pass
    release.set()
    t1.join(timeout=3.0)
    assert out1 == [AssessmentResult(AssessmentStatus.WELL_FORMED, (), ())]
    eng.close()
    st.assert_balanced()


def test_post_exit_verifier_and_concurrent_calls_on_one_verifier() -> None:
    eng, chk, st = _engine()
    c, p = _claim("C"), _proof("P", target="C")
    cm = eng.operation()
    with cm as v:
        barrier = threading.Barrier(3)
        results: list[rt.VerificationOutcome] = []

        def run_call() -> None:
            barrier.wait(timeout=3.0)
            results.append(v.verify(_req((c, p), "C")))

        threads = [threading.Thread(target=run_call) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=3.0)
        assert results == [AssessmentResult(AssessmentStatus.VERIFIED, (), ())] * 3
    with pytest.raises(RuntimeError):
        v.verify(_req((c,), "C"))
    with pytest.raises(RuntimeError):
        v.verify_derivation(_req((c, p), "C"), Derivation(Ref("P")))
    with pytest.raises(RuntimeError), cm:
        pass
    assert chk.max_in_flight == 1
    st.assert_balanced()


def test_reentrant_call_on_active_verifier_raises_runtime_error() -> None:
    holder: list[Verifier] = []
    caught: list[RuntimeError] = []

    def cb(req: CheckRequest, _budget: Budget) -> CheckedBundle:
        try:
            holder[0].verify(_req((_claim("C"),), "C"))
        except RuntimeError as exc:
            caught.append(exc)
        return _ok_bundle(req)

    eng, _chk, st = _engine(_FakeChecker(compile_fn=cb))
    with eng.operation() as v:
        holder.append(v)
        assert v.verify(_req((_claim("C"),), "C")) == AssessmentResult(
            AssessmentStatus.WELL_FORMED, (), ()
        )
    assert len(caught) == 1
    st.assert_balanced()


# Group 2: Validation, precedence, mode errors, limits, and planning isolation.


@pytest.mark.parametrize("bad_ref", ["", "   ", "a\x00b", "\ud800", "x" * 513])
def test_invalid_ref_in_request_and_derivation(bad_ref: str) -> None:
    c, p = _claim("C"), _proof("P", target="C")
    eng, chk, st = _engine()
    with eng.operation() as v:
        assert v.verify(_req((c,), bad_ref)) == InvalidRequest("invalid_ref")
        bad_claim = Claim(
            ref=Ref(bad_ref),
            toolchain=_TC,
            entrypoint="B.lean",
            sources=(_src("B"),),
            declaration="d",
        )
        assert v.verify(_req((bad_claim,), "C")) == InvalidRequest("invalid_ref")
        assert v.verify_derivation(_req((c, p), "C"), Derivation(Ref(bad_ref))) == InvalidRequest(
            "invalid_ref"
        )
        for bad_d in (
            Discharge(Ref(bad_ref), Ref("C"), Ref("P")),
            Discharge(Ref("P"), Ref(bad_ref), Ref("P")),
            Discharge(Ref("P"), Ref("C"), Ref(bad_ref)),
        ):
            assert v.verify_derivation(_req((c, p), "C"), Derivation(Ref("P"), (bad_d,))) == (
                InvalidRequest("invalid_ref")
            )
    assert chk.compile_calls == []
    st.assert_balanced()


def test_duplicate_unknown_discharge_and_cycle_precedence() -> None:
    a, b, c = _claim("A"), _claim("B"), _claim("C")
    p1 = _proof("P1", target="C", assumptions=("A",))
    p2 = _proof("P2", target="A", assumptions=("B",))
    eng, chk, st = _engine()
    req = _req((a, b, c, p1, p2), "C")
    with eng.operation() as v:
        assert v.verify(_req((c, _claim("C")), "C")) == InvalidRequest("duplicate_ref")
        assert v.verify(_req((c,), "absent")) == InvalidRequest("unknown_root")
        assert v.verify_derivation(req, Derivation(Ref("absent"))) == InvalidRequest(
            "unknown_derivation_ref"
        )
        assert v.verify_derivation(
            req, Derivation(Ref("P1"), (Discharge(Ref("absent"), Ref("A"), Ref("P2")),))
        ) == InvalidRequest("unknown_derivation_ref")
        dup = (Discharge(Ref("P1"), Ref("A"), Ref("P2")), Discharge(Ref("P1"), Ref("A"), Ref("P2")))
        assert v.verify_derivation(req, Derivation(Ref("P1"), dup)) == InvalidRequest(
            "duplicate_discharge"
        )
        self_cyc = (Discharge(Ref("P1"), Ref("A"), Ref("P1")),)
        assert v.verify_derivation(req, Derivation(Ref("P1"), self_cyc)) == InvalidRequest(
            "derivation_cycle"
        )
        two_cyc = (
            Discharge(Ref("P1"), Ref("A"), Ref("P2")),
            Discharge(Ref("P2"), Ref("B"), Ref("P1")),
        )
        assert v.verify_derivation(req, Derivation(Ref("P1"), two_cyc)) == InvalidRequest(
            "derivation_cycle"
        )
    assert chk.compile_calls == []
    st.assert_balanced()


def test_invalid_mode_raises_value_error() -> None:
    c, p = _claim("C"), _proof("P", target="C")
    eng, chk, st = _engine()
    with eng.operation() as v:
        with pytest.raises(ValueError, match="invalid mode"):
            v.verify(_req((c, p), "C"), mode="bogus")  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="invalid mode"):
            v.verify_derivation(_req((c, p), "C"), Derivation(Ref("P")), mode="bogus")  # type: ignore[arg-type]
        assert v.verify(_req((c, p), "C")) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    assert len(chk.compile_calls) == 2
    st.assert_balanced()


@pytest.mark.parametrize(
    ("limits", "expected_cause"),
    [
        (Limits(work=1, transient_bytes=1_000_000, seconds=5.0), "work"),
        (Limits(work=10_000, transient_bytes=1, seconds=5.0), "transient_bytes"),
    ],
)
def test_validation_stage_limit_exceeded(limits: Limits, expected_cause: rt.LimitCause) -> None:
    eng, chk, st = _engine(limits=_STD_LIMITS)
    with eng.operation() as v:
        res = v.verify(_req((_claim("C"), _proof("P", target="C")), "C"), limits=limits)
    assert res == LimitExceeded("validation", "call", expected_cause)
    assert chk.compile_calls == []
    st.assert_balanced()


def test_planning_checking_and_evaluation_limit_stages() -> None:
    arts: tuple[Artifact, ...] = (_claim("C"), *(_proof(f"p{i}", target="C") for i in range(6)))
    req = _req(arts, "C")
    eng, chk, st = _engine(limits=_STD_LIMITS)
    with eng.operation() as v:
        plan_res = v.verify(req, limits=Limits(work=15, transient_bytes=1_000_000, seconds=5.0))
        assert plan_res == LimitExceeded("planning", "call", "work")
        assert v.verify(req) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        assert chk.compile_calls
    st.assert_balanced()

    def slow_chk(check_req: CheckRequest, budget: Budget) -> CheckedBundle:
        budget.charge(50)
        return _ok_bundle(check_req)

    eng2, _chk2, st2 = _engine(_FakeChecker(compile_fn=slow_chk))
    with eng2.operation() as v2_handle:
        chk_res = v2_handle.verify(
            _req((_claim("C"),), "C"),
            limits=Limits(work=40, transient_bytes=1_000_000, seconds=5.0),
        )
        assert chk_res == LimitExceeded("checking", "call", "work")
        assert v2_handle.verify(_req((_claim("C"),), "C")) == AssessmentResult(
            AssessmentStatus.WELL_FORMED, (), ()
        )
    st2.assert_balanced()


def test_checking_deadline_and_bytes_abort_leave_operation_healthy() -> None:
    def hold_bytes(req: CheckRequest, budget: Budget) -> CheckedBundle:
        with budget.reserve(50_000):
            return _ok_bundle(req)

    def sleepy(req: CheckRequest, budget: Budget) -> CheckedBundle:
        time.sleep(0.05)
        budget.check()
        return _ok_bundle(req)

    eng_b, _c1, st1 = _engine(_FakeChecker(compile_fn=hold_bytes))
    with eng_b.operation() as v:
        res_b = v.verify(_req((_claim("C"),), "C"), limits=Limits(10_000, 10_000, 5.0))
        assert res_b == LimitExceeded("checking", "call", "transient_bytes")
        assert v.verify(_req((_claim("C"),), "C"), limits=Limits(10_000, 100_000, 5.0)) == (
            AssessmentResult(AssessmentStatus.WELL_FORMED, (), ())
        )
    st1.assert_balanced()

    eng_d, _c2, st2 = _engine(_FakeChecker(compile_fn=sleepy))
    with eng_d.operation() as v2_handle:
        res_d = v2_handle.verify(_req((_claim("C"),), "C"), limits=Limits(10_000, 1_000_000, 0.02))
        assert res_d == LimitExceeded("checking", "call", "deadline")
    st2.assert_balanced()


def test_invalid_optional_witness_planning_failure_isolated() -> None:
    d_shared = _defn("d_shared", sources=(_src("Shared", path="Shared.lean"),))
    c1 = _claim("C1", deps=("d_shared",))
    p_good = _proof("p_good", target="C1", sources=(_src("Good", path="Good.lean"),))
    p_col = _proof("p_col", target="C1", sources=(_src("Shared", path="Shared.lean"),))
    p_cyc1 = _proof("p_cyc1", target="C1", deps=("p_cyc2",))
    p_cyc2 = _proof("p_cyc2", target="C1", deps=("p_cyc1",))
    p_imp = _proof(
        "p_imp",
        target="C1",
        sources=(_src("Imp", content=b"import Lean.Meta\ndef x := 1\n"),),
    )
    res, chk, st = _verify_once(_req((d_shared, c1, p_good, p_col, p_cyc1, p_cyc2, p_imp), "C1"))
    assert res == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    assert set(chk.compile_calls) == {Ref("d_shared"), Ref("C1"), Ref("p_good")}
    st.assert_balanced()


def test_case_folded_collision_preserves_checked_dependencies() -> None:
    d_dup = _defn("d_dup", sources=(_src("sd", path="shared.lean"),))
    c_other = _claim("c_other", deps=("d_dup",))
    d_shared = _defn("d_shared", sources=(_src("ss", path="Shared.lean"),))
    c1 = _claim("c1", deps=("d_shared",))
    p_bad = _proof("p_bad", target="c1", deps=("d_dup",))
    p_good = _proof("p_good", target="c1", sources=(_src("Good", path="Good.lean"),))
    arts = (d_dup, c_other, d_shared, c1, p_bad, p_good)
    eng, chk, st = _engine()
    with eng.operation() as v:
        assert v.verify(_req(arts, "c_other")) == AssessmentResult(
            AssessmentStatus.WELL_FORMED, (), ()
        )
        assert v.verify(_req(arts, "c1")) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        before = len(chk.compile_calls)
        assert v.verify(_req(arts, "c_other")) == AssessmentResult(
            AssessmentStatus.WELL_FORMED, (), ()
        )
        assert v.verify(_req(arts, "c1")) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        assert len(chk.compile_calls) == before
    st.assert_balanced()


def test_invalid_optional_refutation_keeps_claim_well_formed() -> None:
    c = _claim("C")
    r_bad = _refut("r_bad", "C", sources=(_src("rb", content=b"import Lake.DSL\n"),))
    res, chk, st = _verify_once(_req((c, r_bad), "C"))
    assert res == AssessmentResult(AssessmentStatus.WELL_FORMED, (), ())
    assert chk.compile_calls == [Ref("C")]
    st.assert_balanced()


# Group 3: All four Mode policies.


def test_mode_reuse_warm_hits_zero_checker_calls() -> None:
    c, p = _claim("C"), _proof("P", target="C")
    req = _req((c, p), "C")
    eng, chk, st = _engine()
    with eng.operation() as v:
        assert v.verify(req, mode="reuse") == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    chk.compile_calls.clear()
    with eng.operation() as v:
        assert v.verify(req, mode="reuse") == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    assert chk.compile_calls == []
    assert chk.replay_calls == []
    st.assert_balanced()


def test_mode_replay_zero_compile_and_dispute_promotion() -> None:
    c, p, miss = _claim("C"), _proof("P", target="C"), _claim("miss")
    store = _CountingStore()
    warm_eng, _wchk, _ = _engine(store=store)
    with warm_eng.operation() as v:
        assert v.verify(_req((c, p), "C")) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    replay_chk = _FakeChecker(forbid_compile=True)
    eng, _, _ = _engine(replay_chk, store=store)
    with eng.operation() as v:
        assert v.verify(_req((c, p), "C"), mode="replay") == AssessmentResult(
            AssessmentStatus.VERIFIED, (), ()
        )
        assert v.verify(_req((miss,), "miss"), mode="replay") == AssessmentResult(
            AssessmentStatus.UNVERIFIABLE, (), ()
        )
        assert v.verify_derivation(_req((c, p), "C"), Derivation(Ref("P")), mode="replay") == (
            DerivationResult(DerivationStatus.CLOSED, (), ())
        )
    assert replay_chk.compile_calls == []
    assert replay_chk.replay_calls
    bad_replay = _FakeChecker(
        forbid_compile=True,
        replay_fn=lambda req, _b, _bud: (
            Rejected("bad") if req.artifact.ref == Ref("P") else _ok_bundle(req).checked
        ),
    )
    eng_d, _, _ = _engine(bad_replay, store=store)
    with eng_d.operation() as v:
        assert v.verify(_req((c, p), "C"), mode="replay") == AssessmentResult(
            AssessmentStatus.UNVERIFIABLE, (), ()
        )
    store.assert_balanced()


def test_mode_rebuild_targets_only_requested_roots() -> None:
    d_dep = _defn("d_dep")
    c, a = _claim("C"), _claim("A")
    z_proof = _proof("z_proof", target="C", deps=("d_dep",), assumptions=("A",))
    z_sub = _proof("z_sub", target="A")
    a_refut = _refut("a_refut", "A", deps=("z_proof",))
    arts = (d_dep, c, a, z_proof, z_sub, a_refut)
    store = _CountingStore()
    warm_eng, _wchk, _ = _engine(store=store)
    with warm_eng.operation() as v:
        v.verify(_req(arts, "z_proof"))
        v.verify_derivation(
            _req(arts, "C"),
            Derivation(Ref("z_proof"), (Discharge(Ref("z_proof"), Ref("A"), Ref("z_sub")),)),
        )
    eng, chk, _ = _engine(store=store)
    with eng.operation() as v:
        v.verify(_req(arts, "z_proof"), mode="rebuild")
    assert set(chk.compile_calls) == {Ref("z_proof")}
    chk.compile_calls.clear()
    with eng.operation() as v:
        v.verify_derivation(
            _req(arts, "C"),
            Derivation(Ref("z_proof"), (Discharge(Ref("z_proof"), Ref("A"), Ref("z_sub")),)),
            mode="rebuild",
        )
    assert set(chk.compile_calls) == {Ref("z_proof"), Ref("z_sub")}
    store.assert_balanced()


def test_mode_rebuild_closure_recompiles_mandatory_closure_only() -> None:
    d_dep, d_sub, d_opt = _defn("d_dep"), _defn("d_sub"), _defn("d_opt")
    c, a = _claim("C", deps=("d_dep",)), _claim("A")
    p_main = _proof("p_main", target="C", deps=("d_dep",), assumptions=("A",))
    p_sub = _proof("p_sub", target="A", deps=("d_sub",))
    p_opt = _proof("p_opt", target="C", deps=("d_opt",))
    r_opt = _refut("r_opt", "A", deps=("d_opt",))
    arts = (d_dep, d_sub, d_opt, c, a, p_main, p_sub, r_opt)
    store = _CountingStore()
    warm_eng, _wchk, _ = _engine(store=store)
    with warm_eng.operation() as v:
        v.verify(_req((d_dep, c, p_opt, d_opt), "C"))
        v.verify_derivation(
            _req(arts, "C"),
            Derivation(Ref("p_main"), (Discharge(Ref("p_main"), Ref("A"), Ref("p_sub")),)),
        )
    eng, chk, _ = _engine(store=store)
    with eng.operation() as v:
        v.verify(_req((d_dep, c, p_opt, d_opt), "C"), mode="rebuild_closure")
    assert set(chk.compile_calls) == {Ref("d_dep"), Ref("C")}
    chk.compile_calls.clear()
    with eng.operation() as v:
        v.verify_derivation(
            _req(arts, "C"),
            Derivation(Ref("p_main"), (Discharge(Ref("p_main"), Ref("A"), Ref("p_sub")),)),
            mode="rebuild_closure",
        )
    assert set(chk.compile_calls) == {
        Ref("C"),
        Ref("A"),
        Ref("p_main"),
        Ref("d_dep"),
        Ref("p_sub"),
        Ref("d_sub"),
    }
    store.assert_balanced()


# Group 4: All five root kinds, RFC section 2, conflicts, and short-circuits.


def _status(outcome: rt.VerificationOutcome) -> AssessmentStatus:
    assert isinstance(outcome, AssessmentResult)
    return outcome.status


def _five_kind_checker(req: CheckRequest, _budget: Budget) -> CompileResult:
    if req.artifact.ref in {Ref("d_bad"), Ref("p_bad"), Ref("r_bad")}:
        return Rejected("bad")
    if req.artifact.ref in {Ref("d_inc"), Ref("c_inc"), Ref("ax_inc"), Ref("p_inc"), Ref("r_inc")}:
        return Incomplete("transient")
    return _ok_bundle(req)


def test_all_five_root_kinds() -> None:
    c, a, ax = _claim("C"), _claim("A"), _axiom("Ax")
    p_closed = _proof("p_ok", target="C")
    p_open = _proof("p_open", target="C", assumptions=("A",))
    r_ok, r_bad = _refut("r_ok", "Ax"), _refut("r_bad", "C")
    r_open = _refut("r_open", "C", assumptions=("A",))
    eng, _chk, st = _engine(_FakeChecker(compile_fn=_five_kind_checker))
    with eng.operation() as v:
        assert _status(v.verify(_req((_defn("d_ok"),), "d_ok"))) is AssessmentStatus.WELL_FORMED
        assert _status(v.verify(_req((_defn("d_bad"),), "d_bad"))) is AssessmentStatus.FAILED
        assert _status(v.verify(_req((_defn("d_inc"),), "d_inc"))) is AssessmentStatus.UNVERIFIABLE
        assert v.verify(_req((c, p_closed), "C")) == AssessmentResult(
            AssessmentStatus.VERIFIED, (), ()
        )
        assert _status(v.verify(_req((c, _refut("r_c", "C")), "C"))) is AssessmentStatus.FAILED
        assert _status(v.verify(_req((c,), "C"))) is AssessmentStatus.WELL_FORMED
        assert _status(v.verify(_req((_claim("c_inc"),), "c_inc"))) is AssessmentStatus.UNVERIFIABLE
        assert _status(v.verify(_req((ax,), "Ax"))) is AssessmentStatus.WELL_FORMED
        assert _status(v.verify(_req((ax, r_ok), "Ax"))) is AssessmentStatus.FAILED
        assert _status(v.verify(_req((_axiom("ax_inc"),), "ax_inc"))) is (
            AssessmentStatus.UNVERIFIABLE
        )
        assert _status(v.verify(_req((c, p_closed), "p_ok"))) is AssessmentStatus.VERIFIED
        assert v.verify(_req((c, a, p_open), "p_open")) == AssessmentResult(
            AssessmentStatus.CONDITIONAL, (Ref("A"),), ()
        )
        assert _status(v.verify(_req((c, _proof("p_bad", target="C")), "p_bad"))) is (
            AssessmentStatus.FAILED
        )
        assert _status(v.verify(_req((c, _proof("p_inc", target="C")), "p_inc"))) is (
            AssessmentStatus.UNVERIFIABLE
        )
        assert v.verify(_req((c, a, r_open), "r_open")) == AssessmentResult(
            AssessmentStatus.CONDITIONAL, (Ref("A"),), ()
        )
        assert _status(v.verify(_req((c, r_bad), "r_bad"))) is AssessmentStatus.FAILED
        assert _status(v.verify(_req((c, _refut("r_inc", "C")), "r_inc"))) is (
            AssessmentStatus.UNVERIFIABLE
        )
    st.assert_balanced()


def test_rfc_section2_all_ten_rows_e2e() -> None:
    arts: dict[str, Artifact] = {
        "A": _claim("A"),
        "B": _claim("B"),
        "C": _claim("C"),
        "P": _proof("P", target="C", assumptions=("A",)),
        "Q": _proof("Q", target="C", assumptions=("B",)),
        "R": _refut("R", "A"),
        "S": _proof("S", target="B"),
    }
    eng, _chk, st = _engine()
    with eng.operation() as v:

        def run(names: str, root: str) -> rt.VerificationOutcome:
            return v.verify(_req(tuple(arts[n] for n in names), root))

        assert run("ABCPQ", "Q") == AssessmentResult(AssessmentStatus.CONDITIONAL, (Ref("B"),), ())
        assert run("ABCPQR", "A") == AssessmentResult(AssessmentStatus.FAILED, (), ())
        assert run("ABCPQR", "P") == AssessmentResult(AssessmentStatus.FAILED, (), ())
        assert run("ABCPQR", "B") == AssessmentResult(AssessmentStatus.WELL_FORMED, (), ())
        assert run("ABCPQR", "Q") == AssessmentResult(AssessmentStatus.CONDITIONAL, (Ref("B"),), ())
        assert run("ABCPQRS", "C") == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        assert run("BCQS", "C") == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        assert run("BCQ", "C") == AssessmentResult(AssessmentStatus.WELL_FORMED, (), ())
        assert run("BCQ", "Q") == AssessmentResult(AssessmentStatus.CONDITIONAL, (Ref("B"),), ())
        assert run("CQ", "Q") == AssessmentResult(AssessmentStatus.UNVERIFIABLE, (), ())
    st.assert_balanced()


def test_alternating_negation_chain_and_order_independence() -> None:
    ch: tuple[Artifact, ...] = (
        _claim("A"),
        _claim("B"),
        _claim("C"),
        _proof("pA", target="A"),
        _proof("pB", target="B"),
        _proof("pC", target="C"),
        _refut("rA", "A", assumptions=("B",)),
        _refut("rB", "B", assumptions=("C",)),
    )
    res1 = [_verify_once(_req(ch, x))[0] for x in ("A", "B", "C")]
    assert [r.status for r in res1] == [  # type: ignore[union-attr]
        AssessmentStatus.VERIFIED,
        AssessmentStatus.FAILED,
        AssessmentStatus.VERIFIED,
    ]
    flipped = (*reversed(ch), _refut("rC", "C"))
    res2 = [_verify_once(_req(flipped, x))[0] for x in ("A", "B", "C")]
    assert [r.status for r in res2] == [  # type: ignore[union-attr]
        AssessmentStatus.FAILED,
        AssessmentStatus.VERIFIED,
        AssessmentStatus.FAILED,
    ]


def test_refutation_scan_after_checked_proof_and_conflict_symmetry() -> None:
    c = _claim("C")
    for p_name, r_name in (("a_proof", "z_refut"), ("z_proof", "a_refut")):
        arts = (c, _proof(p_name, target="C"), _refut(r_name, "C"))
        assert _verify_once(_req(arts, "C"))[0] == AssessmentResult(
            AssessmentStatus.FAILED, (), (Ref("C"),)
        )
        assert _verify_once(_req(tuple(reversed(arts)), "C"))[0] == AssessmentResult(
            AssessmentStatus.FAILED, (), (Ref("C"),)
        )
    trans = (
        c,
        _claim("B"),
        _proof("p1", target="C"),
        _refut("r_c", "C", assumptions=("B",)),
        _proof("p_b", target="B"),
    )
    assert _verify_once(_req(trans, "C"))[0] == AssessmentResult(
        AssessmentStatus.FAILED, (), (Ref("C"),)
    )


def test_skips_redundant_proofs_once_verified() -> None:
    arts = (
        _claim("C"),
        _proof("p1", target="C"),
        _proof("p2", target="C"),
        _proof("p3", target="C"),
        _refut("r1", "C"),
    )
    chk = _FakeChecker(
        compile_fn=lambda req, _b: (
            Rejected("bad") if req.artifact.ref == Ref("r1") else _ok_bundle(req)
        )
    )
    res, chk, st = _verify_once(_req(arts, "C"), checker=chk)
    assert res == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    assert Ref("r1") in chk.compile_calls
    assert Ref("p2") not in chk.compile_calls
    assert Ref("p3") not in chk.compile_calls
    st.assert_balanced()


def test_proof_root_short_circuit_and_conditional_discharge() -> None:
    c, a, b = _claim("C"), _claim("A"), _claim("B")
    p_root = _proof("P", target="C", assumptions=("A", "B"))
    res, chk, st = _verify_once(
        _req((c, a, b, p_root, _refut("rA", "A"), _proof("pB", target="B")), "P")
    )
    assert res == AssessmentResult(AssessmentStatus.FAILED, (Ref("B"),), ())
    assert Ref("pB") not in chk.compile_calls
    st.assert_balanced()

    cond, _chk2, st2 = _verify_once(_req((c, a, b, p_root, _proof("pA", target="A")), "P"))
    assert cond == AssessmentResult(AssessmentStatus.CONDITIONAL, (Ref("B"),), ())
    st2.assert_balanced()


def test_defeating_premise_of_incomplete_refutation_settles_root() -> None:
    a, b = _claim("A"), _claim("B")
    p_a = _proof("pA", target="A")
    r_a = _refut("rA", "A", assumptions=("B",))
    r_b = _refut("rB", "B")
    chk = _FakeChecker(
        compile_fn=lambda req, _b: (
            Incomplete("transient")
            if req.artifact.ref in {Ref("rA"), Ref("helper")}
            else _ok_bundle(req)
        )
    )
    assert _verify_once(_req((a, b, p_a, r_a, r_b), "A"), checker=chk)[0] == AssessmentResult(
        AssessmentStatus.VERIFIED, (), ()
    )
    helper = _proof("helper", assumptions=("B",))
    r_via_helper = _refut("rA2", "A", deps=("helper",))
    assert _verify_once(_req((a, b, p_a, helper, r_via_helper, r_b), "A"), checker=chk)[0] == (
        AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    )


# Group 5: verify_derivation non-substitution, challenge probes, and root binding.


def test_verify_derivation_never_substitutes_unrelated_proof() -> None:
    b, c = _claim("B"), _claim("C")
    s = _proof("S", target="B")
    q = _proof("Q", target="C", assumptions=("B",))
    p_broken = _proof("P_broken", target="B")
    p_ok = _proof("P_ok", target="B")
    chk = _FakeChecker(
        compile_fn=lambda req, _b: (
            Rejected("bad") if req.artifact.ref == Ref("P_broken") else _ok_bundle(req)
        )
    )
    eng, chk, st = _engine(chk)
    with eng.operation() as v:
        assert v.verify_derivation(_req((b, c, s, q), "C"), Derivation(Ref("Q"))) == (
            DerivationResult(DerivationStatus.CONDITIONAL, (Ref("B"),), ())
        )
        assert v.verify_derivation(
            _req((b, c, s, q, p_broken), "C"),
            Derivation(Ref("Q"), (Discharge(Ref("Q"), Ref("B"), Ref("P_broken")),)),
        ) == DerivationResult(DerivationStatus.FAILED, (), ())
        assert v.verify_derivation(
            _req((b, c, s, q, p_ok), "C"),
            Derivation(Ref("Q"), (Discharge(Ref("Q"), Ref("B"), Ref("P_ok")),)),
        ) == DerivationResult(DerivationStatus.CLOSED, (), ())
    assert Ref("S") not in chk.compile_calls
    st.assert_balanced()


def test_verify_derivation_checks_refutations_across_chain() -> None:
    a, b, c, x = _claim("A"), _claim("B"), _claim("C"), _claim("X")
    q = _proof("Q", target="C", assumptions=("B",))
    p_ab = _proof("P_ab", target="B", assumptions=("A",))
    deriv = Derivation(Ref("Q"), (Discharge(Ref("Q"), Ref("B"), Ref("P_ab")),))
    base = (a, b, c, q, p_ab)
    eng, _chk, st = _engine()
    with eng.operation() as v:
        assert v.verify_derivation(_req((*base, _refut("rC", "C")), "C"), deriv).status is (  # type: ignore[union-attr]
            DerivationStatus.FAILED
        )
        assert v.verify_derivation(_req((*base, _refut("rB", "B")), "C"), deriv) == (
            DerivationResult(DerivationStatus.FAILED, (Ref("A"),), (Ref("B"),))
        )
        assert v.verify_derivation(_req((*base, _refut("rA", "A")), "C"), deriv) == (
            DerivationResult(DerivationStatus.FAILED, (), (Ref("A"),))
        )
    st.assert_balanced()
    chk_inc = _FakeChecker(
        compile_fn=lambda req, _b: (
            Incomplete("transient") if req.artifact.ref == Ref("rB_inc") else _ok_bundle(req)
        )
    )
    eng2, _c2, st2 = _engine(chk_inc)
    with eng2.operation() as v2_handle:
        arts = (*base, x, _refut("rB_inc", "B", assumptions=("X",)), _refut("rX", "X"))
        assert v2_handle.verify_derivation(_req(arts, "C"), deriv) == DerivationResult(
            DerivationStatus.CONDITIONAL, (Ref("A"),), ()
        )
    st2.assert_balanced()


@pytest.mark.parametrize(
    ("arts", "root", "root_witness"),
    [
        ((_claim("C"), _claim("B"), _proof("P_other", target="B")), "C", "P_other"),
        ((_axiom("Ax"), _proof("P_ax")), "Ax", "P_ax"),
        ((_defn("D"), _proof("P_d")), "D", "P_d"),
        ((_claim("C"), _proof("P1", target="C"), _proof("P2", target="C")), "P1", "P2"),
        ((_claim("C"),), "C", "C"),
    ],
)
def test_verify_derivation_invalid_root_binding_zero_checker_calls(
    arts: tuple[Artifact, ...], root: str, root_witness: str
) -> None:
    eng, chk, st = _engine()
    with eng.operation() as v:
        res = v.verify_derivation(_req(arts, root), Derivation(Ref(root_witness)))
    assert res == DerivationResult(DerivationStatus.FAILED, (), ())
    assert chk.compile_calls == []
    assert chk.replay_calls == []
    st.assert_balanced()


# Group 6: attempt_limits isolation and sandbox_unavailable fail-closed.


@pytest.mark.parametrize(
    ("attempt_lim", "burn_kind"),
    [
        (Limits(work=100, transient_bytes=1_000_000, seconds=5.0), "work"),
        (Limits(work=10_000, transient_bytes=10_000, seconds=5.0), "bytes"),
    ],
)
def test_attempt_limit_isolates_candidate_and_allows_fallback(
    attempt_lim: Limits, burn_kind: str
) -> None:
    def chk_fn(req: CheckRequest, budget: Budget) -> CheckedBundle:
        if req.artifact.ref != Ref("a_slow"):
            return _ok_bundle(req)
        if burn_kind == "work":
            budget.charge(150)
            return _ok_bundle(req)
        with budget.reserve(50_000):
            return _ok_bundle(req)

    arts = (_claim("C"), _proof("a_slow", target="C"), _proof("z_fast", target="C"))
    res, _chk, st = _verify_once(
        _req(arts, "C"), checker=_FakeChecker(compile_fn=chk_fn), attempt_limits=attempt_lim
    )
    assert res == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    assert all(not isinstance(rec, Rejected) for rec in st.committed_records.values())
    st.assert_balanced()


def test_attempt_limit_deadline_isolates_candidate() -> None:
    def chk_fn(req: CheckRequest, budget: Budget) -> CheckedBundle:
        if req.artifact.ref == Ref("a_slow"):
            time.sleep(0.05)
            budget.check()
        return _ok_bundle(req)

    arts = (_claim("C"), _proof("a_slow", target="C"), _proof("z_fast", target="C"))
    res, _chk, st = _verify_once(
        _req(arts, "C"),
        checker=_FakeChecker(compile_fn=chk_fn),
        attempt_limits=Limits(work=10_000, transient_bytes=1_000_000, seconds=0.02),
    )
    assert res == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    st.assert_balanced()


def test_attempt_limit_retries_shared_prerequisite_deterministically() -> None:
    def chk_fn(req: CheckRequest, budget: Budget) -> CheckedBundle:
        if req.artifact.ref == Ref("a_burn"):
            budget.charge(100)
        elif req.artifact.ref == Ref("shared_p"):
            budget.charge(60)
        return _ok_bundle(req)

    arts = (
        _claim("C"),
        _defn("a_burn"),
        _defn("shared_p"),
        _proof("a_cand", target="C", deps=("a_burn", "shared_p")),
        _proof("z_cand", target="C", deps=("shared_p",)),
    )
    res, chk, st = _verify_once(
        _req(arts, "C"),
        checker=_FakeChecker(compile_fn=chk_fn),
        attempt_limits=Limits(work=160, transient_bytes=1_000_000, seconds=30.0),
    )
    assert res == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    assert chk.compile_calls.count(Ref("shared_p")) == 2
    st.assert_balanced()


def test_outer_call_or_op_exhaustion_during_attempt_propagates() -> None:
    def chk_fn(req: CheckRequest, budget: Budget) -> CheckedBundle:
        if req.artifact.ref == Ref("a_slow"):
            budget.charge(120)
        return _ok_bundle(req)

    arts = (_claim("C"), _proof("a_slow", target="C"))
    eng, _chk, st = _engine(
        _FakeChecker(compile_fn=chk_fn),
        limits=Limits(work=10_000, transient_bytes=1_000_000, seconds=5.0),
        attempt_limits=Limits(work=500, transient_bytes=1_000_000, seconds=5.0),
    )
    with eng.operation() as v:
        tight = Limits(work=100, transient_bytes=1_000_000, seconds=5.0)
        res_call = v.verify(_req(arts, "C"), limits=tight)
    assert res_call == LimitExceeded("checking", "call", "work")
    st.assert_balanced()

    eng_op, _c2, st2 = _engine(
        _FakeChecker(compile_fn=chk_fn),
        limits=Limits(work=100, transient_bytes=1_000_000, seconds=5.0),
        attempt_limits=Limits(work=500, transient_bytes=1_000_000, seconds=5.0),
    )
    with eng_op.operation() as v2_handle:
        res_op = v2_handle.verify(_req(arts, "C"))
    assert res_op == LimitExceeded("checking", "operation", "work")
    st2.assert_balanced()


@pytest.mark.parametrize("target_ref", ["C", "p_opt", "r_opt"])
def test_sandbox_unavailable_fails_closed(target_ref: str) -> None:
    def chk_fn(req: CheckRequest, _budget: Budget) -> CompileResult:
        if req.artifact.ref == Ref(target_ref):
            return Incomplete("sandbox_unavailable")
        if target_ref == "p_opt" and req.artifact.ref == Ref("r_opt"):
            return Rejected("not_refuted")
        return _ok_bundle(req)

    arts = (
        _claim("C"),
        _proof("p_opt", target="C"),
        _proof("z_next", target="C"),
        _refut("r_opt", "C"),
    )
    res, chk, st = _verify_once(_req(arts, "C"), checker=_FakeChecker(compile_fn=chk_fn))
    assert res == LimitExceeded("checking", "operation", "sandbox_unavailable")
    if target_ref == "r_opt":
        assert Ref("p_opt") not in chk.compile_calls
    st.assert_balanced()


def test_sandbox_unavailable_fails_closed_in_verify_derivation() -> None:
    c, p = _claim("C"), _proof("P", target="C")
    eng, _chk, st = _engine(
        _FakeChecker(
            compile_fn=lambda req, _b: (
                Incomplete("sandbox_unavailable")
                if req.artifact.ref == Ref("P")
                else _ok_bundle(req)
            )
        )
    )
    with eng.operation() as v:
        res = v.verify_derivation(_req((c, p), "C"), Derivation(Ref("P")))
    assert res == LimitExceeded("checking", "operation", "sandbox_unavailable")
    st.assert_balanced()


# Group 7: Selector DI seam and challenges_only -> full upgrade invariant.


def test_evaluation_stage_limit_and_wider_call_override() -> None:
    arts: tuple[Artifact, ...] = (_claim("C"), *(_proof(f"p{i}", target="C") for i in range(4)))
    req = _req(arts, "C")
    eng, _chk, st = _engine(limits=Limits(work=1_000, transient_bytes=2_000_000, seconds=5.0))
    with eng.operation() as v:
        assert v.verify(req) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        wider = Limits(work=100_000, transient_bytes=8_000_000, seconds=10.0)
        outcomes = (v.verify(req, limits=wider) for _ in range(25))
        hit = next((o for o in outcomes if isinstance(o, LimitExceeded)), None)
    assert isinstance(hit, LimitExceeded)
    assert hit.scope == "operation"
    assert hit.cause == "work"
    st.assert_balanced()


def test_evaluation_stage_transient_bytes_limit() -> None:
    arts: tuple[Artifact, ...] = (_claim("C"), *(_proof(f"p{i}", target="C") for i in range(20)))
    req = _req(arts, "C")
    eng, _chk, st = _engine(limits=Limits(work=100_000, transient_bytes=8_000_000, seconds=5.0))
    with eng.operation() as v:
        assert v.verify(req) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        # 21 artifacts * 256 B = 5376 B passes validation/planning, tight eval reserve triggers.
        res = v.verify(req, limits=Limits(work=100_000, transient_bytes=6_000, seconds=5.0))
    assert isinstance(res, LimitExceeded)
    assert res.scope == "call"
    assert res.cause == "transient_bytes"
    assert res.stage in {"planning", "evaluation"}
    st.assert_balanced()


def test_mode_replay_disputed_key_skips_checker() -> None:
    c, p = _claim("C"), _proof("P", target="C")
    store = _CountingStore()
    warm_eng, _wchk, _ = _engine(store=store)
    with warm_eng.operation() as v:
        assert v.verify(_req((c, p), "C")) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    bad_replay = _FakeChecker(
        forbid_compile=True,
        replay_fn=lambda req, _b, _bud: (
            Rejected("bad") if req.artifact.ref == Ref("P") else _ok_bundle(req).checked
        ),
    )
    eng_d, _, _ = _engine(bad_replay, store=store)
    with eng_d.operation() as v:
        assert v.verify(_req((c, p), "C"), mode="replay") == AssessmentResult(
            AssessmentStatus.UNVERIFIABLE, (), ()
        )
    strict_chk = _FakeChecker(forbid_compile=True)
    eng_s, _, _ = _engine(strict_chk, store=store)
    with eng_s.operation() as v:
        assert v.verify(_req((c, p), "C"), mode="replay") == AssessmentResult(
            AssessmentStatus.UNVERIFIABLE, (), ()
        )
    assert strict_chk.compile_calls == []
    assert Ref("P") not in strict_chk.replay_calls
    store.assert_balanced()


def test_selector_upgrades_challenges_only_statement_to_full() -> None:
    b, c = _claim("B"), _claim("C")
    p_b = _proof("pB", target="B")
    r_b = _refut("rB", "B")
    r_c = _refut("rC", "C", assumptions=("B",))
    by_ref: dict[Ref, Artifact] = {a.ref: a for a in (b, c, p_b, r_b, r_c)}
    witnesses = {Ref("B"): (Ref("pB"), Ref("rB")), Ref("C"): (Ref("rC"),)}
    sel = _SequentialSelector(by_ref, witnesses)
    sel.expand_statement(Ref("B"), challenges_only=True)
    sel.expand_statement(Ref("C"), challenges_only=True)
    assert sel.next_global() == Ref("rB")
    sel.record_outcome(Ref("rB"), TargetStatus.REJECTED, (), expand_premises=False)
    assert sel.next_global() == Ref("rC")
    sel.record_outcome(Ref("rC"), TargetStatus.CHECKED, (Ref("B"),), expand_premises=True)
    assert sel.next_global() == Ref("pB")


def test_verify_derivation_phase_ab_expands_already_observed_premises() -> None:
    # Variant 1A: P_A: X |- A observed in Phase A; Phase B R_C: A |- ~C must expand X.
    a, c, x = _claim("A"), _claim("C"), _claim("X")
    q = _proof("Q", target="C", assumptions=("A",))
    p_a = _proof("P_A", target="A", assumptions=("X",))
    r_c = _refut("R_C", "C", assumptions=("A",))
    s_x = _proof("S_X", target="X")
    deriv_a = Derivation(Ref("Q"), (Discharge(Ref("Q"), Ref("A"), Ref("P_A")),))
    eng, _chk, st = _engine()
    with eng.operation() as v:
        res_a = v.verify_derivation(_req((a, c, x, q, p_a, r_c, s_x), "C"), deriv_a)
    assert res_a == DerivationResult(DerivationStatus.FAILED, (Ref("X"),), ())
    st.assert_balanced()

    # Variant 1B: Phase A Refutation R_C: A |- ~C + P_A: C |- A must expand S_A: |- A.
    p_ca = _proof("P_CA", target="A", assumptions=("C",))
    s_a = _proof("S_A", target="A")
    deriv_b = Derivation(Ref("R_C"), (Discharge(Ref("R_C"), Ref("A"), Ref("P_CA")),))
    eng2, _chk2, st2 = _engine()
    with eng2.operation() as v:
        res_b = v.verify_derivation(_req((a, c, r_c, p_ca, s_a), "C"), deriv_b)
    assert res_b == DerivationResult(DerivationStatus.FAILED, (), (Ref("C"),))
    st2.assert_balanced()


def test_proof_root_failed_two_hop_conflict_and_open_premise_filter() -> None:
    # P: A, B |- C; rA defeats A; rB: Y |- ~B is checked but Y is open (so B is open, not defeated).
    # pA: X |- A with pX: |- X creates conflict on A; rB2/pB must not be conflated with A.
    a, b, c, x, y = _claim("A"), _claim("B"), _claim("C"), _claim("X"), _claim("Y")
    p_root = _proof("P", target="C", assumptions=("A", "B"))
    r_a = _refut("rA", "A")
    p_a = _proof("pA", target="A", assumptions=("X",))
    p_x = _proof("pX", target="X")
    r_b = _refut("rB", "B", assumptions=("Y",))
    arts = (a, b, c, x, y, p_root, r_a, p_a, p_x, r_b)
    res, _chk, st = _verify_once(_req(arts, "P"))
    assert res == AssessmentResult(AssessmentStatus.FAILED, (Ref("B"),), (Ref("A"),))
    st.assert_balanced()


def test_selector_depth_zero_target_revisited_in_deep_queue_allows_refutation() -> None:
    a, b = _claim("A"), _claim("B")
    p_a = _proof("pA", target="A", assumptions=("B",))
    r_b = _refut("rB", "B")
    by_ref: dict[Ref, Artifact] = {item.ref: item for item in (a, b, p_a, r_b)}
    witnesses = {Ref("A"): (Ref("pA"),), Ref("B"): (Ref("rB"),)}
    sel = _SequentialSelector(by_ref, witnesses)
    bud = Budget(_STD_LIMITS)
    sel.expand_statement(Ref("A"), challenges_only=False)
    sel.expand_statement(Ref("B"), challenges_only=False)
    sel.record_outcome(Ref("pA"), TargetStatus.CHECKED, (Ref("B"),), expand_premises=True)
    # B is at depth 0 (proofs only) AND reachable as premise of pA (depth 1: refutations allowed).
    assert sel.next_for_targets((Ref("A"), Ref("B")), budget=bud) == Ref("rB")


def test_validate_request_invalid_ref_beats_duplicate_regardless_of_order() -> None:
    c = _claim("C")
    bad = Claim(
        ref=Ref(""), toolchain=_TC, entrypoint="B.lean", sources=(_src("B"),), declaration="d"
    )
    eng, chk, st = _engine()
    with eng.operation() as v:
        assert v.verify(_req((c, _claim("C"), bad), "C")) == InvalidRequest("invalid_ref")
    assert chk.compile_calls == []
    st.assert_balanced()


def test_attack_1d_syntactic_premises_cached_and_metered() -> None:
    n = 128
    helpers = [_proof(f"H{i:04d}", deps=((f"H{i - 1:04d}",) if i > 0 else ())) for i in range(n)]
    claim = _claim("C")
    proofs = [_proof(f"P{i:04d}", target="C", deps=(f"H{n - 1:04d}",)) for i in range(n)]
    arts: tuple[Artifact, ...] = (claim, *helpers, *proofs)
    res, _chk, st = _verify_once(
        _req(arts, "C"),
        limits=Limits(work=100 * n, transient_bytes=16_000_000, seconds=10.0),
        attempt_limits=Limits(work=5, transient_bytes=1_000_000, seconds=5.0),
    )
    assert res == AssessmentResult(AssessmentStatus.UNVERIFIABLE, (), ())
    st.assert_balanced()


def test_selector_scan_bucket_and_cycle_metering() -> None:
    c = _claim("C")
    n = 200
    refuts = [_refut(f"r{i:04d}", "C") for i in range(n)]
    p_ok = _proof("p_ok", target="C")
    all_arts: tuple[Artifact, ...] = (c, *refuts, p_ok)
    by_ref: dict[Ref, Artifact] = {item.ref: item for item in all_arts}
    witnesses = {Ref("C"): tuple(sorted(a.ref for a in all_arts if a.ref != c.ref))}
    sel = _SequentialSelector(by_ref, witnesses)
    bud = Budget(_STD_LIMITS)
    sel.expand_statement(Ref("C"), challenges_only=False)
    assert sel.next_for_targets((Ref("C"),), budget=bud) == Ref("p_ok")

    cyc1 = _proof("cyc1", target="C", deps=("cyc2",))
    cyc2 = _proof("cyc2", target="C", deps=("cyc1",))
    resolver = _PremiseResolver({c.ref: c, cyc1.ref: cyc1, cyc2.ref: cyc2})
    with pytest.raises(BudgetExceeded):
        resolver.resolve(
            cyc1.ref,
            known=(),
            budget=Budget(Limits(work=1, transient_bytes=10_000, seconds=5.0)),
        )


class _RecordingObserver:
    def __init__(self) -> None:
        self.events: list[v2.Observation] = []

    def on_observation(self, obs: v2.Observation, /) -> None:
        self.events.append(obs)


def test_local_engine_context_manager_closes_engine_only() -> None:
    closed_flags = {"checker": False, "store": False}

    class _TrackedChecker(_FakeChecker):
        def close(self) -> None:
            closed_flags["checker"] = True

    class _TrackedStore(_CountingStore):
        def close(self) -> None:
            closed_flags["store"] = True

    chk, st = _TrackedChecker(), _TrackedStore()
    c, p = _claim("C"), _proof("P", target="C")
    with (
        LocalEngine(checker=chk, limits=Limits.default(seconds=10.0), store=st) as engine,
        engine.operation() as verifier,
    ):
        assert verifier.verify(_req((c, p), "C")) == AssessmentResult(
            AssessmentStatus.VERIFIED, (), ()
        )
    assert closed_flags == {"checker": False, "store": False}
    with pytest.raises(RuntimeError, match="engine is closed"), engine:
        pass
    with pytest.raises(RuntimeError, match="engine is closed"), engine.operation():
        pass
    st.assert_balanced()


def test_verification_observer_planning_cache_and_replay_events() -> None:
    obs_plan = _RecordingObserver()
    p_imp = _proof("p_imp", sources=(_src("Imp", content=b"import Lean.Meta\n"),))
    p_miss = _proof("p_miss", deps=("absent",))
    with (
        LocalEngine(checker=_FakeChecker(), limits=_STD_LIMITS, observer=obs_plan) as eng,
        eng.operation() as v,
    ):
        assert v.verify(_req((p_imp,), "p_imp")) == AssessmentResult(
            AssessmentStatus.FAILED, (), ()
        )
        assert v.verify(_req((p_miss,), "p_miss")) == AssessmentResult(
            AssessmentStatus.UNVERIFIABLE, (), ()
        )
    assert obs_plan.events == [
        v2.Observation(Ref("p_imp"), Rejected("unsupported_import"), ()),
        v2.Observation(Ref("p_miss"), v2.Blocked("missing_input", Ref("absent")), ()),
    ]

    store = _CountingStore()
    c, p, miss = _claim("C"), _proof("P", target="C"), _claim("M")
    obs_compile, obs_hit = _RecordingObserver(), _RecordingObserver()
    with (
        LocalEngine(
            checker=_FakeChecker(), limits=_STD_LIMITS, store=store, observer=obs_compile
        ) as e1,
        e1.operation() as v1,
    ):
        assert v1.verify(_req((c, p), "C")) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    assert [o.ref for o in obs_compile.events] == [Ref("C"), Ref("P")]
    assert all(isinstance(o.result, Checked) for o in obs_compile.events)
    with (
        LocalEngine(
            checker=_FakeChecker(forbid_compile=True),
            limits=_STD_LIMITS,
            store=store,
            observer=obs_hit,
        ) as e2,
        e2.operation() as v2_handle,
    ):
        assert v2_handle.verify(_req((c, p), "C"), mode="reuse") == AssessmentResult(
            AssessmentStatus.VERIFIED, (), ()
        )
        assert v2_handle.verify(_req((miss,), "M"), mode="replay") == AssessmentResult(
            AssessmentStatus.UNVERIFIABLE, (), ()
        )
    assert [o.ref for o in obs_hit.events] == [Ref("C"), Ref("P"), Ref("M")]
    assert isinstance(obs_hit.events[0].result, Checked)
    assert obs_hit.events[2].result == Incomplete("missing_record")
    store.assert_balanced()


def test_verification_observer_dispute_attempt_and_derivation_events() -> None:
    store = _CountingStore()
    c, p = _claim("C"), _proof("P", target="C")
    with (
        LocalEngine(checker=_FakeChecker(), limits=_STD_LIMITS, store=store) as warm,
        warm.operation() as v,
    ):
        assert v.verify(_req((c, p), "C")) == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    obs_disp = _RecordingObserver()
    bad_replay = _FakeChecker(
        forbid_compile=True,
        replay_fn=lambda req, _b, _bud: (
            Rejected("bad") if req.artifact.ref == Ref("P") else _ok_bundle(req).checked
        ),
    )
    with (
        LocalEngine(checker=bad_replay, limits=_STD_LIMITS, store=store, observer=obs_disp) as e3,
        e3.operation() as v3,
    ):
        assert v3.verify(_req((c, p), "C"), mode="replay") == AssessmentResult(
            AssessmentStatus.UNVERIFIABLE, (), ()
        )
    assert any(o.ref == Ref("P") and o.result == Incomplete("disputed") for o in obs_disp.events)

    obs_attempt = _RecordingObserver()

    def slow_first(req: CheckRequest, budget: Budget) -> CheckedBundle:
        if req.artifact.ref == Ref("a_slow"):
            budget.charge(200)
        return _ok_bundle(req)

    with (
        LocalEngine(
            checker=_FakeChecker(compile_fn=slow_first),
            limits=_STD_LIMITS,
            attempt_limits=Limits(work=50, transient_bytes=1_000_000, seconds=5.0),
            observer=obs_attempt,
        ) as e4,
        e4.operation() as v4,
    ):
        res = v4.verify(_req((c, _proof("a_slow", target="C"), _proof("z_fast", target="C")), "C"))
        assert res == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
        assert v4.verify_derivation(_req((c, p), "C"), Derivation(Ref("P"))) == DerivationResult(
            DerivationStatus.CLOSED, (), ()
        )
    assert any(
        o.ref == Ref("a_slow") and o.result == Incomplete("work") for o in obs_attempt.events
    )
    assert any(o.ref == Ref("P") and isinstance(o.result, Checked) for o in obs_attempt.events)
    store.assert_balanced()


def test_planning_failure_preserves_prior_rejected_culprit_cause() -> None:
    d_bad = _defn("d_bad")
    c = _claim("C")
    p1 = _proof("p1", target="C", deps=("d_bad",))
    p2 = _proof("p2", target="C", deps=("d_bad",))
    obs = _RecordingObserver()
    chk = _FakeChecker(
        compile_fn=lambda req, _b: (
            Rejected("compile_failed") if req.artifact.ref == Ref("d_bad") else _ok_bundle(req)
        )
    )
    with LocalEngine(checker=chk, limits=_STD_LIMITS, observer=obs) as eng, eng.operation() as v:
        assert v.verify(_req((d_bad, c, p1, p2), "C")) == AssessmentResult(
            AssessmentStatus.WELL_FORMED, (), ()
        )
    d_events = [o for o in obs.events if o.ref == Ref("d_bad")]
    assert d_events == [v2.Observation(Ref("d_bad"), Rejected("compile_failed"), ())]
    assert any(o.ref == Ref("p2") and o.result == Rejected("rejected_input") for o in obs.events)


def test_lean_config_path_coercion_eager_mathlib_validation_and_exports(tmp_path: Path) -> None:
    from discovery_net.verification.lean import (
        DEFAULT_MATHLIB_VERSION,
        LeanCheckerConfig,
        SandboxConfig,
    )

    assert DEFAULT_MATHLIB_VERSION == "4.36.0"
    sb = SandboxConfig(cgroup_root="/sys/fs/cgroup/dn")
    assert sb.cgroup_root == Path("/sys/fs/cgroup/dn")
    assert isinstance(sb.cgroup_root, Path)
    with pytest.raises(ValueError, match="cgroup_root"):
        SandboxConfig(cgroup_root="")
    with pytest.raises(ValueError, match="cgroup_root"):
        SandboxConfig(cgroup_root="   ")

    cfg = LeanCheckerConfig(
        lean_binary=tmp_path / "lean",
        mathlib_root=str(tmp_path / "mathlib4"),
        sandbox=sb,
    )
    assert cfg.lean_binary == str(tmp_path / "lean")
    assert isinstance(cfg.lean_binary, str)
    assert cfg.mathlib_root == tmp_path / "mathlib4"
    assert isinstance(cfg.mathlib_root, Path)

    with pytest.raises(ValueError, match="mathlib_root"):
        LeanCheckerConfig(mathlib_root="")
    with pytest.raises(ValueError, match="mathlib_root"):
        LeanCheckerConfig(mathlib_root="   ")
    with pytest.raises(ValueError, match="unsupported mathlib_version"):
        LeanCheckerConfig(mathlib_root=tmp_path, mathlib_version="9.9.9")
    # Without mathlib_root, mathlib_version only requires non-blank syntax.
    cfg_no_mathlib = LeanCheckerConfig(mathlib_root=None, mathlib_version="9.9.9")
    assert cfg_no_mathlib.mathlib_root is None
