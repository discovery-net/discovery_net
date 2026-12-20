"""Contract, key, policy, gating, pin-lifecycle, and budget tests for checking."""

import ast
import hashlib
import inspect
import struct
import subprocess
import sys
import tracemalloc
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import Literal, get_args, get_origin, get_type_hints

import pytest

from discovery_net.verification_v2 import checking
from discovery_net.verification_v2.budget import Budget, BudgetExceeded, Limits
from discovery_net.verification_v2.checking import CheckPolicy, CheckSession, open_session
from discovery_net.verification_v2.checking._inputs import collect_ancestors
from discovery_net.verification_v2.checking._keys import compute_check_key
from discovery_net.verification_v2.checking.backends import (
    Binding,
    Bundle,
    CheckedBundle,
    CheckKey,
    CheckRequest,
    CompileResult,
    Dispute,
    Record,
    ReplayResult,
    verdict_of,
)
from discovery_net.verification_v2.models import (
    Artifact,
    Axiom,
    Blocked,
    Checked,
    Claim,
    Definition,
    Incomplete,
    Proof,
    Ref,
    Refutation,
    Rejected,
    Source,
)

_TC = "leanprover/lean4:v4.36.0"
_FP = b"lean4-checker-policy-v1"
_CHECKING_DIR = Path(checking.__file__).resolve().parent
_U64 = struct.Struct("!Q")


class _FakeClock:
    def __init__(self, initial: float = 100.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, delta: float) -> None:
        self.now += delta


class FakeChecker:
    """Programmable strict ``ArtifactChecker`` double for unit tests."""

    def __init__(
        self,
        *,
        policy_fingerprint: bytes = _FP,
        compile_fn: Callable[[CheckRequest, Budget], CompileResult] | None = None,
        replay_fn: Callable[[CheckRequest, Bundle, Budget], ReplayResult] | None = None,
        forbid_compile: bool = False,
    ) -> None:
        self._policy_fingerprint = policy_fingerprint
        self._compile_fn = compile_fn
        self._replay_fn = replay_fn
        self._forbid_compile = forbid_compile
        self.compile_calls: list[CheckRequest] = []
        self.replay_calls: list[tuple[CheckRequest, Bundle]] = []

    @property
    def policy_fingerprint(self) -> bytes:
        return self._policy_fingerprint

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CompileResult:
        if self._forbid_compile:
            raise AssertionError("compile_and_check must not be called")
        self.compile_calls.append(request)
        if self._compile_fn is not None:
            return self._compile_fn(request, budget)
        budget.charge(1)
        tag = request.artifact.entrypoint.encode("utf-8")
        return CheckedBundle(Checked(b"inst:" + tag, b"type:" + tag), Bundle(b"bundle:" + tag))

    def replay(self, request: CheckRequest, bundle: Bundle, *, budget: Budget) -> ReplayResult:
        self.replay_calls.append((request, bundle))
        if self._replay_fn is not None:
            return self._replay_fn(request, bundle, budget)
        budget.charge(1)
        tag = request.artifact.entrypoint.encode("utf-8")
        return Checked(b"inst:" + tag, b"type:" + tag)


class FakeCheckStore:
    """Strict in-memory ``CheckStore`` tracking pin balance and optional faults."""

    def __init__(
        self,
        initial: dict[CheckKey, Record | Dispute] | None = None,
        *,
        on_pin_enter: Callable[[CheckKey, Budget], None] | None = None,
        on_pin_exit: Callable[[CheckKey], None] | None = None,
        on_commit: Callable[[CheckKey, Record, Budget], None] | None = None,
    ) -> None:
        self.entries: dict[CheckKey, Record | Dispute] = dict(initial) if initial else {}
        self._on_pin_enter = on_pin_enter
        self._on_pin_exit = on_pin_exit
        self._on_commit = on_commit
        self.evict_on_commit = False
        self.pin_log: list[CheckKey] = []
        self.commit_log: list[tuple[CheckKey, Record]] = []
        self.active_pins: dict[CheckKey, int] = {}
        self.open_pin_count = 0
        self.max_open_pins = 0
        self.total_pin_enters = 0
        self.total_pin_exits = 0

    def pin(
        self, key: CheckKey, *, budget: Budget
    ) -> AbstractContextManager[Record | Dispute | None]:
        @contextmanager
        def _guard() -> Iterator[Record | Dispute | None]:
            budget.charge(1)
            if self._on_pin_enter is not None:
                self._on_pin_enter(key, budget)
            self.pin_log.append(key)
            self.active_pins[key] = self.active_pins.get(key, 0) + 1
            self.open_pin_count += 1
            self.total_pin_enters += 1
            self.max_open_pins = max(self.max_open_pins, self.open_pin_count)
            try:
                yield self.entries.get(key)
            finally:
                remaining = self.active_pins[key] - 1
                assert remaining >= 0
                if remaining == 0:
                    del self.active_pins[key]
                else:
                    self.active_pins[key] = remaining
                self.open_pin_count -= 1
                self.total_pin_exits += 1
                if self._on_pin_exit is not None:
                    self._on_pin_exit(key)

        return _guard()

    def commit(self, key: CheckKey, record: Record, *, budget: Budget) -> Record | Dispute:
        budget.charge(1)
        self.commit_log.append((key, record))
        if self._on_commit is not None:
            self._on_commit(key, record, budget)
        existing = self.entries.get(key)
        if isinstance(existing, Dispute):
            return existing
        if existing is not None:
            if verdict_of(existing) == verdict_of(record):
                return existing
            dispute = Dispute(verdict_of(existing), verdict_of(record))
            self.entries[key] = dispute
            return dispute
        if not self.evict_on_commit:
            self.entries[key] = record
        return record


def _budget(work: int = 100_000, mem: int = 16_000_000, seconds: float = 30.0) -> Budget:
    return Budget(Limits(work=work, transient_bytes=mem, seconds=seconds))


def _defn(
    name: str,
    *,
    deps: tuple[str, ...] = (),
    sources: tuple[Source, ...] | None = None,
    toolchain: str = _TC,
) -> Definition:
    srcs = sources if sources is not None else (Source(f"{name}.lean", b"def x := 1\n"),)
    return Definition(
        ref=Ref(name),
        toolchain=toolchain,
        entrypoint=srcs[0].path,
        sources=srcs,
        dependencies=tuple(Ref(d) for d in deps),
    )


def _claim(name: str, *, deps: tuple[str, ...] = (), decl: str = "c") -> Claim:
    src = Source(f"{name}.lean", b"def c : Prop := True\n")
    return Claim(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=src.path,
        sources=(src,),
        declaration=decl,
        dependencies=tuple(Ref(d) for d in deps),
    )


def _axiom(name: str, *, deps: tuple[str, ...] = (), decl: str = "a") -> Axiom:
    src = Source(f"{name}.lean", b"axiom a : Prop\n")
    return Axiom(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=src.path,
        sources=(src,),
        declaration=decl,
        dependencies=tuple(Ref(d) for d in deps),
    )


def _proof(
    name: str,
    *,
    deps: tuple[str, ...] = (),
    assumps: tuple[str, ...] = (),
    target: str | None = None,
    sources: tuple[Source, ...] | None = None,
) -> Proof:
    srcs = (
        sources
        if sources is not None
        else (Source(f"{name}.lean", b"theorem p : True := trivial\n"),)
    )
    return Proof(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=srcs[0].path,
        sources=srcs,
        declaration="p",
        dependencies=tuple(Ref(d) for d in deps),
        assumptions=tuple(Ref(a) for a in assumps),
        target=Ref(target) if target is not None else None,
    )


def _refutation(
    name: str,
    *,
    target: str,
    deps: tuple[str, ...] = (),
    assumps: tuple[str, ...] = (),
) -> Refutation:
    src = Source(f"{name}.lean", b"theorem r : False := sorry\n")
    return Refutation(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=src.path,
        sources=(src,),
        declaration="r",
        target=Ref(target),
        dependencies=tuple(Ref(d) for d in deps),
        assumptions=tuple(Ref(a) for a in assumps),
    )


def _frame(raw: bytes) -> bytes:
    return _U64.pack(len(raw)) + raw


def _manual_check_key(
    *,
    fingerprint: bytes,
    role: bytes,
    artifact: Artifact,
    order: tuple[Source, ...],
    inputs: tuple[Binding, ...],
) -> CheckKey:
    parts = [
        b"dn-check-key-v1\x00",
        _frame(fingerprint),
        _frame(role),
        _frame(artifact.toolchain.encode("utf-8")),
        _frame(artifact.entrypoint.encode("utf-8")),
    ]
    decl = None if isinstance(artifact, Definition) else artifact.declaration
    parts.append(b"\x00" if decl is None else b"\x01" + _frame(decl.encode("utf-8")))
    has_target = isinstance(artifact, Refutation) or (
        isinstance(artifact, Proof) and artifact.target is not None
    )
    parts.append(b"\x01" if has_target else b"\x00")
    parts.append(_U64.pack(len(order)))
    for src in order:
        parts.extend((_frame(src.path.encode("utf-8")), _frame(src.content)))
    rows = sorted(
        (b.role.encode("ascii"), b.checked.instance, b.checked.checked_type) for b in inputs
    )
    parts.append(_U64.pack(len(rows)))
    for role_b, inst, ctype in rows:
        parts.extend((_frame(role_b), _frame(inst), _frame(ctype)))
    return CheckKey(hashlib.sha256(b"".join(parts)).digest())


def _seed_key(artifact: Artifact, inputs: tuple[Binding, ...] = ()) -> CheckKey:
    return compute_check_key(
        policy_fingerprint=_FP,
        artifact=artifact,
        compilation_order=artifact.sources,
        inputs=inputs,
        budget=_budget(),
    )


# --- Group 1: Public exports, stub deleted, AST imports, isolated import, validation ---


def test_public_exports_stub_deleted_and_runtime_type_hints() -> None:
    assert checking.__all__ == ["CheckPolicy", "CheckSession", "open_session"]
    assert not (_CHECKING_DIR / "__init__.pyi").exists()
    assert not (_CHECKING_DIR / "backends.pyi").exists()
    init_src = (_CHECKING_DIR / "__init__.py").read_text(encoding="utf-8")
    assert "from __future__ import annotations" not in init_src
    assert get_origin(CheckPolicy.__value__) is Literal
    assert set(get_args(CheckPolicy.__value__)) == {"reuse", "replay", "rebuild"}
    resolve_hints = get_type_hints(CheckSession.resolve)
    open_hints = get_type_hints(open_session)
    assert "artifact" in resolve_hints and "return" in resolve_hints
    assert "checker" in open_hints and "store" in open_hints and "return" in open_hints
    assert list(inspect.signature(CheckSession.resolve).parameters) == [
        "self",
        "artifact",
        "compilation_order",
        "policy",
        "budget",
    ]


def _check_ast_file(py_file: Path, allowed_rel: set[str]) -> None:
    tree = ast.parse(py_file.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            assert "cancel" not in node.id.lower()
        elif isinstance(node, ast.FunctionDef):
            assert "cancel" not in node.name.lower()
        elif isinstance(node, ast.Import):
            assert all(a.name.split(".")[0] in sys.stdlib_module_names for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level > 0:
            target = "." * node.level + (node.module or "")
            assert target in allowed_rel, f"disallowed relative import {target} in {py_file}"
        elif isinstance(node, ast.ImportFrom):
            assert node.module is not None
            assert node.module.split(".")[0] in sys.stdlib_module_names


def test_checking_package_has_no_cancel_symbols_or_disallowed_imports() -> None:
    allowed_rel = {"..budget", "..models", ".backends", "._inputs", "._keys", "._session"}
    for py_file in sorted(_CHECKING_DIR.glob("*.py")):
        _check_ast_file(py_file, allowed_rel)


_ISOLATED_SCRIPT = """\
import importlib.util, sys, types
from contextlib import nullcontext
from pathlib import Path

root = Path(sys.argv[1])
before = set(sys.modules)

def load(name, path, is_pkg=False):
    spec = importlib.util.spec_from_file_location(
        name, path, submodule_search_locations=[str(path.parent)] if is_pkg else None
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

pkg = types.ModuleType("v2")
pkg.__path__ = [str(root)]
sys.modules["v2"] = pkg
models = load("v2.models", root / "models.py")
budget_mod = load("v2.budget", root / "budget.py")
chk = load("v2.checking", root / "checking" / "__init__.py", is_pkg=True)
backends = sys.modules["v2.checking.backends"]

class Checker:
    policy_fingerprint = b"fp"
    def compile_and_check(self, request, *, budget):
        return backends.CheckedBundle(models.Checked(b"i", b"t"), backends.Bundle(b"b"))
    def replay(self, request, bundle, *, budget):
        return models.Checked(b"i", b"t")

class Store:
    def __init__(self):
        self.data = {}
    def pin(self, key, *, budget):
        return nullcontext(self.data.get(key))
    def commit(self, key, record, *, budget):
        self.data[key] = record
        return record

b = budget_mod.Budget(budget_mod.Limits(work=1000, transient_bytes=100_000, seconds=5.0))
d = models.Definition(
    ref=models.Ref("d"),
    toolchain="leanprover/lean4:v4.36.0",
    entrypoint="Main.lean",
    sources=(models.Source("Main.lean", b"def x := 1\\n"),),
)
with chk.open_session(checker=Checker(), store=Store(), budget=b) as session:
    out = session.resolve(d, d.sources, budget=b)
    assert out == models.Checked(b"i", b"t")

added = {m.split(".")[0] for m in set(sys.modules) - before}
assert added <= (sys.stdlib_module_names | {"v2"}), added
"""


def test_isolated_import_stdlib_only() -> None:
    v2_dir = _CHECKING_DIR.parent
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-c", _ISOLATED_SCRIPT, str(v2_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_open_session_rejects_empty_policy_fingerprint_and_invalid_policy() -> None:
    store = FakeCheckStore()
    with pytest.raises(ValueError, match="policy_fingerprint"):
        open_session(checker=FakeChecker(policy_fingerprint=b""), store=store, budget=_budget())
    art = _defn("d")
    with (
        open_session(checker=FakeChecker(), store=store, budget=_budget()) as session,
        pytest.raises(ValueError, match="invalid check policy"),
    ):
        session.resolve(art, art.sources, policy="rebuild_closure", budget=_budget())  # type: ignore[arg-type]


# --- Group 2: Golden CheckKey determinism, sensitivity, invariance, metering ---


def test_golden_check_key_matches_manual_digest_and_chunked_paths() -> None:
    big_bytes = b"0123456789abcdef" * 10_000  # 160 KiB (> 64 KiB chunk)
    big_path = ("αβγ∀∃→" * 4_000) + ".lean"  # 24,005 chars (> 16,384 UTF-8 chunk)
    src_small = Source("A.lean", b"def a := 1\n")
    src_large = Source(big_path, big_bytes)
    art = Proof(
        ref=Ref("p1"),
        toolchain=_TC,
        entrypoint="A.lean",
        sources=(src_large, src_small),
        declaration="p_decl",
        dependencies=(Ref("d1"),),
        assumptions=(Ref("c1"),),
        target=Ref("t1"),
    )
    order = (src_small, src_large)
    inputs = (
        Binding(Ref("t1"), "target", Checked(b"ti", b"tt"), Bundle(b"tb")),
        Binding(Ref("d1"), "dependency", Checked(b"di", b"dt"), Bundle(b"db")),
        Binding(Ref("c1"), "assumption", Checked(b"ci", b"ct"), Bundle(b"cb")),
    )
    got = compute_check_key(
        policy_fingerprint=_FP,
        artifact=art,
        compilation_order=order,
        inputs=inputs,
        budget=_budget(),
    )
    expected = _manual_check_key(
        fingerprint=_FP, role=b"proof", artifact=art, order=order, inputs=inputs
    )
    assert got == expected and len(got) == 32


def _key_for(art: Artifact, inputs: tuple[Binding, ...] = (), *, fp: bytes = _FP) -> CheckKey:
    return compute_check_key(
        policy_fingerprint=fp,
        artifact=art,
        compilation_order=art.sources,
        inputs=inputs,
        budget=_budget(),
    )


def test_check_key_sensitivity_across_all_roles_and_fields() -> None:
    s = (Source("M.lean", b"def x := 1\n"),)
    inp = (Binding(Ref("t"), "target", Checked(b"ti", b"tt"), Bundle(b"b")),)
    variants: list[tuple[Artifact, tuple[Binding, ...]]] = [
        (Definition(ref=Ref("x"), toolchain=_TC, entrypoint="M.lean", sources=s), ()),
        (Claim(ref=Ref("x"), toolchain=_TC, entrypoint="M.lean", sources=s, declaration="d"), ()),
        (Axiom(ref=Ref("x"), toolchain=_TC, entrypoint="M.lean", sources=s, declaration="d"), ()),
        (Proof(ref=Ref("x"), toolchain=_TC, entrypoint="M.lean", sources=s, declaration="d"), ()),
        (
            Proof(
                ref=Ref("x"),
                toolchain=_TC,
                entrypoint="M.lean",
                sources=s,
                declaration="d",
                target=Ref("t"),
            ),
            inp,
        ),
        (
            Refutation(
                ref=Ref("x"),
                toolchain=_TC,
                entrypoint="M.lean",
                sources=s,
                declaration="d",
                target=Ref("t"),
            ),
            inp,
        ),
    ]
    assert len({_key_for(art, inps) for art, inps in variants}) == len(variants)


def test_check_key_sensitivity_metadata_and_anti_collision() -> None:
    s1, s2 = Source("a", b"bc"), Source("ab", b"c")
    k_fp1 = _key_for(_defn("d", sources=(s1,)), fp=b"v1")
    k_fp2 = _key_for(_defn("d", sources=(s1,)), fp=b"v2")
    k_split = _key_for(_defn("d", sources=(s2,)), fp=b"v1")
    assert len({k_fp1, k_fp2, k_split}) == 3
    a1 = Definition(ref=Ref("d"), toolchain="ab", entrypoint="c", sources=(Source("c", b""),))
    a2 = Definition(ref=Ref("d"), toolchain="a", entrypoint="bc", sources=(Source("bc", b""),))
    assert _key_for(a1) != _key_for(a2)


def test_check_key_sensitivity_compilation_order() -> None:
    sa, sb = Source("A.lean", b"1"), Source("B.lean", b"2")
    art = _defn("d", sources=(sa, sb))
    k_ab = compute_check_key(
        policy_fingerprint=_FP,
        artifact=art,
        compilation_order=(sa, sb),
        inputs=(),
        budget=_budget(),
    )
    k_ba = compute_check_key(
        policy_fingerprint=_FP,
        artifact=art,
        compilation_order=(sb, sa),
        inputs=(),
        budget=_budget(),
    )
    assert k_ab != k_ba


def test_check_key_sensitivity_input_role_instance_and_checked_type() -> None:
    art = _proof("p")
    b_dep = Binding(Ref("x"), "dependency", Checked(b"i1", b"t1"), Bundle(b"b"))
    b_assump = Binding(Ref("x"), "assumption", Checked(b"i1", b"t1"), Bundle(b"b"))
    b_inst = Binding(Ref("x"), "dependency", Checked(b"i2", b"t1"), Bundle(b"b"))
    b_type = Binding(Ref("x"), "dependency", Checked(b"i1", b"t2"), Bundle(b"b"))
    keys = [
        compute_check_key(
            policy_fingerprint=_FP,
            artifact=art,
            compilation_order=art.sources,
            inputs=(binding,),
            budget=_budget(),
        )
        for binding in (b_dep, b_assump, b_inst, b_type)
    ]
    assert len(set(keys)) == 4


def _invariance_inputs() -> tuple[tuple[Binding, ...], tuple[Binding, ...]]:
    c1, c2 = Checked(b"i1", b"t1"), Checked(b"i2", b"t2")
    c3, c4 = Checked(b"i3", b"t3"), Checked(b"i4", b"t4")
    in1 = (
        Binding(Ref("a"), "dependency", c1, Bundle(b"b1")),
        Binding(Ref("z"), "dependency", c2, Bundle(b"b2")),
        Binding(Ref("m"), "assumption", c3, Bundle(b"b3")),
        Binding(Ref("n"), "assumption", c4, Bundle(b"b4")),
    )
    in2 = (
        Binding(Ref("n_new"), "assumption", c4, Bundle(b"DIFF4")),
        Binding(Ref("a_new"), "dependency", c2, Bundle(b"DIFF2")),
        Binding(Ref("z_new"), "dependency", c1, Bundle(b"DIFF1")),
        Binding(Ref("m_new"), "assumption", c3, Bundle(b"DIFF3")),
    )
    return in1, in2


def test_check_key_invariance_sources_order_refs_edges_and_bundle() -> None:
    sa, sb = Source("A.lean", b"1"), Source("B.lean", b"2")
    p1 = Proof(
        ref=Ref("p_alpha"),
        toolchain=_TC,
        entrypoint="A.lean",
        sources=(sa, sb),
        declaration="p",
        dependencies=(Ref("a"), Ref("z")),
        assumptions=(Ref("m"), Ref("n")),
    )
    p2 = Proof(
        ref=Ref("p_omega"),
        toolchain=_TC,
        entrypoint="A.lean",
        sources=(sb, sa),
        declaration="p",
        dependencies=(Ref("z_new"), Ref("a_new")),
        assumptions=(Ref("n_new"), Ref("m_new")),
    )
    in1, in2 = _invariance_inputs()
    order = (sa, sb)
    assert compute_check_key(
        policy_fingerprint=_FP, artifact=p1, compilation_order=order, inputs=in1, budget=_budget()
    ) == compute_check_key(
        policy_fingerprint=_FP, artifact=p2, compilation_order=order, inputs=in2, budget=_budget()
    )


def test_check_key_invariance_across_check_policies() -> None:
    store = FakeCheckStore()
    checker = FakeChecker()
    art = _defn("d")
    policies: tuple[CheckPolicy, ...] = ("reuse", "replay", "rebuild")
    for idx, pol in enumerate(policies):
        art_i = Definition(
            ref=Ref(f"d{idx}"), toolchain=_TC, entrypoint=art.entrypoint, sources=art.sources
        )
        with open_session(checker=checker, store=store, budget=_budget()) as session:
            session.resolve(art_i, art_i.sources, policy=pol, budget=_budget())
    assert len(set(store.pin_log)) == 1


def test_check_key_budget_metering_large_bytes_str_and_wide_inputs() -> None:
    big_src = Source("Big.lean", b"x" * 262_144)
    art_bytes = _defn("b", sources=(big_src,))
    with pytest.raises(BudgetExceeded) as exc_bytes:
        compute_check_key(
            policy_fingerprint=_FP,
            artifact=art_bytes,
            compilation_order=(big_src,),
            inputs=(),
            budget=_budget(work=2),
        )
    assert exc_bytes.value.cause == "work"

    big_str_src = Source("a" * 80_000, b"")
    art_str = _defn("s", sources=(big_str_src,))
    with pytest.raises(BudgetExceeded) as exc_mem:
        compute_check_key(
            policy_fingerprint=_FP,
            artifact=art_str,
            compilation_order=(big_str_src,),
            inputs=(),
            budget=_budget(work=10_000, mem=32_768),
        )
    assert exc_mem.value.cause == "transient_bytes"

    wide_inputs = tuple(
        Binding(Ref(f"r{i}"), "dependency", Checked(f"i{i}".encode(), b"t"), Bundle(b"b"))
        for i in range(100)
    )
    with pytest.raises(BudgetExceeded) as exc_in:
        compute_check_key(
            policy_fingerprint=_FP,
            artifact=_defn("w"),
            compilation_order=_defn("w").sources,
            inputs=wide_inputs,
            budget=_budget(work=10_000, mem=4_096),
        )
    assert exc_in.value.cause == "transient_bytes"


# --- Group 3: Full (CheckPolicy x store_entry) matrix, disputes, races, bindings ---


@pytest.mark.parametrize("policy", ["reuse", "replay", "rebuild"])
@pytest.mark.parametrize(
    "dispute",
    [
        Dispute(Checked(b"i1", b"t1"), Checked(b"i2", b"t2")),
        Dispute(Checked(b"i1", b"t1"), Rejected("bad")),
        Dispute(Rejected("bad"), Checked(b"i1", b"t1")),
        Dispute(Rejected("bad1"), Rejected("bad2")),
    ],
)
def test_dispute_short_circuits_all_policies_with_zero_checker_calls(
    policy: CheckPolicy, dispute: Dispute
) -> None:
    art = _defn("d")
    key = _seed_key(art)
    store = FakeCheckStore({key: dispute})
    checker = FakeChecker(forbid_compile=True)
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        outcome = session.resolve(art, art.sources, policy=policy, budget=_budget())
    assert outcome == Incomplete("disputed")
    assert checker.compile_calls == [] and checker.replay_calls == []
    assert store.commit_log == []
    assert dispute.first != dispute.second


def test_reuse_matrix_miss_checked_and_rejected() -> None:
    d_miss, d_hit, d_rej = _defn("miss"), _defn("hit"), _defn("rej")
    c_hit = Checked(b"hi", b"ht")
    store = FakeCheckStore(
        {
            _seed_key(d_hit): CheckedBundle(c_hit, Bundle(b"hb")),
            _seed_key(d_rej): Rejected("type_error"),
        }
    )
    checker = FakeChecker()
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        assert session.resolve(d_hit, d_hit.sources, policy="reuse", budget=_budget()) == c_hit
        assert session.resolve(d_rej, d_rej.sources, policy="reuse", budget=_budget()) == Rejected(
            "type_error"
        )
        assert checker.compile_calls == []
        out_miss = session.resolve(d_miss, d_miss.sources, policy="reuse", budget=_budget())
        assert isinstance(out_miss, Checked) and len(checker.compile_calls) == 1
        assert len(store.commit_log) == 1


def test_replay_matrix_never_compiles_and_detects_contradictions() -> None:
    d_miss, d_rej, d_ok, d_bad = _defn("miss"), _defn("rej"), _defn("ok"), _defn("bad")
    c_ok = Checked(b"inst:ok.lean", b"type:ok.lean")
    c_bad = Checked(b"inst:bad.lean", b"type:bad.lean")
    k_bad = _seed_key(d_bad)
    store = FakeCheckStore(
        {
            _seed_key(d_rej): Rejected("old_err"),
            _seed_key(d_ok): CheckedBundle(c_ok, Bundle(b"ok_b")),
            k_bad: CheckedBundle(c_bad, Bundle(b"bad_b")),
        }
    )

    def replay_fn(req: CheckRequest, bundle: Bundle, budget: Budget) -> ReplayResult:
        budget.charge(1)
        if req.artifact.ref == Ref("ok"):
            assert bundle == Bundle(b"ok_b")
            return c_ok
        return Rejected("kernel_mismatch")

    checker = FakeChecker(replay_fn=replay_fn, forbid_compile=True)
    with open_session(checker=checker, store=store, budget=_budget()) as session:

        def resolve(art: Artifact, policy: CheckPolicy = "replay") -> object:
            return session.resolve(art, art.sources, policy=policy, budget=_budget())

        assert resolve(d_miss) == Incomplete("missing_record")
        assert resolve(d_rej) == Incomplete("missing_bundle")
        assert resolve(d_ok) == c_ok
        assert resolve(d_bad) == Incomplete("disputed")
        alias = Definition(
            ref=Ref("alias"), toolchain=_TC, entrypoint=d_bad.entrypoint, sources=d_bad.sources
        )
        replays = len(checker.replay_calls)
        assert resolve(alias, "reuse") == Incomplete("disputed")
        assert len(checker.replay_calls) == replays
    assert store.entries[k_bad] == Dispute(c_bad, Rejected("kernel_mismatch"))


def test_replay_checked_contradiction_and_no_fallback_on_incomplete() -> None:
    d_diff, d_inc = _defn("diff"), _defn("inc")
    c0 = Checked(b"old_i", b"old_t")
    store = FakeCheckStore(
        {
            _seed_key(d_diff): CheckedBundle(c0, Bundle(b"b0")),
            _seed_key(d_inc): CheckedBundle(c0, Bundle(b"b1")),
        }
    )

    def replay_fn(req: CheckRequest, _bundle: Bundle, _budget: Budget) -> ReplayResult:
        if req.artifact.ref == Ref("diff"):
            return Checked(b"new_i", b"old_t")
        return Incomplete("sandbox_crash")

    checker = FakeChecker(replay_fn=replay_fn, forbid_compile=True)
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        assert session.resolve(
            d_diff, d_diff.sources, policy="replay", budget=_budget()
        ) == Incomplete("disputed")
        commits_before = len(store.commit_log)
        assert session.resolve(
            d_inc, d_inc.sources, policy="replay", budget=_budget()
        ) == Incomplete("sandbox_crash")
        assert len(store.commit_log) == commits_before
    assert isinstance(store.entries[_seed_key(d_diff)], Dispute)


def test_rebuild_matrix_agree_contradict_and_no_fallback_on_incomplete() -> None:
    d_ok, d_contra, d_rej_contra, d_inc = _defn("ok"), _defn("contra"), _defn("rc"), _defn("inc")
    c0 = Checked(b"i0", b"t0")
    store = FakeCheckStore(
        {
            _seed_key(d_ok): CheckedBundle(c0, Bundle(b"b0")),
            _seed_key(d_contra): CheckedBundle(c0, Bundle(b"b0")),
            _seed_key(d_rej_contra): Rejected("cause_a"),
            _seed_key(d_inc): Rejected("cause_keep"),
        }
    )

    def compile_fn(req: CheckRequest, _budget: Budget) -> CompileResult:
        if req.artifact.ref == Ref("ok"):
            return CheckedBundle(c0, Bundle(b"b0_rebuilt"))
        if req.artifact.ref == Ref("contra"):
            return CheckedBundle(Checked(b"i1", b"t0"), Bundle(b"b1"))
        if req.artifact.ref == Ref("rc"):
            return Rejected("cause_b")
        return Incomplete("oom")

    checker = FakeChecker(compile_fn=compile_fn)
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        assert session.resolve(d_ok, d_ok.sources, policy="rebuild", budget=_budget()) == c0
        assert session.resolve(
            d_contra, d_contra.sources, policy="rebuild", budget=_budget()
        ) == Incomplete("disputed")
        assert session.resolve(
            d_rej_contra, d_rej_contra.sources, policy="rebuild", budget=_budget()
        ) == Incomplete("disputed")
        commits_before = len(store.commit_log)
        assert session.resolve(
            d_inc, d_inc.sources, policy="rebuild", budget=_budget()
        ) == Incomplete("oom")
        assert len(store.commit_log) == commits_before
    assert store.entries[_seed_key(d_rej_contra)] == Dispute(
        Rejected("cause_a"), Rejected("cause_b")
    )


def test_concurrent_race_on_commit_promotes_and_short_circuits_in_session() -> None:
    d1 = _defn("r1")
    d2 = Definition(ref=Ref("r2"), toolchain=_TC, entrypoint=d1.entrypoint, sources=d1.sources)
    key = _seed_key(d1)

    def inject_rival(k: CheckKey, _record: Record, _budget: Budget) -> None:
        if k not in store.entries:
            store.entries[k] = Rejected("rival_writer")

    store = FakeCheckStore(on_commit=inject_rival)
    checker = FakeChecker()
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        assert session.resolve(d1, d1.sources, policy="reuse", budget=_budget()) == Incomplete(
            "disputed"
        )
        pin_count = len(store.pin_log)
        assert session.resolve(d2, d2.sources, policy="reuse", budget=_budget()) == Incomplete(
            "disputed"
        )
        assert len(store.pin_log) == pin_count
        assert len(checker.compile_calls) == 1
    assert isinstance(store.entries[key], Dispute)


def test_downstream_binding_propagation_sorted_by_role_and_ref() -> None:
    d_z = _defn("dz")
    d_a = _defn("da")
    c_assump = _claim("ca")
    c_target = _claim("ct")
    proof = _proof("p", deps=("dz", "da"), assumps=("ca",), target="ct")
    store = FakeCheckStore(
        {
            _seed_key(d_z): CheckedBundle(Checked(b"iz", b"tz"), Bundle(b"bz")),
            _seed_key(c_target): CheckedBundle(Checked(b"it", b"tt"), Bundle(b"bt")),
        }
    )
    checker = FakeChecker()
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        session.resolve(d_z, d_z.sources, policy="reuse", budget=_budget())
        c_da = session.resolve(d_a, d_a.sources, policy="reuse", budget=_budget())
        c_ca = session.resolve(c_assump, c_assump.sources, policy="reuse", budget=_budget())
        session.resolve(c_target, c_target.sources, policy="reuse", budget=_budget())
        session.resolve(proof, proof.sources, policy="reuse", budget=_budget())
    assert isinstance(c_da, Checked) and isinstance(c_ca, Checked)
    req = checker.compile_calls[-1]
    assert req.artifact == proof
    assert req.inputs == (
        Binding(Ref("ca"), "assumption", c_ca, Bundle(b"bundle:ca.lean")),
        Binding(Ref("da"), "dependency", c_da, Bundle(b"bundle:da.lean")),
        Binding(Ref("dz"), "dependency", Checked(b"iz", b"tz"), Bundle(b"bz")),
        Binding(Ref("ct"), "target", Checked(b"it", b"tt"), Bundle(b"bt")),
    )


# --- Group 4: Direct-prerequisite gating & Blocked precedence ---


def _setup_prereq_states(session: CheckSession, store: FakeCheckStore) -> None:
    d_rej = _defn("z_rej")
    d_blk = _defn("m_blk", deps=("missing_parent",))
    d_inc = _defn("a_inc")
    store.entries[_seed_key(d_rej)] = Rejected("bad")
    assert session.resolve(d_rej, d_rej.sources, policy="reuse", budget=_budget()) == Rejected(
        "bad"
    )
    assert session.resolve(d_blk, d_blk.sources, policy="reuse", budget=_budget()) == Blocked(
        "missing_prerequisite", Ref("missing_parent")
    )
    assert session.resolve(d_inc, d_inc.sources, policy="replay", budget=_budget()) == Incomplete(
        "missing_record"
    )


@pytest.mark.parametrize(
    ("edges", "expected"),
    [
        (("a_inc", "z_rej"), Blocked("rejected_prerequisite", Ref("z_rej"))),
        (("a_missing", "z_rej"), Blocked("rejected_prerequisite", Ref("z_rej"))),
        (("m_blk", "z_rej"), Blocked("rejected_prerequisite", Ref("z_rej"))),
        (("a_inc", "z_missing"), Blocked("missing_prerequisite", Ref("z_missing"))),
        (("m_blk", "z_missing"), Blocked("missing_prerequisite", Ref("z_missing"))),
        (("a_inc", "m_blk"), Blocked("blocked_prerequisite", Ref("m_blk"))),
    ],
)
def test_blocked_pairwise_precedence_overrides_ref_order(
    edges: tuple[str, str], expected: Blocked
) -> None:
    store = FakeCheckStore()
    checker = FakeChecker()
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        _setup_prereq_states(session, store)
        pins_before = len(store.pin_log)
        for idx, pair in enumerate((edges, (edges[1], edges[0]))):
            node = _defn(f"down_{idx}", deps=pair)
            assert session.resolve(node, node.sources, policy="reuse", budget=_budget()) == expected
        assert len(store.pin_log) == pins_before
        assert checker.compile_calls == [] and checker.replay_calls == []


def test_blocked_four_way_precedence_and_min_ref_tie_break() -> None:
    store = FakeCheckStore()
    checker = FakeChecker()
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        _setup_prereq_states(session, store)
        d_rej_a = _defn("b_rej")
        store.entries[_seed_key(d_rej_a)] = Rejected("bad2")
        session.resolve(d_rej_a, d_rej_a.sources, policy="reuse", budget=_budget())

        # 4-way across dependencies, assumptions, and target: Rejected wins, tie-broken by min(ref).
        refut = _refutation(
            "r4", deps=("a_inc", "m_blk", "z_rej"), assumps=("a_miss",), target="b_rej"
        )
        assert session.resolve(refut, refut.sources, policy="reuse", budget=_budget()) == Blocked(
            "rejected_prerequisite", Ref("b_rej")
        )
        # Missing tie-break across roles.
        p_miss = _proof("pm", deps=("z_miss",), assumps=("a_miss",), target="m_miss")
        assert session.resolve(p_miss, p_miss.sources, policy="reuse", budget=_budget()) == Blocked(
            "missing_prerequisite", Ref("a_miss")
        )
        # Blocked tie-break and transitive blocking.
        d_blk2 = _defn("a_blk", deps=("missing_parent",))
        session.resolve(d_blk2, d_blk2.sources, policy="reuse", budget=_budget())
        p_blk = _proof("pb", deps=("m_blk",), assumps=("a_blk",))
        assert session.resolve(p_blk, p_blk.sources, policy="reuse", budget=_budget()) == Blocked(
            "blocked_prerequisite", Ref("a_blk")
        )
        # Incomplete tie-break.
        d_inc2 = _defn("b_inc")
        session.resolve(d_inc2, d_inc2.sources, policy="replay", budget=_budget())
        p_inc = _proof("pi", deps=("b_inc",), assumps=("a_inc",))
        assert session.resolve(p_inc, p_inc.sources, policy="reuse", budget=_budget()) == Blocked(
            "incomplete_prerequisite", Ref("a_inc")
        )


# --- Group 5: compilation_order permutation validation ---


def _assert_bad_order(session: CheckSession, art: Artifact, bad: tuple[Source, ...]) -> None:
    with pytest.raises(ValueError, match="permutation"):
        session.resolve(art, bad, budget=_budget())


def test_compilation_order_validation_rejects_mismatches_and_accepts_permutations() -> None:
    sa, sb = Source("A.lean", b"def a := 1\n"), Source("B.lean", b"def b := 2\n")
    art = _defn("d", sources=(sa, sb))
    store, checker = FakeCheckStore(), FakeChecker()
    bad_orders: list[tuple[Source, ...]] = [
        (sa,),
        (sa, sb, sa),
        (sa, Source("B.lean", b"def b := 3\n")),
        (sa, Source("C.lean", b"def b := 2\n")),
        (sa, sa),
    ]
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        for bad in bad_orders:
            _assert_bad_order(session, art, bad)
        assert store.pin_log == [] and checker.compile_calls == []
        assert isinstance(session.resolve(art, (sb, sa), budget=_budget()), Checked)
        art_copy = _defn("d2", sources=(sa, sb))
        copies = (Source("B.lean", b"def b := 2\n"), Source("A.lean", b"def a := 1\n"))
        assert isinstance(session.resolve(art_copy, copies, budget=_budget()), Checked)
        dup1, dup2 = Source("Same.lean", b"1"), Source("Same.lean", b"2")
        art_dup = _defn("dup", sources=(dup1, dup2))
        _assert_bad_order(session, art_dup, (dup1, dup1))
        assert isinstance(session.resolve(art_dup, (dup2, dup1), budget=_budget()), Checked)


def test_compilation_order_value_fallback_meters_large_sources() -> None:
    s1 = Source("A.lean", b"x" * 200_000)
    s2 = Source("B.lean", b"y" * 200_000)
    art = _defn("big", sources=(s1, s2))
    copies = (Source("B.lean", b"y" * 200_000), Source("A.lean", b"x" * 200_000))
    with open_session(checker=FakeChecker(), store=FakeCheckStore(), budget=_budget()) as session:
        with pytest.raises(BudgetExceeded) as exc:
            session.resolve(art, copies, budget=_budget(work=2))
        assert exc.value.cause == "work"


# --- Group 6: Same-Ref re-resolution ---


def test_same_ref_conclusive_is_idempotent_across_policies_and_rejects_conflicts() -> None:
    sa, sb = Source("A.lean", b"1"), Source("B.lean", b"2")
    art = _defn("d", sources=(sa, sb))
    store = FakeCheckStore()
    checker = FakeChecker()
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        first = session.resolve(art, (sa, sb), policy="reuse", budget=_budget())
        assert isinstance(first, Checked)
        pins_after = len(store.pin_log)
        for pol in ("reuse", "replay", "rebuild"):
            assert session.resolve(art, (sa, sb), policy=pol, budget=_budget()) == first
        # Identical-by-value copy is also idempotent.
        art_eq = _defn("d", sources=(Source("A.lean", b"1"), Source("B.lean", b"2")))
        order_eq = (Source("A.lean", b"1"), Source("B.lean", b"2"))
        assert session.resolve(art_eq, order_eq, policy="rebuild", budget=_budget()) == first
        assert len(store.pin_log) == pins_after and len(checker.compile_calls) == 1
        # Conflicting compilation_order or differing artifact raises ValueError.
        with pytest.raises(ValueError, match="conflicting compilation_order"):
            session.resolve(art, (sb, sa), budget=_budget())
        art_diff = _defn("d", sources=(sa, sb), toolchain="leanprover/lean4:v4.35.0")
        with pytest.raises(ValueError, match="conflicting artifact"):
            session.resolve(art_diff, (sa, sb), budget=_budget())


def test_same_ref_retry_after_incomplete_and_blocked_and_conflict_check() -> None:
    parent = _defn("p")
    child = _defn("c", deps=("p",))
    attempts = 0

    def compile_fn(req: CheckRequest, _budget: Budget) -> CompileResult:
        nonlocal attempts
        attempts += 1
        if req.artifact.ref == Ref("p") and attempts == 1:
            return Incomplete("transient_io")
        tag = req.artifact.ref.encode("utf-8")
        return CheckedBundle(Checked(b"i:" + tag, b"t:" + tag), Bundle(b"b:" + tag))

    store = FakeCheckStore()
    checker = FakeChecker(compile_fn=compile_fn)
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        assert session.resolve(child, child.sources, budget=_budget()) == Blocked(
            "missing_prerequisite", Ref("p")
        )
        # Conflicting artifact even after Blocked raises ValueError.
        with pytest.raises(ValueError, match="conflicting artifact"):
            session.resolve(_defn("c", deps=()), _defn("c", deps=()).sources, budget=_budget())
        assert session.resolve(parent, parent.sources, budget=_budget()) == Incomplete(
            "transient_io"
        )
        assert session.resolve(child, child.sources, budget=_budget()) == Blocked(
            "incomplete_prerequisite", Ref("p")
        )
        # Retry parent -> succeeds; retry child -> now succeeds!
        assert session.resolve(parent, parent.sources, budget=_budget()) == Checked(b"i:p", b"t:p")
        assert session.resolve(child, child.sources, budget=_budget()) == Checked(b"i:c", b"t:c")


def test_failed_resolve_exception_leaves_session_state_uncorrupted() -> None:
    d = _defn("d")
    fail_once = True

    def compile_fn(_req: CheckRequest, _budget: Budget) -> CompileResult:
        nonlocal fail_once
        if fail_once:
            fail_once = False
            raise RuntimeError("transient_backend_crash")
        return CheckedBundle(Checked(b"ok", b"ty"), Bundle(b"b"))

    with open_session(
        checker=FakeChecker(compile_fn=compile_fn), store=FakeCheckStore(), budget=_budget()
    ) as session:
        with pytest.raises(RuntimeError, match="transient_backend_crash"):
            session.resolve(d, d.sources, budget=_budget())
        # Retry works cleanly without seeing partial state.
        assert session.resolve(d, d.sources, budget=_budget()) == Checked(b"ok", b"ty")


# --- Group 7: Malformed checker output ---


@pytest.mark.parametrize("bad_checked", [Checked(b"", b"type"), Checked(b"inst", b"")])
def test_malformed_checker_output_on_compile_and_replay_never_commits(
    bad_checked: Checked,
) -> None:
    d_comp, d_rep = _defn("comp"), _defn("rep")
    store = FakeCheckStore(
        {_seed_key(d_rep): CheckedBundle(Checked(b"good_i", b"good_t"), Bundle(b"b"))}
    )
    checker = FakeChecker(
        compile_fn=lambda _r, _b: CheckedBundle(bad_checked, Bundle(b"b")),
        replay_fn=lambda _r, _bnd, _b: bad_checked,
    )
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        assert session.resolve(
            d_comp, d_comp.sources, policy="reuse", budget=_budget()
        ) == Incomplete("malformed_checker_result")
        assert session.resolve(
            d_rep, d_rep.sources, policy="replay", budget=_budget()
        ) == Incomplete("malformed_checker_result")
    assert store.commit_log == []


def test_empty_bundle_with_valid_checked_is_accepted() -> None:
    d = _defn("d")
    checker = FakeChecker(compile_fn=lambda _r, _b: CheckedBundle(Checked(b"i", b"t"), Bundle(b"")))
    with open_session(checker=checker, store=FakeCheckStore(), budget=_budget()) as session:
        assert session.resolve(d, d.sources, budget=_budget()) == Checked(b"i", b"t")


# --- Group 8: Pin lifecycle, deduplication, leak & budget scope tests ---


def test_pin_deduplication_miss_cleanup_and_instant_eviction() -> None:
    d1 = _defn("d1")
    d2 = Definition(ref=Ref("d2"), toolchain=_TC, entrypoint=d1.entrypoint, sources=d1.sources)
    store = FakeCheckStore({_seed_key(d1): CheckedBundle(Checked(b"i", b"t"), Bundle(b"b"))})
    with open_session(checker=FakeChecker(), store=store, budget=_budget()) as session:
        session.resolve(d1, d1.sources, budget=_budget())
        session.resolve(d2, d2.sources, budget=_budget())
        assert store.max_open_pins == 1 and store.open_pin_count == 1
        # Replay miss must NOT keep pin open.
        d_miss = _defn("miss")
        assert session.resolve(
            d_miss, d_miss.sources, policy="replay", budget=_budget()
        ) == Incomplete("missing_record")
        assert store.open_pin_count == 1
        # Instant eviction after commit must NOT leak a pin or poison _pinned.
        store.evict_on_commit = True
        d_evict = _defn("evict")
        assert isinstance(session.resolve(d_evict, d_evict.sources, budget=_budget()), Checked)
        assert store.open_pin_count == 1
    assert store.open_pin_count == 0 and store.total_pin_enters == store.total_pin_exits


def test_pin_release_on_multi_pin_teardown_error() -> None:
    d1, d2 = _defn("d1"), _defn("d2")
    k1, k2 = _seed_key(d1), _seed_key(d2)
    exited: list[CheckKey] = []

    def fail_on_second_exit(key: CheckKey) -> None:
        exited.append(key)
        if key == k2:
            raise OSError("disk_unmount_error")

    store = FakeCheckStore(
        {
            k1: CheckedBundle(Checked(b"i1", b"t1"), Bundle(b"b1")),
            k2: CheckedBundle(Checked(b"i2", b"t2"), Bundle(b"b2")),
        },
        on_pin_exit=fail_on_second_exit,
    )
    with (
        pytest.raises(OSError, match="disk_unmount_error"),
        open_session(checker=FakeChecker(), store=store, budget=_budget()) as session,
    ):
        session.resolve(d1, d1.sources, budget=_budget())
        session.resolve(d2, d2.sources, budget=_budget())
        assert store.open_pin_count == 2
    assert exited == [k2, k1]
    assert store.open_pin_count == 0 and store.total_pin_enters == store.total_pin_exits
    with pytest.raises(RuntimeError, match="closed"):
        session.resolve(d1, d1.sources, budget=_budget())


def test_pin_release_on_mid_session_budget_abort() -> None:
    d1, d2 = _defn("d1"), _defn("d2")
    k1 = _seed_key(d1)
    store = FakeCheckStore({k1: CheckedBundle(Checked(b"i1", b"t1"), Bundle(b"b1"))})
    with (
        pytest.raises(BudgetExceeded),
        open_session(checker=FakeChecker(), store=store, budget=_budget()) as session,
    ):
        assert session.resolve(d1, d1.sources, budget=_budget()) == Checked(b"i1", b"t1")
        assert store.open_pin_count == 1
        session.resolve(d2, d2.sources, budget=_budget(work=1))
    assert store.open_pin_count == 0 and store.total_pin_enters == store.total_pin_exits


def test_pin_exit_never_charges_budget_even_after_deadline_expiry() -> None:
    clock = _FakeClock()
    d = _defn("d")
    store = FakeCheckStore({_seed_key(d): CheckedBundle(Checked(b"i", b"t"), Bundle(b"b"))})
    b = Budget(Limits(work=10, transient_bytes=64_000, seconds=1.0), _clock=clock)
    with open_session(checker=FakeChecker(), store=store, budget=b) as session:
        assert session.resolve(d, d.sources, budget=b) == Checked(b"i", b"t")
        clock.advance(5.0)  # Expire deadline before session exit!
    assert store.open_pin_count == 0
    assert store.total_pin_enters == store.total_pin_exits == 1


def test_session_single_use_and_caller_exception_releases_pins() -> None:
    d = _defn("d")
    store = FakeCheckStore({_seed_key(d): CheckedBundle(Checked(b"i", b"t"), Bundle(b"b"))})
    cm = open_session(checker=FakeChecker(), store=store, budget=_budget())
    with pytest.raises(KeyError, match="caller_boom"), cm as session:
        session.resolve(d, d.sources, budget=_budget())
        assert store.open_pin_count == 1
        raise KeyError("caller_boom")
    assert store.open_pin_count == 0
    with pytest.raises(RuntimeError), cm:
        pass


def test_budget_scope_attribution_call_vs_attempt() -> None:
    op = Budget(Limits(work=100, transient_bytes=1_000_000, seconds=60.0))
    call_exhausted = op.restrict(
        Limits(work=1, transient_bytes=1_000_000, seconds=60.0), scope="call"
    )
    call_exhausted.charge(1)
    with pytest.raises(BudgetExceeded) as exc_open:
        open_session(checker=FakeChecker(), store=FakeCheckStore(), budget=call_exhausted)
    assert exc_open.value.scope == "call"

    call_b = op.restrict(Limits(work=20, transient_bytes=1_000_000, seconds=60.0), scope="call")
    d1, d2 = _defn("d1"), _defn("d2")
    store = FakeCheckStore({_seed_key(d2): CheckedBundle(Checked(b"i", b"t"), Bundle(b"b"))})
    with open_session(checker=FakeChecker(), store=store, budget=call_b) as session:
        tight_attempt = call_b.restrict(
            Limits(work=1, transient_bytes=1_000_000, seconds=60.0), scope="attempt"
        )
        with pytest.raises(BudgetExceeded) as exc_attempt:
            session.resolve(d1, d1.sources, budget=tight_attempt)
        assert exc_attempt.value.scope == "attempt"
        # Enclosing call budget still works for a subsequent attempt.
        normal_attempt = call_b.restrict(
            Limits(work=10, transient_bytes=1_000_000, seconds=60.0), scope="attempt"
        )
        assert session.resolve(d2, d2.sources, budget=normal_attempt) == Checked(b"i", b"t")
    assert store.open_pin_count == 0


def test_post_commit_pin_sees_concurrent_dispute() -> None:
    d = _defn("d")
    key = _seed_key(d)
    pin_calls = 0

    def flip_to_dispute_on_second_pin(k: CheckKey, _budget: Budget) -> None:
        nonlocal pin_calls
        pin_calls += 1
        if pin_calls == 2 and k == key:
            store.entries[k] = Dispute(Checked(b"i", b"t"), Rejected("late_rival"))

    store = FakeCheckStore(on_pin_enter=flip_to_dispute_on_second_pin)
    with open_session(checker=FakeChecker(), store=store, budget=_budget()) as session:
        assert session.resolve(d, d.sources, budget=_budget()) == Incomplete("disputed")
        assert store.open_pin_count == 1
    assert store.open_pin_count == 0


def test_all_artifact_roles_and_rejected_idempotence_end_to_end() -> None:
    defn = _defn("d")
    ax = _axiom("ax", deps=("d",))
    cl = _claim("cl", deps=("d",))
    prf = _proof("prf", deps=("d",), assumps=("ax",), target="cl")
    ref = _refutation("ref", deps=("d",), assumps=("ax",), target="cl")
    rej = _defn("bad_d")
    store = FakeCheckStore({_seed_key(rej): Rejected("bad_def")})
    checker = FakeChecker()
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        for art in (defn, ax, cl, prf, ref):
            assert isinstance(session.resolve(art, art.sources, budget=_budget()), Checked)
        assert session.resolve(rej, rej.sources, policy="reuse", budget=_budget()) == Rejected(
            "bad_def"
        )
        pins_before = len(store.pin_log)
        for pol in ("reuse", "replay", "rebuild"):
            assert session.resolve(rej, rej.sources, policy=pol, budget=_budget()) == Rejected(
                "bad_def"
            )
        assert len(store.pin_log) == pins_before
    assert store.open_pin_count == 0


def test_outer_call_budget_exhaustion_reports_call_scope_and_releases_pins() -> None:
    op = Budget(Limits(work=100, transient_bytes=1_000_000, seconds=60.0))
    call_b = op.restrict(Limits(work=6, transient_bytes=1_000_000, seconds=60.0), scope="call")
    d1, d2 = _defn("d1"), _defn("d2")
    store = FakeCheckStore({_seed_key(d1): CheckedBundle(Checked(b"i1", b"t1"), Bundle(b"b1"))})
    with (
        pytest.raises(BudgetExceeded) as exc,
        open_session(checker=FakeChecker(), store=store, budget=call_b) as session,
    ):
        attempt1 = call_b.restrict(
            Limits(work=10, transient_bytes=1_000_000, seconds=60.0), scope="attempt"
        )
        assert session.resolve(d1, d1.sources, budget=attempt1) == Checked(b"i1", b"t1")
        assert store.open_pin_count == 1
        attempt2 = call_b.restrict(
            Limits(work=10, transient_bytes=1_000_000, seconds=60.0), scope="attempt"
        )
        session.resolve(d2, d2.sources, budget=attempt2)
    assert exc.value.scope == "call"
    assert store.open_pin_count == 0 and store.total_pin_enters == store.total_pin_exits


def test_budget_abort_during_commit_releases_all_pins() -> None:
    d_hit, d_miss = _defn("hit"), _defn("miss")
    store = FakeCheckStore(
        {_seed_key(d_hit): CheckedBundle(Checked(b"ih", b"th"), Bundle(b"bh"))},
        on_commit=lambda _k, _r, b: b.charge(10_000),
    )
    with (
        pytest.raises(BudgetExceeded),
        open_session(checker=FakeChecker(), store=store, budget=_budget()) as session,
    ):
        assert session.resolve(d_hit, d_hit.sources, budget=_budget()) == Checked(b"ih", b"th")
        session.resolve(d_miss, d_miss.sources, budget=_budget(work=20))
    assert store.open_pin_count == 0 and store.total_pin_enters == store.total_pin_exits


def test_budget_abort_during_post_commit_pin_releases_pins_and_allows_retry() -> None:
    d_hit, d_miss = _defn("hit"), _defn("miss")
    k_miss = _seed_key(d_miss)
    miss_pin_calls = 0

    def fail_post_commit_pin(k: CheckKey, b: Budget) -> None:
        nonlocal miss_pin_calls
        if k == k_miss:
            miss_pin_calls += 1
            if miss_pin_calls == 2:
                b.charge(10_000)

    store = FakeCheckStore(
        {_seed_key(d_hit): CheckedBundle(Checked(b"ih", b"th"), Bundle(b"bh"))},
        on_pin_enter=fail_post_commit_pin,
    )
    with open_session(checker=FakeChecker(), store=store, budget=_budget()) as session:
        assert session.resolve(d_hit, d_hit.sources, budget=_budget()) == Checked(b"ih", b"th")
        with pytest.raises(BudgetExceeded):
            session.resolve(d_miss, d_miss.sources, budget=_budget(work=20))
        assert store.open_pin_count == 1
        # Retry with ample budget succeeds because failed attempt did not corrupt _resolved.
        assert isinstance(session.resolve(d_miss, d_miss.sources, budget=_budget()), Checked)
        assert store.open_pin_count == 2
    assert store.open_pin_count == 0 and store.total_pin_enters == store.total_pin_exits


def test_mid_session_dispute_invalidates_checked_ref_alias_and_blocks_downstream() -> None:
    src = (Source("Shared.lean", b"def shared := 1\n"),)
    art_a = Definition(ref=Ref("A"), toolchain=_TC, entrypoint="Shared.lean", sources=src)
    art_b = Definition(ref=Ref("B"), toolchain=_TC, entrypoint="Shared.lean", sources=src)
    art_c = _defn("C", deps=("A",))
    c0 = Checked(b"i0", b"t0")
    store = FakeCheckStore({_seed_key(art_a): CheckedBundle(c0, Bundle(b"b0"))})
    checker = FakeChecker(replay_fn=lambda _r, _bnd, _b: Rejected("replay_contradiction"))
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        assert session.resolve(art_a, src, policy="reuse", budget=_budget()) == c0
        assert session.resolve(art_b, src, policy="replay", budget=_budget()) == Incomplete(
            "disputed"
        )
        # Re-resolving A must NOT return stale Checked.
        assert session.resolve(art_a, src, policy="reuse", budget=_budget()) == Incomplete(
            "disputed"
        )
        # Downstream consumer C must NOT bind disputed A; it must block as incomplete_prerequisite.
        assert session.resolve(art_c, art_c.sources, policy="reuse", budget=_budget()) == Blocked(
            "incomplete_prerequisite", Ref("A")
        )
    assert store.open_pin_count == 0


def test_mid_session_dispute_invalidates_rejected_ref_alias_and_downstream_rank() -> None:
    src = (Source("RejShared.lean", b"def bad := 1\n"),)
    art_a = Definition(ref=Ref("A"), toolchain=_TC, entrypoint="RejShared.lean", sources=src)
    art_b = Definition(ref=Ref("B"), toolchain=_TC, entrypoint="RejShared.lean", sources=src)
    art_c = _defn("C", deps=("A",))
    art_d = _defn("D", deps=("A", "Z_missing"))
    store = FakeCheckStore({_seed_key(art_a): Rejected("initial_err")})
    checker = FakeChecker(
        compile_fn=lambda _r, _b: CheckedBundle(Checked(b"ok_i", b"ok_t"), Bundle(b"b"))
    )
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        assert session.resolve(art_a, src, policy="reuse", budget=_budget()) == Rejected(
            "initial_err"
        )
        assert session.resolve(art_b, src, policy="rebuild", budget=_budget()) == Incomplete(
            "disputed"
        )
        assert session.resolve(art_a, src, policy="reuse", budget=_budget()) == Incomplete(
            "disputed"
        )
        # A is now disputed (Incomplete), no longer conclusive Rejected.
        assert session.resolve(art_c, art_c.sources, policy="reuse", budget=_budget()) == Blocked(
            "incomplete_prerequisite", Ref("A")
        )
        # Missing prerequisite outranks disputed/incomplete A.
        assert session.resolve(art_d, art_d.sources, policy="reuse", budget=_budget()) == Blocked(
            "missing_prerequisite", Ref("Z_missing")
        )


@pytest.mark.parametrize("bad_checked", [Checked(b"", b"type"), Checked(b"inst", b"")])
def test_malformed_store_record_rejected_on_reuse_replay_and_rebuilt_cleanly(
    bad_checked: Checked,
) -> None:
    art = _defn("corrupt")
    down = _defn("down", deps=("corrupt",))
    key = _seed_key(art)
    corrupt_rec = CheckedBundle(bad_checked, Bundle(b"b"))
    store = FakeCheckStore({key: corrupt_rec})
    checker = FakeChecker(forbid_compile=True)
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        assert session.resolve(art, art.sources, policy="reuse", budget=_budget()) == Incomplete(
            "malformed_store_record"
        )
        assert store.open_pin_count == 0
        assert session.resolve(art, art.sources, policy="replay", budget=_budget()) == Incomplete(
            "malformed_store_record"
        )
        assert checker.replay_calls == [] and store.open_pin_count == 0
        assert session.resolve(down, down.sources, policy="reuse", budget=_budget()) == Blocked(
            "incomplete_prerequisite", Ref("corrupt")
        )

    # Under rebuild, checker runs fresh and commits (store sees contradiction -> Dispute).
    rebuild_checker = FakeChecker()
    with open_session(checker=rebuild_checker, store=store, budget=_budget()) as session:
        assert session.resolve(art, art.sources, policy="rebuild", budget=_budget()) == Incomplete(
            "disputed"
        )
        assert len(rebuild_checker.compile_calls) == 1
    assert store.open_pin_count == 0


def test_malformed_store_record_from_commit_or_post_commit_pin_never_leaks_pin() -> None:
    art = _defn("bad_commit")
    key = _seed_key(art)
    corrupt = CheckedBundle(Checked(b"", b"t"), Bundle(b"b"))
    pin_calls = 0

    def corrupt_second_pin(k: CheckKey, _b: Budget) -> None:
        nonlocal pin_calls
        if k == key:
            pin_calls += 1
            if pin_calls == 2:
                store_pin.entries[k] = corrupt

    store_pin = FakeCheckStore(on_pin_enter=corrupt_second_pin)
    with open_session(checker=FakeChecker(), store=store_pin, budget=_budget()) as session:
        assert session.resolve(art, art.sources, policy="reuse", budget=_budget()) == Incomplete(
            "malformed_store_record"
        )
        assert store_pin.open_pin_count == 0
    assert store_pin.total_pin_enters == store_pin.total_pin_exits

    class _CorruptCommitStore(FakeCheckStore):
        def commit(self, key: CheckKey, record: Record, *, budget: Budget) -> Record | Dispute:
            super().commit(key, record, budget=budget)
            return corrupt

    bad_art = _defn("bad_c2")
    store_c = _CorruptCommitStore()
    with open_session(checker=FakeChecker(), store=store_c, budget=_budget()) as session:
        assert session.resolve(bad_art, bad_art.sources, budget=_budget()) == Incomplete(
            "malformed_store_record"
        )
        assert store_c.open_pin_count == 0


def test_short_utf8_str_reserve_and_non_ascii_source_path_metering() -> None:
    emoji_src = Source("😀" * 16_384, b"")
    with pytest.raises(BudgetExceeded) as exc_fast:
        compute_check_key(
            policy_fingerprint=_FP,
            artifact=_defn("e1", sources=(emoji_src,)),
            compilation_order=(emoji_src,),
            inputs=(),
            budget=_budget(work=10_000, mem=1_024),
        )
    assert exc_fast.value.cause == "transient_bytes"

    p_emoji = Source("😀" * 30_000, b"")
    art_e = _defn("e2", sources=(p_emoji,))
    copies_e = (Source("😀" * 30_000, b""),)
    with (
        open_session(checker=FakeChecker(), store=FakeCheckStore(), budget=_budget()) as session,
        pytest.raises(BudgetExceeded) as exc_emoji,
    ):
        session.resolve(art_e, copies_e, budget=_budget(work=2))
    assert exc_emoji.value.cause == "work"


def test_verify_same_request_meters_non_source_metadata_and_dependencies() -> None:
    big_tc = "t" * 500_000
    a1 = _defn("tc", toolchain=big_tc)
    a2 = _defn("tc", toolchain=big_tc + "x")
    with open_session(checker=FakeChecker(), store=FakeCheckStore(), budget=_budget()) as session:
        assert isinstance(session.resolve(a1, a1.sources, budget=_budget()), Checked)
        with pytest.raises(BudgetExceeded) as exc_tc:
            session.resolve(a2, a2.sources, budget=_budget(work=2))
        assert exc_tc.value.cause == "work"

    wide_deps = tuple(f"d{i}" for i in range(4_000))
    w1 = _defn("wide", deps=wide_deps)
    w2 = _defn("wide", deps=(*wide_deps, "extra"))
    with open_session(checker=FakeChecker(), store=FakeCheckStore(), budget=_budget()) as session:
        assert isinstance(session.resolve(w1, w1.sources, budget=_budget()), Blocked)
        with pytest.raises(BudgetExceeded) as exc_deps:
            session.resolve(w2, w2.sources, budget=_budget(work=2))
        assert exc_deps.value.cause == "work"


def test_large_str_work_metering_and_equal_copy_re_resolve_metering() -> None:
    big_str_src = Source("∀" * 60_000, b"")
    art = _defn("big_s", sources=(big_str_src,))
    with pytest.raises(BudgetExceeded) as exc_str:
        compute_check_key(
            policy_fingerprint=_FP,
            artifact=art,
            compilation_order=(big_str_src,),
            inputs=(),
            budget=_budget(work=2, mem=1_000_000),
        )
    assert exc_str.value.cause == "work"

    big_src = Source("Big.lean", b"a" * 200_000)
    art1 = _defn("same_big", sources=(big_src,))
    art2 = _defn("same_big", sources=(Source("Big.lean", b"a" * 200_000),))
    with open_session(checker=FakeChecker(), store=FakeCheckStore(), budget=_budget()) as session:
        assert isinstance(session.resolve(art1, art1.sources, budget=_budget()), Checked)
        with pytest.raises(BudgetExceeded) as exc_eq:
            session.resolve(art2, art2.sources, budget=_budget(work=2))
        assert exc_eq.value.cause == "work"


# --- Group 9: Lazy transitive ancestor collection ---


def _expected_bundle(name: str) -> CheckedBundle:
    tag = f"{name}.lean".encode()
    return CheckedBundle(Checked(b"inst:" + tag, b"type:" + tag), Bundle(b"bundle:" + tag))


def test_ancestors_chain_topological_order_and_check_request_defaults() -> None:
    d0 = _defn("d0")
    d1 = _defn("d1", deps=("d0",))
    d2 = _defn("d2", deps=("d1",))
    d3 = _defn("d3", deps=("d2",))
    assert "ancestors" in get_type_hints(CheckRequest)
    assert CheckRequest(d0, d0.sources, ()).ancestors == ()

    checker = FakeChecker()
    store = FakeCheckStore()
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        for art in (d0, d1, d2, d3):
            assert isinstance(session.resolve(art, art.sources, budget=_budget()), Checked)

    by_ref = {req.artifact.ref: req for req in checker.compile_calls}
    assert by_ref[Ref("d0")].ancestors == ()
    assert by_ref[Ref("d1")].ancestors == ()
    assert by_ref[Ref("d2")].ancestors == (_expected_bundle("d0"),)
    req_d3 = by_ref[Ref("d3")]
    assert [binding.ref for binding in req_d3.inputs] == [Ref("d2")]
    assert req_d3.ancestors == (_expected_bundle("d0"), _expected_bundle("d1"))


def test_ancestors_diamond_and_instance_deduplication() -> None:
    d0 = _defn("d0")
    d0_alias = Definition(
        ref=Ref("d0_alias"), toolchain=_TC, entrypoint=d0.entrypoint, sources=d0.sources
    )
    d1 = _defn("d1", deps=("d0",))
    d2 = _defn("d2", deps=("d0",))
    d3 = _defn("d3", deps=("d1", "d2"))
    d4 = _defn("d4", deps=("d3",))
    d_direct_alias = _defn("d_direct_alias", deps=("d1", "d0_alias"))

    checker = FakeChecker()
    store = FakeCheckStore()
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        for art in (d0, d0_alias, d1, d2, d3, d4, d_direct_alias):
            assert isinstance(session.resolve(art, art.sources, budget=_budget()), Checked)

    by_ref = {req.artifact.ref: req for req in checker.compile_calls}
    assert by_ref[Ref("d3")].ancestors == (_expected_bundle("d0"),)
    # In d4, d0 precedes both d1 and d2 and appears exactly once.
    d4_anc = by_ref[Ref("d4")].ancestors
    assert d4_anc == (_expected_bundle("d0"), _expected_bundle("d1"), _expected_bundle("d2"))
    # Direct alias in inputs already supplies d0's Checked.instance, so ancestors omits d0.
    assert by_ref[Ref("d_direct_alias")].ancestors == ()


def test_ancestors_proof_target_and_dependency_proof_target_boundary() -> None:
    d_c = _defn("dc")
    d_p_base = _defn("dp_base")
    d_p = _defn("dp", deps=("dp_base",))
    d_p1 = _defn("dp1")
    a_p1 = _axiom("ap1")
    d_c1 = _defn("dc1")
    c_target = _claim("ct", deps=("dc",))
    c_unrelated = _claim("c1", deps=("dc1",))
    p1 = _proof("p1", deps=("dp1",), assumps=("ap1",), target="c1")
    proof = _proof("p", deps=("dp", "p1"), target="ct")
    refut = _refutation("r", target="ct", deps=("dp",))

    checker = FakeChecker()
    store = FakeCheckStore()
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        for art in (d_c, d_p_base, d_p, d_p1, a_p1, d_c1, c_target, c_unrelated, p1, proof, refut):
            assert isinstance(session.resolve(art, art.sources, budget=_budget()), Checked)

    by_ref = {req.artifact.ref: req for req in checker.compile_calls}
    p_anc = by_ref[Ref("p")].ancestors
    assert p_anc == (
        _expected_bundle("dp_base"),
        _expected_bundle("dp1"),
        _expected_bundle("ap1"),
        _expected_bundle("dc"),
    )
    assert _expected_bundle("c1") not in p_anc
    assert _expected_bundle("dc1") not in p_anc
    assert by_ref[Ref("r")].ancestors == (_expected_bundle("dp_base"), _expected_bundle("dc"))


def _seed_chain(depth: int) -> tuple[list[Definition], dict[CheckKey, Record | Dispute]]:
    nodes: list[Definition] = []
    seed: dict[CheckKey, Record | Dispute] = {}
    prev_binding: tuple[Binding, ...] = ()
    for idx in range(depth):
        deps = (f"n{idx - 1}",) if idx > 0 else ()
        art = _defn(f"n{idx}", deps=deps)
        rec = _expected_bundle(f"n{idx}")
        seed[_seed_key(art, prev_binding)] = rec
        nodes.append(art)
        prev_binding = (Binding(art.ref, "dependency", rec.checked, rec.bundle),)
    return nodes, seed


def test_reuse_warm_hit_never_collects_ancestors(monkeypatch: pytest.MonkeyPatch) -> None:
    nodes, seed = _seed_chain(64)
    store = FakeCheckStore(seed)
    checker = FakeChecker(forbid_compile=True)

    def _forbid_walk(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("collect_ancestors must not run on warm reuse hits")

    monkeypatch.setattr(
        "discovery_net.verification_v2.checking._session.collect_ancestors", _forbid_walk
    )
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        for art in nodes[:-1]:
            assert isinstance(
                session.resolve(art, art.sources, policy="reuse", budget=_budget()), Checked
            )
        # Tight work budget proves O(1) warm hit without walking 63 ancestors.
        outcome = session.resolve(
            nodes[-1], nodes[-1].sources, policy="reuse", budget=_budget(work=8)
        )
        assert outcome == _expected_bundle("n63").checked
    assert checker.compile_calls == [] and checker.replay_calls == []


def test_replay_receives_populated_ancestors() -> None:
    nodes, seed = _seed_chain(4)
    store = FakeCheckStore(seed)
    checker = FakeChecker(forbid_compile=True)
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        for art in nodes[:3]:
            assert isinstance(
                session.resolve(art, art.sources, policy="reuse", budget=_budget()), Checked
            )
        outcome = session.resolve(nodes[3], nodes[3].sources, policy="replay", budget=_budget())
        assert outcome == _expected_bundle("n3").checked
    assert len(checker.replay_calls) == 1
    req, bundle = checker.replay_calls[0]
    assert bundle == _expected_bundle("n3").bundle
    assert [binding.ref for binding in req.inputs] == [Ref("n2")]
    assert req.ancestors == (_expected_bundle("n0"), _expected_bundle("n1"))


def test_mid_session_dispute_on_transitive_ancestor_blocks_compile_and_replay() -> None:
    nodes, seed = _seed_chain(4)
    d0, d1, d2, d3 = nodes
    d0_alias = Definition(
        ref=Ref("n0_alias"), toolchain=_TC, entrypoint=d0.entrypoint, sources=d0.sources
    )
    d3_cold = _defn("n3_cold", deps=("n2",))

    store = FakeCheckStore(seed)
    checker = FakeChecker(replay_fn=lambda _r, _bnd, _b: Rejected("contradiction"))
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        for art in (d0, d1, d2):
            assert isinstance(
                session.resolve(art, art.sources, policy="reuse", budget=_budget()), Checked
            )
        # Promote n0's CheckKey to Dispute via its Ref alias.
        assert session.resolve(
            d0_alias, d0_alias.sources, policy="replay", budget=_budget()
        ) == Incomplete("disputed")
        replays_before = len(checker.replay_calls)
        # Cold compile on n3_cold must block on disputed transitive ancestor n0 (0 calls).
        assert session.resolve(
            d3_cold, d3_cold.sources, policy="reuse", budget=_budget()
        ) == Blocked("incomplete_prerequisite", Ref("n0"))
        # Replay on cached n3 must also block on disputed transitive ancestor n0 (0 calls).
        assert session.resolve(d3, d3.sources, policy="replay", budget=_budget()) == Blocked(
            "incomplete_prerequisite", Ref("n0")
        )
        assert checker.compile_calls == []
        assert len(checker.replay_calls) == replays_before
    assert store.open_pin_count == 0


def test_deep_chain_iterative_ancestors_and_budget_metering() -> None:
    depth = 1_100
    nodes, seed = _seed_chain(depth)
    tail = _defn("tail_cold", deps=(f"n{depth - 1}",))
    store = FakeCheckStore(seed)
    checker = FakeChecker()
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        for art in nodes:
            assert isinstance(
                session.resolve(art, art.sources, policy="reuse", budget=_budget()), Checked
            )
        # Tight work budget aborts during ancestor walk without calling checker or leaking bytes.
        work_budget = _budget(work=100, mem=16_000_000)
        with pytest.raises(BudgetExceeded) as exc_work:
            session.resolve(tail, tail.sources, policy="reuse", budget=work_budget)
        assert exc_work.value.cause == "work"
        assert checker.compile_calls == []
        with work_budget.reserve(16_000_000):
            pass
        # Tight transient_bytes budget aborts cleanly and releases every prior chunk reservation.
        mem_budget = _budget(work=100_000, mem=4_096)
        with pytest.raises(BudgetExceeded) as exc_mem:
            session.resolve(tail, tail.sources, policy="reuse", budget=mem_budget)
        assert exc_mem.value.cause == "transient_bytes"
        assert checker.compile_calls == []
        with mem_budget.reserve(4_096):
            pass
        # Full budget succeeds iteratively (> default recursion limit) in topological order.
        assert isinstance(
            session.resolve(tail, tail.sources, policy="reuse", budget=_budget()), Checked
        )
    assert len(checker.compile_calls) == 1
    anc = checker.compile_calls[0].ancestors
    assert len(anc) == depth - 1
    assert anc[0] == _expected_bundle("n0")
    assert anc[-1] == _expected_bundle(f"n{depth - 2}")
    assert store.open_pin_count == 0


def test_check_key_unchanged_regardless_of_ancestors() -> None:
    d0 = _defn("d0")
    d1 = _defn("d1", deps=("d0",))
    d2_chain = _defn("d2_chain", deps=("d1",))
    d1_leaf = _defn("d1_leaf")
    d2_flat = Definition(
        ref=Ref("d2_flat"),
        toolchain=_TC,
        entrypoint=d2_chain.entrypoint,
        sources=d2_chain.sources,
        dependencies=(Ref("d1_leaf"),),
    )
    shared_d1_verdict = Checked(b"inst:shared_d1", b"type:shared_d1")

    def compile_fn(req: CheckRequest, budget: Budget) -> CompileResult:
        budget.charge(1)
        if req.artifact.ref in {Ref("d1"), Ref("d1_leaf")}:
            return CheckedBundle(shared_d1_verdict, Bundle(b"bundle:d1"))
        tag = req.artifact.entrypoint.encode("utf-8")
        return CheckedBundle(Checked(b"inst:" + tag, b"type:" + tag), Bundle(b"bundle:" + tag))

    store = FakeCheckStore()
    checker = FakeChecker(compile_fn=compile_fn)
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        session.resolve(d0, d0.sources, budget=_budget())
        session.resolve(d1, d1.sources, budget=_budget())
        out_chain = session.resolve(d2_chain, d2_chain.sources, budget=_budget())
        compiles_after_chain = len(checker.compile_calls)
        # Resolving d2_flat with identical direct Checked input hits d2_chain's CheckKey!
        session.resolve(d1_leaf, d1_leaf.sources, budget=_budget())
        out_flat = session.resolve(d2_flat, d2_flat.sources, policy="reuse", budget=_budget())
        assert out_flat == out_chain
        # Only d1_leaf compiled; d2_flat reused d2_chain's CheckKey despite having 0 ancestors.
        assert len(checker.compile_calls) == compiles_after_chain + 1
    assert checker.compile_calls[2].artifact.ref == Ref("d2_chain")
    assert checker.compile_calls[2].ancestors == (_expected_bundle("d0"),)


def _measure_work_abort_peak(session: CheckSession, art: Artifact, budget: Budget) -> int:
    tracemalloc.start()
    try:
        with pytest.raises(BudgetExceeded) as exc:
            session.resolve(art, art.sources, policy="reuse", budget=budget)
        assert exc.value.cause == "work"
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return peak_bytes


def test_ancestors_proof_with_large_deps_and_assumps_has_zero_tuple_concat_allocation() -> None:
    base_d = _defn("base_d")
    base_a = _claim("base_a")
    p_wide = _proof("p_wide", deps=("base_d",) * 10_000, assumps=("base_a",) * 10_000)
    down = _defn("down", deps=("p_wide",))

    store = FakeCheckStore()
    checker = FakeChecker()
    with open_session(checker=checker, store=store, budget=_budget()) as session:
        for art in (base_d, base_a, p_wide):
            assert isinstance(
                session.resolve(art, art.sources, policy="reuse", budget=_budget(work=200_000)),
                Checked,
            )
        tight = _budget(work=25, mem=4_096)
        assert _measure_work_abort_peak(session, down, tight) < 32_768
        with tight.reserve(4_096):
            pass

    # Wide fan-in startup work metering fails fast before scanning inputs 3x.
    wide_inputs = tuple(
        Binding(Ref(f"w{i}"), "dependency", Checked(f"i{i}".encode(), b"t"), Bundle(b"b"))
        for i in range(10_000)
    )
    startup_budget = _budget(work=1, mem=10_000_000)
    with pytest.raises(BudgetExceeded) as exc_start:
        collect_ancestors(wide_inputs, {}, {}, startup_budget)
    assert exc_start.value.cause == "work"
    with startup_budget.reserve(10_000_000):
        pass


def test_ancestors_shared_instance_distinct_children_and_mid_session_dispute() -> None:
    child_a, child_b = _defn("child_a"), _defn("child_b")
    shared_src = (Source("SharedNode.lean", b"def shared := 1\n"),)
    a_ref = _defn("a_ref", deps=("child_a",), sources=shared_src)
    b_ref = _defn("b_ref", deps=("child_b",), sources=shared_src)
    b_alias = _defn("b_alias", deps=("child_b",), sources=shared_src)
    mid_a, mid_b = _defn("mid_a", deps=("a_ref",)), _defn("mid_b", deps=("b_ref",))
    top, top_after = (
        _defn("top", deps=("mid_a", "mid_b")),
        _defn("top_after", deps=("mid_a", "mid_b")),
    )
    shared_bundle = CheckedBundle(Checked(b"inst:shared", b"type:shared"), Bundle(b"bundle:shared"))

    def compile_fn(req: CheckRequest, budget: Budget) -> CompileResult:
        budget.charge(1)
        if req.artifact.ref in {Ref("a_ref"), Ref("b_ref")}:
            return shared_bundle
        tag = req.artifact.entrypoint.encode("utf-8")
        return CheckedBundle(Checked(b"inst:" + tag, b"type:" + tag), Bundle(b"bundle:" + tag))

    checker = FakeChecker(
        compile_fn=compile_fn, replay_fn=lambda _r, _bnd, _b: Rejected("dispute_b")
    )
    with open_session(checker=checker, store=FakeCheckStore(), budget=_budget()) as session:
        for art in (child_a, child_b, a_ref, b_ref, mid_a, mid_b, top):
            assert isinstance(session.resolve(art, art.sources, budget=_budget()), Checked)
        assert checker.compile_calls[-1].ancestors == (
            _expected_bundle("child_a"),
            shared_bundle,
            _expected_bundle("child_b"),
        )
        assert session.resolve(
            b_alias, b_alias.sources, policy="replay", budget=_budget()
        ) == Incomplete("disputed")
        compiles_before = len(checker.compile_calls)
        assert session.resolve(
            top_after, top_after.sources, policy="reuse", budget=_budget()
        ) == Blocked("incomplete_prerequisite", Ref("b_ref"))
        assert len(checker.compile_calls) == compiles_before


def test_ancestors_claim_assumption_dependencies_on_proof_and_refutation() -> None:
    d_assump = _defn("d_assump")
    c_assump = _claim("c_assump", deps=("d_assump",))
    c_tgt = _claim("c_tgt")
    p_assump = _proof("p_assump", assumps=("c_assump",), target="c_tgt")
    r_assump = _refutation("r_assump", target="c_tgt", assumps=("c_assump",))
    checker = FakeChecker()
    with open_session(checker=checker, store=FakeCheckStore(), budget=_budget()) as session:
        for art in (d_assump, c_assump, c_tgt, p_assump, r_assump):
            assert isinstance(session.resolve(art, art.sources, budget=_budget()), Checked)
    by_ref = {req.artifact.ref: req for req in checker.compile_calls}
    assert by_ref[Ref("p_assump")].ancestors == (_expected_bundle("d_assump"),)
    assert by_ref[Ref("r_assump")].ancestors == (_expected_bundle("d_assump"),)
