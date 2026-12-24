"""Unit and contract tests for standalone verification.planning."""

import ast
import inspect
import itertools
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping
from dataclasses import FrozenInstanceError, fields, is_dataclass
from pathlib import Path
from types import UnionType
from typing import get_args, get_origin, get_type_hints

import pytest

from discovery_net.verification import planning
from discovery_net.verification.budget import Budget, BudgetExceeded, Limits
from discovery_net.verification.models import (
    Artifact,
    Axiom,
    Blocked,
    Checked,
    Claim,
    Definition,
    Incomplete,
    Observation,
    Proof,
    Ref,
    Refutation,
    Rejected,
    Source,
    VerificationContext,
)
from discovery_net.verification.planning import Plan, PlannedJob, PlanningFailure
from discovery_net.verification.planning import _imports as imports_mod
from discovery_net.verification.planning import _modules as modules_mod
from discovery_net.verification.planning._imports import HeaderError, extract_imports
from discovery_net.verification.planning._modules import (
    ModuleError,
    ModuleLayout,
    build_self_trie,
    check_compatible,
    has_module,
    is_library_module,
    is_reserved_root,
    merge_tries,
    path_to_module,
)

_TC = "leanprover/lean4:v4.36.0"
_TC_ALT = "leanprover/lean4:v4.35.0"
_PLANNING_DIR = Path(planning.__file__).resolve().parent


class _FakeClock:
    def __init__(self, initial: float = 100.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, delta: float) -> None:
        self.now += delta


class _CountingMapping(Mapping[Ref, Observation]):
    def __init__(
        self,
        data: dict[Ref, Observation],
        *,
        on_lookup: Callable[[Ref], None] | None = None,
    ) -> None:
        self._data = data
        self._on_lookup = on_lookup
        self.lookups: dict[Ref, int] = {}

    def __getitem__(self, key: Ref) -> Observation:
        self.lookups[key] = self.lookups.get(key, 0) + 1
        if self._on_lookup is not None:
            self._on_lookup(key)
        return self._data[key]

    def __iter__(self) -> Iterator[Ref]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


def _budget(work: int = 1_000_000, mem: int = 64_000_000, seconds: float = 30.0) -> Budget:
    return Budget(Limits(work=work, transient_bytes=mem, seconds=seconds))


def _checked(ref: Ref, premises: tuple[Ref, ...] = ()) -> Observation:
    return Observation(ref, Checked(b"inst", b"type"), premises)


def _rejected(ref: Ref, cause: str = "failed") -> Observation:
    return Observation(ref, Rejected(cause), ())


def _defn(
    name: str,
    *,
    deps: tuple[str, ...] = (),
    sources: tuple[Source, ...] | None = None,
    toolchain: str = _TC,
    entrypoint: str | None = None,
) -> Definition:
    srcs = sources if sources is not None else (Source(f"M_{name}.lean", b"def x := 1\n"),)
    ep = entrypoint if entrypoint is not None else srcs[0].path
    return Definition(
        ref=Ref(name),
        toolchain=toolchain,
        entrypoint=ep,
        sources=srcs,
        dependencies=tuple(Ref(d) for d in deps),
    )


def _claim(
    name: str,
    *,
    deps: tuple[str, ...] = (),
    sources: tuple[Source, ...] | None = None,
    toolchain: str = _TC,
) -> Claim:
    srcs = (
        sources if sources is not None else (Source(f"C_{name}.lean", b"def c : Prop := True\n"),)
    )
    return Claim(
        ref=Ref(name),
        toolchain=toolchain,
        entrypoint=srcs[0].path,
        sources=srcs,
        declaration="c",
        dependencies=tuple(Ref(d) for d in deps),
    )


def _axiom(
    name: str,
    *,
    deps: tuple[str, ...] = (),
    sources: tuple[Source, ...] | None = None,
    toolchain: str = _TC,
) -> Axiom:
    srcs = sources if sources is not None else (Source(f"Ax_{name}.lean", b"axiom a : Prop\n"),)
    return Axiom(
        ref=Ref(name),
        toolchain=toolchain,
        entrypoint=srcs[0].path,
        sources=srcs,
        declaration="a",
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
    default = (Source(f"P_{name}.lean", b"theorem p : True := trivial\n"),)
    srcs = sources if sources is not None else default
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


def _refut(
    name: str,
    *,
    target: str,
    deps: tuple[str, ...] = (),
    assumps: tuple[str, ...] = (),
    sources: tuple[Source, ...] | None = None,
) -> Refutation:
    default = (Source(f"R_{name}.lean", b"theorem r : False := sorry\n"),)
    srcs = sources if sources is not None else default
    return Refutation(
        ref=Ref(name),
        toolchain=_TC,
        entrypoint=srcs[0].path,
        sources=srcs,
        declaration="r",
        target=Ref(target),
        dependencies=tuple(Ref(d) for d in deps),
        assumptions=tuple(Ref(a) for a in assumps),
    )


def _has_none_in_hint(hint: object) -> bool:
    if hint is type(None):
        return True
    if get_origin(hint) is UnionType:
        return any(_has_none_in_hint(arg) for arg in get_args(hint))
    return any(_has_none_in_hint(arg) for arg in get_args(hint))


def _assert_no_none_hints(obj: object) -> None:
    hints = get_type_hints(obj)
    for name, hint in hints.items():
        if name == "return" and obj is Plan.__init__:
            continue
        assert not _has_none_in_hint(hint), f"unexpected None in {obj}.{name}: {hint}"


def _assert_no_cancel_symbols(py_file: Path) -> None:
    tree = ast.parse(py_file.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            assert "cancel" not in node.id.lower()
        if isinstance(node, ast.FunctionDef):
            assert "cancel" not in node.name.lower()


# --- Group 1: Public contract, frozen/slotted, zero | None, isolated import ---


def test_public_exports_records_and_no_stub() -> None:
    assert planning.__all__ == ["Plan", "PlannedJob", "PlanningFailure"]
    assert not (_PLANNING_DIR / "__init__.pyi").exists()
    init_src = (_PLANNING_DIR / "__init__.py").read_text(encoding="utf-8")
    assert "from __future__ import annotations" not in init_src
    for cls in (PlannedJob, PlanningFailure):
        assert is_dataclass(cls) and "__slots__" in cls.__dict__
    job = PlannedJob(_defn("d"), (Source("M_d.lean", b""),), ())
    fail = PlanningFailure(Ref("d"), "missing", "missing_input")
    assert fail.culprit == Ref("d") and fail.kind == "missing"
    assert fail.cause == "missing_input" and fail.known_premises == ()
    assert len(fields(PlannedJob)) == 3 and len(fields(PlanningFailure)) == 4
    assert not hasattr(job, "__dict__") and not hasattr(fail, "__dict__")
    with pytest.raises(FrozenInstanceError):
        fail.cause = "other"  # type: ignore[misc]


def test_public_api_has_no_none_annotations_library_roots_or_cancellation() -> None:
    init_params = list(inspect.signature(Plan.__init__).parameters)
    assert init_params == ["self", "context", "budget"]
    assert "library_roots" not in init_params
    for obj in (PlannedJob, PlanningFailure, Plan.__init__, Plan.required_closure, Plan.extend):
        _assert_no_none_hints(obj)
    for py_file in _PLANNING_DIR.glob("*.py"):
        _assert_no_cancel_symbols(py_file)


_ISOLATED_SCRIPT = """\
import importlib.util, sys, types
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
plan_pkg = load("v2.planning", root / "planning" / "__init__.py", is_pkg=True)

b = budget_mod.Budget(budget_mod.Limits(work=1000, transient_bytes=100_000, seconds=5.0))
d = models.Definition(
    ref=models.Ref("d"),
    toolchain="leanprover/lean4:v4.36.0",
    entrypoint="Main.lean",
    sources=(models.Source("Main.lean", b"def x := 1\\n"),),
)
p = plan_pkg.Plan(models.VerificationContext((d,)), budget=b)
jobs = p.extend(d.ref, {}, budget=b)
assert isinstance(jobs, tuple) and len(jobs) == 1

added = {m.split(".")[0] for m in set(sys.modules) - before}
assert added <= (sys.stdlib_module_names | {"v2"}), added
"""


def test_isolated_import_stdlib_only() -> None:
    v2_dir = _PLANNING_DIR.parent
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-c", _ISOLATED_SCRIPT, str(v2_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


# --- Group 2: Deep chains, diamonds, O(1) re-emission, isolation, support cycles ---


def test_deep_chain_exceeds_recursion_limit() -> None:
    n = max(1_500, sys.getrecursionlimit() + 500)
    nodes: list[Artifact] = []
    for i in range(n):
        deps = (f"d{i - 1}",) if i > 0 else ()
        imp = f"import M_d{i - 1}\n".encode() if i > 0 else b""
        src = Source(f"M_d{i}.lean", imp + b"def x := 1\n")
        nodes.append(_defn(f"d{i}", deps=deps, sources=(src,)))
    b = _budget(work=200_000, mem=32_000_000)
    plan = Plan(VerificationContext(tuple(nodes)), budget=b)
    closure = plan.required_closure(frozenset({Ref(f"d{n - 1}")}), budget=b)
    assert len(closure) == n
    result = plan.extend(Ref(f"d{n - 1}"), {}, budget=b)
    assert isinstance(result, tuple) and len(result) == n
    assert [job.artifact.ref for job in result] == [Ref(f"d{i}") for i in range(n)]


def test_diamond_dag_and_zero_reparse_on_reemission(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0
    orig = imports_mod.extract_imports

    def counting_extract(source: Source, *, budget: Budget) -> tuple[str, ...]:
        nonlocal calls
        calls += 1
        return orig(source, budget=budget)

    monkeypatch.setattr(imports_mod, "extract_imports", counting_extract)
    a, b_claim = _claim("a"), _claim("b")
    p0 = _proof("p0", assumps=("a", "b"))
    left = _proof("left", deps=("p0",), sources=(Source("P_left.lean", b"import P_p0\n"),))
    right = _proof("right", deps=("p0",), assumps=("a",), sources=(Source("P_right.lean", b""),))
    join = _proof(
        "join",
        deps=("left", "right"),
        sources=(Source("P_join.lean", b"import P_left\nimport P_right\n"),),
    )
    b = _budget()
    plan = Plan(VerificationContext((a, b_claim, p0, left, right, join)), budget=b)
    first = plan.extend(join.ref, {}, budget=b)
    assert isinstance(first, tuple) and len(first) == 6 and calls == 6
    by_ref = {j.artifact.ref: j for j in first}
    assert by_ref[left.ref].premises is by_ref[p0.ref].premises
    assert by_ref[right.ref].premises is by_ref[p0.ref].premises
    assert by_ref[join.ref].premises is by_ref[p0.ref].premises
    second = plan.extend(join.ref, {}, budget=b)
    assert second == first and calls == 6
    all_checked = {j.artifact.ref: _checked(j.artifact.ref, j.premises) for j in first}
    assert plan.extend(join.ref, all_checked, budget=b) == () and calls == 6


def test_invalid_optional_witness_and_disconnected_broken_artifacts_are_isolated() -> None:
    good = _defn("good")
    bad_w = _proof("bad_w", deps=("good",), sources=(Source("M_good.lean", b"def y := 1\n"),))
    bad_empty = _defn("bad_empty", sources=(), entrypoint="A.lean")
    bad_utf8 = _defn("bad_utf8", sources=(Source("BadU.lean", b"\xff\xfe"),))
    b = _budget()
    ctx = VerificationContext((good, bad_w, bad_empty, bad_utf8))
    plan = Plan(ctx, budget=b)
    ok = plan.extend(good.ref, {}, budget=b)
    assert isinstance(ok, tuple) and [j.artifact.ref for j in ok] == [good.ref]
    fail = plan.extend(bad_w.ref, {good.ref: _checked(good.ref)}, budget=b)
    assert fail == PlanningFailure(bad_w.ref, "invalid", "module_collision", ())
    assert plan.extend(good.ref, {good.ref: _checked(good.ref)}, budget=b) == ()
    for bad_ref in (bad_empty.ref, bad_utf8.ref):
        assert plan.extend(bad_ref, {}, budget=b) == PlanningFailure(
            bad_ref, "invalid", "invalid_artifact", ()
        )


def test_support_cycle_and_same_owner_target_deduplication_allowed() -> None:
    ca, cb = _claim("ca"), _claim("cb")
    p_ab = _proof("p_ab", assumps=("ca",), target="cb")
    p_ba = _proof("p_ba", assumps=("cb",), target="ca")
    h = _proof("h", assumps=("ca",), sources=(Source("H.lean", b"import C_ca\n"),))
    w = _proof("w", deps=("h",), target="ca", sources=(Source("W.lean", b"import H\n"),))
    b = _budget()
    plan = Plan(VerificationContext((ca, cb, p_ab, p_ba, h, w)), budget=b)
    r1 = plan.extend(p_ab.ref, {}, budget=b)
    assert isinstance(r1, tuple) and {j.artifact.ref for j in r1} == {ca.ref, cb.ref, p_ab.ref}
    obs = {ca.ref: _checked(ca.ref), cb.ref: _checked(cb.ref)}
    r2 = plan.extend(p_ba.ref, obs, budget=b)
    assert isinstance(r2, tuple) and [j.artifact.ref for j in r2] == [p_ba.ref]
    r3 = plan.extend(w.ref, obs, budget=b)
    assert isinstance(r3, tuple) and [j.artifact.ref for j in r3] == [h.ref, w.ref]
    assert r3[-1].premises == (ca.ref,)


# --- Group 3: required_closure ---


def test_required_closure_semantics_cycles_and_zero_header_parsing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_args: object, **_kwargs: object) -> tuple[str, ...]:
        raise AssertionError("required_closure must not parse headers")

    monkeypatch.setattr(imports_mod, "extract_imports", boom)
    d1 = _defn("d1", deps=("d2", "missing"), sources=(Source("D1.lean", b"\xff\xfe"),))
    d2 = _defn("d2", deps=("d1",))
    c1, t1 = _claim("c1"), _claim("t1")
    p1 = _proof("p1", deps=("d1",), assumps=("c1", "missing_a"), target="t1")
    extra = _defn("extra")
    b = _budget()
    plan = Plan(VerificationContext((d1, d2, c1, t1, p1, extra)), budget=b)
    closed = plan.required_closure(frozenset({p1.ref, Ref("absent_root")}), budget=b)
    assert closed == frozenset({p1.ref, d1.ref, d2.ref, c1.ref, t1.ref})
    assert plan.required_closure(frozenset(), budget=b) == frozenset()


def test_required_closure_ref_validation_and_budget_guards() -> None:
    d0, d1 = _defn("d0"), _defn("d1", deps=("d0",))
    plan = Plan(VerificationContext((d0, d1)), budget=_budget())
    for bad in (Ref(""), Ref("   "), Ref("a\x00b"), Ref("x" * 513)):
        with pytest.raises(ValueError):
            plan.required_closure(frozenset({bad}), budget=_budget())
    b_tiny = Budget(Limits(work=2, transient_bytes=100, seconds=5.0))
    with pytest.raises(BudgetExceeded):
        plan.required_closure(frozenset({d1.ref}), budget=b_tiny)
    with b_tiny.reserve(100):
        pass


# --- Group 4: Full 5-role edge matrix & G2 ---


def _all_role_nodes() -> tuple[Artifact, ...]:
    return (_defn("d"), _claim("c"), _axiom("ax"), _proof("p"), _refut("r", target="c"))


def _make_role_node(role_kind: str, dep_name: str) -> Artifact:
    if role_kind == "def":
        return _defn("u", deps=(dep_name,))
    if role_kind == "claim":
        return _claim("u", deps=(dep_name,))
    if role_kind == "axiom":
        return _axiom("u", deps=(dep_name,))
    if role_kind == "proof":
        return _proof("u", deps=(dep_name,))
    return _refut("u", target="tgt", deps=(dep_name,))


@pytest.mark.parametrize(
    ("role_kind", "dep_name", "ok"),
    [
        ("def", "d", True),
        ("def", "c", False),
        ("def", "ax", False),
        ("def", "p", False),
        ("def", "r", False),
        ("claim", "d", True),
        ("claim", "c", False),
        ("claim", "ax", False),
        ("claim", "p", False),
        ("claim", "r", False),
        ("axiom", "d", True),
        ("axiom", "c", False),
        ("axiom", "ax", False),
        ("axiom", "p", False),
        ("axiom", "r", False),
        ("proof", "d", True),
        ("proof", "p", True),
        ("proof", "c", False),
        ("proof", "ax", False),
        ("proof", "r", False),
        ("refut", "d", True),
        ("refut", "p", True),
        ("refut", "c", False),
        ("refut", "ax", False),
        ("refut", "r", False),
    ],
)
def test_edge_role_matrix_dependencies(role_kind: str, dep_name: str, ok: bool) -> None:
    u = _make_role_node(role_kind, dep_name)
    plan = Plan(VerificationContext((*_all_role_nodes(), _claim("tgt"), u)), budget=_budget())
    res = plan.extend(u.ref, {}, budget=_budget())
    if ok:
        assert isinstance(res, tuple)
    else:
        assert res == PlanningFailure(u.ref, "invalid", "invalid_edge", ())


@pytest.mark.parametrize(
    ("witness_kind", "edge_field", "target_name", "ok"),
    [
        ("proof", "assumps", "c", True),
        ("proof", "assumps", "ax", True),
        ("proof", "assumps", "d", False),
        ("proof", "assumps", "p", False),
        ("proof", "assumps", "r", False),
        ("refut", "assumps", "c", True),
        ("refut", "assumps", "ax", True),
        ("refut", "assumps", "d", False),
        ("refut", "assumps", "p", False),
        ("refut", "assumps", "r", False),
        ("proof", "target", "c", True),
        ("proof", "target", "ax", False),
        ("proof", "target", "d", False),
        ("proof", "target", "p", False),
        ("proof", "target", "r", False),
        ("refut", "target", "c", True),
        ("refut", "target", "ax", True),
        ("refut", "target", "d", False),
        ("refut", "target", "p", False),
        ("refut", "target", "r", False),
    ],
)
def test_edge_role_matrix_assumptions_and_targets(
    witness_kind: str, edge_field: str, target_name: str, ok: bool
) -> None:
    if witness_kind == "proof":
        u: Artifact = (
            _proof("u", assumps=(target_name,))
            if edge_field == "assumps"
            else _proof("u", target=target_name)
        )
    else:
        u = (
            _refut("u", target="other_c", assumps=(target_name,))
            if edge_field == "assumps"
            else _refut("u", target=target_name)
        )
    plan = Plan(VerificationContext((*_all_role_nodes(), _claim("other_c"), u)), budget=_budget())
    res = plan.extend(u.ref, {}, budget=_budget())
    if ok:
        assert isinstance(res, tuple)
    else:
        assert res == PlanningFailure(u.ref, "invalid", "invalid_edge", ())


def test_toolchain_mismatch_self_ref_duplicates_and_overlaps() -> None:
    d_alt, c_alt = _defn("d_alt", toolchain=_TC_ALT), _claim("c_alt", toolchain=_TC_ALT)
    d_ok, c_ok = _defn("d_ok"), _claim("c_ok")
    cases: list[Artifact] = [
        _defn("tc_dep", deps=("d_alt",)),
        _proof("tc_asm", assumps=("c_alt",)),
        _proof("tc_tgt", target="c_alt"),
        _defn("self_dep", deps=("self_dep",)),
        _proof("self_asm", assumps=("self_asm",)),
        _proof("self_tgt", target="self_tgt"),
        _defn("dup_dep", deps=("d_ok", "d_ok")),
        _proof("dup_asm", assumps=("c_ok", "c_ok")),
        _proof("overlap_da", deps=("d_ok",), assumps=("d_ok",)),
        _proof("overlap_dt", deps=("c_ok",), target="c_ok"),
        _proof("overlap_at", assumps=("c_ok",), target="c_ok"),
    ]
    plan = Plan(VerificationContext((d_alt, c_alt, d_ok, c_ok, *cases)), budget=_budget())
    for art in cases:
        assert plan.extend(art.ref, {}, budget=_budget()) == PlanningFailure(
            art.ref, "invalid", "invalid_edge", ()
        )


def test_invalid_artifact_fields_and_duplicate_ref_in_init() -> None:
    bad_refut = Refutation(
        ref=Ref("bad_r"),
        toolchain=_TC,
        entrypoint="R.lean",
        sources=(Source("R.lean", b"def x := 1\n"),),
        declaration="r",
        target=Ref("   "),
    )
    bad_decl = Claim(
        ref=Ref("blank_decl"),
        toolchain=_TC,
        entrypoint="C.lean",
        sources=(Source("C.lean", b""),),
        declaration="  ",
    )
    bad_fields: list[Artifact] = [
        bad_refut,
        _defn("blank_tc", toolchain="   "),
        bad_decl,
        _defn("missing_ep", entrypoint="Other.lean"),
        _defn("nul_content", sources=(Source("N.lean", b"def x := 1\x00\n"),)),
        _defn("bad_utf8", sources=(Source("U.lean", b"\x80\x81"),)),
    ]
    plan = Plan(VerificationContext(tuple(bad_fields)), budget=_budget())
    for art in bad_fields:
        assert plan.extend(art.ref, {}, budget=_budget()) == PlanningFailure(
            art.ref, "invalid", "invalid_artifact", ()
        )
    with pytest.raises(ValueError, match="duplicate_ref"):
        Plan(VerificationContext((_defn("dup"), _defn("dup"))), budget=_budget())


# --- Group 5: Paths, reserved roots, NFC/casefold, comparison vs import scope, open_imports ---


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "Main.txt",
        ".lean",
        "/Main.lean",
        "A//B.lean",
        "A/./B.lean",
        "A/../B.lean",
        "A\\B.lean",
        "A\x00B.lean",
        "Foo.Bar.lean",
        "_.lean",
        "A/_.lean",
        "_root_.lean",
        "A/_root_.lean",
        "_root_/A.lean",
        "1Foo.lean",
        "A/2Bar.lean",
        "Init/Core.lean",
        "init/Core.lean",
        "STD/Data.lean",
        "Lean/Meta.lean",
        "Lake/DSL.lean",
        "Mathlib/Algebra.lean",
        "mathlib/Algebra.lean",
        "DiscoveryVerify.lean",
        "discoveryverify/Checker.lean",
        "\ud800.lean",
        "Foo\n.lean",
    ],
)
def test_path_to_module_rejects_invalid_and_reserved_paths(bad_path: str) -> None:
    with pytest.raises(ModuleError) as exc_info:
        path_to_module(bad_path)
    assert exc_info.value.cause == "invalid_artifact"


def test_path_to_module_enforces_232_byte_filename_limit() -> None:
    exact_ascii = "A" * 227 + ".lean"
    over_ascii = "A" * 228 + ".lean"
    assert path_to_module(f"Dir/{exact_ascii}") == f"Dir.{'A' * 227}"
    with pytest.raises(ModuleError) as exc_ascii:
        path_to_module(f"Dir/{over_ascii}")
    assert exc_ascii.value.cause == "invalid_artifact"
    # Multibyte UTF-8: 'é' is 2 UTF-8 bytes; 113 * 2 + 1 + 5 = 232 OK, 114 * 2 + 5 = 233 rejected.
    exact_utf8 = "é" * 113 + "a.lean"
    over_utf8 = "é" * 114 + ".lean"
    assert len(exact_utf8.encode("utf-8")) == 232
    assert len(over_utf8.encode("utf-8")) == 233
    assert path_to_module(f"Dir/{exact_utf8}") == f"Dir.{'é' * 113}a"
    with pytest.raises(ModuleError) as exc_utf8:
        path_to_module(f"Dir/{over_utf8}")
    assert exc_utf8.value.cause == "invalid_artifact"


def test_library_reserved_and_radix_trie_primitives() -> None:
    assert is_library_module("Init", _TC) and is_library_module("Std.Data.HashMap", _TC)
    assert is_library_module("Mathlib", _TC)
    assert is_library_module("Mathlib.Tactic.NormNum.Prime", _TC)
    for bad_lib in (
        "init.Data.Nat",
        "mathlib.Foo",
        "Lean.Meta",
        "Lake.DSL",
        "Aesop",
        "Batteries.Data.List",
        "DiscoveryVerify.Checker",
    ):
        assert not is_library_module(bad_lib, _TC)
    for root in (
        "Init",
        "init",
        "STD",
        "Lean",
        "Lake",
        "Mathlib",
        "MATHLIB",
        "DiscoveryVerify",
        "discoveryverify",
    ):
        assert is_reserved_root(root)
    assert not is_reserved_root("MyLib")
    fids = {f"m{i}": i for i in range(40)}
    layout = ModuleLayout(fids=fids, shared_names=frozenset({"m0", "m17"}), root_shift=12)
    b = _budget()
    t1 = build_self_trie({"M0": "m0", "M1": "m1", "M17": "m17"}, Ref("a"), layout, budget=b)
    t2 = build_self_trie({"M2": "m2", "M17": "m17"}, Ref("b"), layout, budget=b)
    t3 = build_self_trie({"M1": "m1"}, Ref("a"), layout, budget=b)
    assert merge_tries(t1, t3, 12, b) is t1
    assert has_module(t1, layout, "M17") and not has_module(t1, layout, "m17")
    with pytest.raises(ModuleError):
        merge_tries(t1, t2, 12, b)
    with pytest.raises(ModuleError):
        check_compatible(t1, t2, 12, b)


@pytest.mark.parametrize(
    ("p1", "p2"),
    [
        ("Foo.lean", "Foo.lean"),
        ("Foo.lean", "foo.lean"),
        ("Straße.lean", "STRASSE.lean"),
        ("\u00c5.lean", "\u212b.lean"),
        ("\u03a9.lean", "\u2126.lean"),
    ],
)
def test_intra_artifact_nfc_and_casefold_collisions(p1: str, p2: str) -> None:
    art = _defn("col", sources=(Source(p1, b""), Source(p2, b"")), entrypoint=p1)
    plan = Plan(VerificationContext((art,)), budget=_budget())
    assert plan.extend(art.ref, {}, budget=_budget()) == PlanningFailure(
        art.ref, "invalid", "module_collision", ()
    )


def test_comparison_scope_matrix_all_four_pairs() -> None:
    d_shared = _defn("d_shared", sources=(Source("Shared.lean", b""),))
    d_w_col = _defn("d_w_col", sources=(Source("Dup.lean", b""),))
    d_t_col = _defn("d_t_col", sources=(Source("dup.lean", b""),))
    d_t_help = _defn("d_t_help", sources=(Source("Helper.lean", b""),))
    d_w_claim = _defn("d_w_claim", sources=(Source("ClaimMod.lean", b""),))
    t_main = _claim("t_main", deps=("d_shared",), sources=(Source("Main.lean", b""),))
    w_ok = _proof("w_ok", deps=("d_shared",), target="t_main", sources=(Source("Main.lean", b""),))
    t_iw = _claim("t_iw", deps=("d_t_col",), sources=(Source("T1.lean", b""),))
    w_iw = _proof("w_iw", deps=("d_w_col",), target="t_iw", sources=(Source("W1.lean", b""),))
    t_sw = _claim("t_sw", deps=("d_t_help",), sources=(Source("T2.lean", b""),))
    w_sw = _proof("w_sw", target="t_sw", sources=(Source("helper.lean", b""),))
    t_st = _claim("t_st", sources=(Source("claimmod.lean", b""),))
    w_st = _proof("w_st", deps=("d_w_claim",), target="t_st", sources=(Source("W3.lean", b""),))
    nodes = (
        d_shared,
        d_w_col,
        d_t_col,
        d_t_help,
        d_w_claim,
        t_main,
        w_ok,
        t_iw,
        w_iw,
        t_sw,
        w_sw,
        t_st,
        w_st,
    )
    plan = Plan(VerificationContext(nodes), budget=_budget())
    assert isinstance(plan.extend(w_ok.ref, {}, budget=_budget()), tuple)
    for bad_w in (w_iw, w_sw, w_st):
        assert plan.extend(bad_w.ref, {}, budget=_budget()) == PlanningFailure(
            bad_w.ref, "invalid", "module_collision", ()
        )


def test_case_sensitive_imports_and_deterministic_compilation_order() -> None:
    d = _defn("d", sources=(Source("Foo.lean", b"def x := 1\n"),))
    good_src = Source("Use.lean", b"import Init.Core\nimport Std.Data\nimport Foo\n")
    good_imp = _defn("good_imp", deps=("d",), sources=(good_src,))
    bad_case = _defn("bad_case", deps=("d",), sources=(Source("Use2.lean", b"import foo\n"),))
    bad_lib = _defn("bad_lib", sources=(Source("Use3.lean", b"import init.Core\n"),))
    h_srcs = (Source("Main.lean", b""), Source("Helper.lean", b"import Main\n"))
    h_imp = _defn("h_imp", sources=h_srcs, entrypoint="Main.lean")
    self_cyc = _defn("self_cyc", sources=(Source("Loop.lean", b"import Loop\n"),))
    i_cyc = _defn(
        "i_cyc", sources=(Source("X.lean", b"import Y\n"), Source("Y.lean", b"import X\n"))
    )
    ctx = VerificationContext((d, good_imp, bad_case, bad_lib, h_imp, self_cyc, i_cyc))
    plan = Plan(ctx, budget=_budget())
    assert isinstance(plan.extend(good_imp.ref, {}, budget=_budget()), tuple)
    for bad in (bad_case, bad_lib):
        assert plan.extend(bad.ref, {}, budget=_budget()) == PlanningFailure(
            bad.ref, "invalid", "unsupported_import", ()
        )
    h_res = plan.extend(h_imp.ref, {}, budget=_budget())
    assert isinstance(h_res, tuple)
    assert [s.path for s in h_res[0].compilation_order] == ["Main.lean", "Helper.lean"]
    for cyc in (self_cyc, i_cyc):
        assert plan.extend(cyc.ref, {}, budget=_budget()) == PlanningFailure(
            cyc.ref, "invalid", "cycle", ()
        )


def test_compilation_order_is_permutation_invariant() -> None:
    srcs = (
        Source("A.lean", b"import Z\n"),
        Source("B.lean", b"import Z\n"),
        Source("Z.lean", b"def z := 1\n"),
    )
    for perm in itertools.permutations(srcs):
        art = _defn("ord", sources=perm, entrypoint="A.lean")
        res = Plan(VerificationContext((art,)), budget=_budget()).extend(
            art.ref, {}, budget=_budget()
        )
        assert isinstance(res, tuple)
        assert [s.path for s in res[0].compilation_order] == ["Z.lean", "A.lean", "B.lean"]


def test_open_imports_reserved_vs_non_reserved_and_missing_target() -> None:
    d_open = _defn("d_open", deps=("m_dep",), sources=(Source("DO.lean", b"import Unknown.Mod\n"),))
    d_res = _defn("d_res", deps=("m_dep",), sources=(Source("DR.lean", b"import Lake.DSL\n"),))
    d_col = _defn("d_col", sources=(Source("Same.lean", b""),))
    w_col_miss = _proof("w_cm", deps=("d_col", "m_dep"), sources=(Source("same.lean", b""),))
    w_tok = _proof("w_tok", deps=("d_open",), sources=(Source("WT1.lean", b"import More.Mod\n"),))
    w_tres = _proof(
        "w_tres", deps=("d_open",), sources=(Source("WT2.lean", b"import Lean.Meta\n"),)
    )
    w_mt_bad = _proof(
        "w_mtb", target="m_tgt", sources=(Source("WMT.lean", b"import Unknown.Mod\n"),)
    )
    w_mt_ok = _proof("w_mto", target="m_tgt", sources=(Source("WMT2.lean", b"import Init.Core\n"),))
    nodes = (d_open, d_res, d_col, w_col_miss, w_tok, w_tres, w_mt_bad, w_mt_ok)
    plan = Plan(VerificationContext(nodes), budget=_budget())
    assert plan.extend(d_open.ref, {}, budget=_budget()) == PlanningFailure(
        Ref("m_dep"), "missing", "missing_input", ()
    )
    assert plan.extend(d_res.ref, {}, budget=_budget()) == PlanningFailure(
        d_res.ref, "invalid", "unsupported_import", ()
    )
    assert plan.extend(w_col_miss.ref, {}, budget=_budget()) == PlanningFailure(
        w_col_miss.ref, "invalid", "module_collision", ()
    )
    assert plan.extend(w_tok.ref, {}, budget=_budget()) == PlanningFailure(
        Ref("m_dep"), "missing", "missing_input", ()
    )
    assert plan.extend(w_tres.ref, {}, budget=_budget()) == PlanningFailure(
        w_tres.ref, "invalid", "unsupported_import", ()
    )
    assert plan.extend(w_mt_bad.ref, {}, budget=_budget()) == PlanningFailure(
        w_mt_bad.ref, "invalid", "unsupported_import", ()
    )
    assert plan.extend(w_mt_ok.ref, {}, budget=_budget()) == PlanningFailure(
        Ref("m_tgt"), "missing", "missing_input", ()
    )


def test_pinned_library_allowed_and_discovery_verify_reserved_in_planning() -> None:
    d_base = _defn("d_base", sources=(Source("Base.lean", b""),))
    d_m_open = _defn(
        "d_m_open", deps=("m_dep",), sources=(Source("DMO.lean", b"import Mathlib.Tactic\n"),)
    )
    d_m_ok = _defn(
        "d_m_ok", deps=("d_base",), sources=(Source("DMOK.lean", b"import Mathlib.Tactic\n"),)
    )
    d_dv = _defn(
        "d_dv", deps=("m_dep",), sources=(Source("DDV.lean", b"import DiscoveryVerify.Checker\n"),)
    )
    plan = Plan(VerificationContext((d_base, d_m_open, d_m_ok, d_dv)), budget=_budget())
    assert plan.extend(d_m_open.ref, {}, budget=_budget()) == PlanningFailure(
        Ref("m_dep"), "missing", "missing_input", ()
    )
    assert isinstance(plan.extend(d_m_ok.ref, {}, budget=_budget()), tuple)
    assert plan.extend(d_dv.ref, {}, budget=_budget()) == PlanningFailure(
        d_dv.ref, "invalid", "unsupported_import", ()
    )


# --- Group 6: Full Lean 4.36 header grammar & PR #140 regressions ---


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (b"", ()),
        (b"\xef\xbb\xbfimport Foo\ndef x := 1\n", ("Foo",)),
        (
            b"module\nprelude\npublic import Init.Core\nprivate import Foo.Bar\n",
            ("Init.Core", "Foo.Bar"),
        ),
        (
            b"meta import Foo\npublic meta import all Bar.Baz\nprivate meta import all Qux\n",
            ("Foo", "Bar.Baz", "Qux"),
        ),
        (b"import Foo -- trailing\n/- nested /- comment -/ -/\nimport Bar\n", ("Foo", "Bar")),
        (b"-- note\rimport Missing\nimport Std\n", ("Std",)),
        (b"-- note\nimport Std\n", ("Std",)),
        (b"-- note\r\nimport Std\r\n", ("Std",)),
        (b"import Foo\nimport Foo\n", ("Foo",)),
        (
            b"import Foo._bar\nimport Foo.x'\nimport Caf\xc3\xa9.Main\n",
            ("Foo._bar", "Foo.x'", "Café.Main"),
        ),
        (b"public def x := 1\nimport Fake\n", ()),
        (b"private theorem t : True := trivial\nimport Fake\n", ()),
        (b"meta def m := 1\nimport Fake\n", ()),
        (b"public meta def pm := 1\nimport Fake\n", ()),
        (b"public section\nimport Fake\n", ()),
        (b"module\ndef x := 1\nimport Fake\n", ()),
        (b"prelude\ndef x := 1\nimport Fake\n", ()),
        (b"@[simp] theorem t : True := trivial\nimport Fake\n", ()),
        (b"#check Nat\nimport Fake\n", ()),
        (b"def \xc2\xabfoo\xc2\xbb := 1\nimport Fake\n", ()),
        (b"import\n/- c -/\nFoo\n", ("Foo",)),
    ],
)
def test_extract_imports_valid_lean_436_headers(raw: bytes, expected: tuple[str, ...]) -> None:
    assert extract_imports(Source("Main.lean", raw), budget=_budget()) == expected


@pytest.mark.parametrize(
    "raw",
    [
        b"\xef\xbb\xbf\xef\xbb\xbfimport Foo\n",
        b"import Foo\n\xef\xbb\xbfdef x := 1\n",
        b"import all import Foo\n",
        b"import import Foo\n",
        b"import all all Foo\n",
        b"import all\n",
        b"import\n",
        b"import module\n",
        b"import prelude\n",
        b"import public\n",
        b"import private\n",
        b"import meta\n",
        b"module\nmodule\n",
        b"prelude\nmodule\n",
        b"import Foo\nmodule\n",
        b"prelude\nprelude\n",
        b"import Foo\nprelude\n",
        b"public module\n",
        b"meta prelude\n",
        b"public private import Foo\n",
        b"private public import Foo\n",
        b"public public import Foo\n",
        b"meta public import Foo\n",
        b"meta private import Foo\n",
        b"meta meta import Foo\n",
        b"public all\n",
        b"meta all\n",
        b"import \xc2\xabFoo\xc2\xbb\n",
        b"import Foo.\xc2\xabBar\xc2\xbb\n",
        b"\xc2\xabimport\xc2\xbb Foo\n",
        b"public \xc2\xabfoo\xc2\xbb\n",
        b"import _\n",
        b"import _.Foo\n",
        b"import Foo._\n",
        b"import Foo.import\n",
        b"import import.Foo\n",
        b"import Foo;\n",
        b"import Foo..Bar\n",
        b"import Foo.\n",
        b"public;\n",
        b"module;\n",
        b"prelude;\n",
        b"import\xc2\xa0Foo\n",
        b"\xc2\xa0import Foo\n",
        b"import Foo\xc2\xa0\n",
        b"import Foo, Bar\n",
        b"/- unclosed\nimport Foo\n",
        b"/-/\nimport Foo\n",
    ],
)
def test_extract_imports_rejects_unsupported_syntax_and_regressions(raw: bytes) -> None:
    with pytest.raises(HeaderError) as exc_info:
        extract_imports(Source("Main.lean", raw), budget=_budget())
    assert exc_info.value.cause == "unsupported_import"


def test_unclosed_comment_checks_deadline_after_exact_work_batch() -> None:
    clock = _FakeClock()

    class ExpiringBudget(Budget):
        def charge(self, work: int) -> None:
            super().charge(work)
            if work == 32:
                clock.advance(2.0)

    budget = ExpiringBudget(Limits.default(seconds=1.0), _clock=clock)
    with pytest.raises(BudgetExceeded) as exc_info:
        extract_imports(Source("Main.lean", b"/- " * 32), budget=budget)
    assert exc_info.value.cause == "deadline"


def test_extract_imports_handles_10000_nested_block_comments() -> None:
    depth = 10_000
    raw = (b"/-" * depth) + (b"-/" * depth) + b"\nimport Init.Core\n"
    assert extract_imports(Source("Main.lean", raw), budget=_budget()) == ("Init.Core",)


# --- Group 7: Culprit attribution, known_premises, and observed semantics ---


def test_cycle_culprit_is_order_and_entry_invariant() -> None:
    a, b, c = _defn("a", deps=("c",)), _defn("b", deps=("a",)), _defn("c", deps=("b",))
    for order in itertools.permutations((a, b, c)):
        plan = Plan(VerificationContext(order), budget=_budget())
        for entry in (a.ref, b.ref, c.ref):
            assert plan.extend(entry, {}, budget=_budget()) == PlanningFailure(
                Ref("a"), "invalid", "cycle", ()
            )


def test_precedence_min_missing_min_rejected_and_known_premises() -> None:
    c1, ax1, tgt = _claim("c1"), _axiom("ax1"), _claim("tgt")
    p_sub = _proof("p_sub", deps=("m_z",), assumps=("c1",))
    p_root = _proof("p_root", deps=("p_sub", "m_a"), assumps=("ax1",), target="tgt")
    r_miss_t = _refut("r_mt", target="m_tgt", deps=("p_ok",), assumps=("ax1",))
    p_ok = _proof("p_ok", assumps=("c1",))
    bad_d = _defn("bad_d", sources=(), entrypoint="X.lean")
    p_inv_mix = _proof("p_inv_mix", deps=("m_a", "bad_d"), assumps=("ax1",))
    ctx = VerificationContext((c1, ax1, tgt, p_sub, p_root, p_ok, r_miss_t, bad_d, p_inv_mix))
    plan = Plan(ctx, budget=_budget())
    assert plan.extend(Ref("absent_root"), {}, budget=_budget()) == PlanningFailure(
        Ref("absent_root"), "missing", "missing_input", ()
    )
    assert plan.extend(p_root.ref, {}, budget=_budget()) == PlanningFailure(
        Ref("m_a"), "missing", "missing_input", (ax1.ref, c1.ref)
    )
    assert plan.extend(r_miss_t.ref, {}, budget=_budget()) == PlanningFailure(
        Ref("m_tgt"), "missing", "missing_input", (ax1.ref, c1.ref)
    )
    assert plan.extend(p_inv_mix.ref, {}, budget=_budget()) == PlanningFailure(
        bad_d.ref, "invalid", "invalid_artifact", ()
    )
    obs_rej = {ax1.ref: _rejected(ax1.ref), c1.ref: _rejected(c1.ref)}
    assert plan.extend(p_root.ref, obs_rej, budget=_budget()) == PlanningFailure(
        ax1.ref, "invalid", "rejected_input", ()
    )


def test_observed_checked_traverses_behind_stale_and_non_checked_reemit() -> None:
    d_bad = _defn("d_bad", sources=(), entrypoint="X.lean")
    d_wrap = _defn("d_wrap", deps=("d_bad",))
    d_miss = _defn("d_miss", deps=("absent",))
    d_ok, d_top = _defn("d_ok"), _defn("d_top", deps=("d_ok",))
    plan = Plan(VerificationContext((d_bad, d_wrap, d_miss, d_ok, d_top)), budget=_budget())
    assert plan.extend(d_wrap.ref, {d_wrap.ref: _checked(d_wrap.ref)}, budget=_budget()) == (
        PlanningFailure(d_bad.ref, "invalid", "invalid_artifact", ())
    )
    stale = {d_miss.ref: _checked(d_miss.ref), Ref("absent"): _checked(Ref("absent"))}
    assert plan.extend(d_miss.ref, stale, budget=_budget()) == PlanningFailure(
        Ref("absent"), "missing", "missing_input", ()
    )
    assert plan.extend(
        Ref("absent"), {Ref("absent"): _checked(Ref("absent"))}, budget=_budget()
    ) == (PlanningFailure(Ref("absent"), "missing", "missing_input", ()))
    obs_rej = {d_ok.ref: _rejected(d_ok.ref), d_top.ref: _checked(d_top.ref)}
    assert plan.extend(d_top.ref, obs_rej, budget=_budget()) == PlanningFailure(
        d_ok.ref, "invalid", "rejected_input", ()
    )
    assert d_ok.ref not in plan._committed
    inc = Observation(d_ok.ref, Incomplete("timeout"), ())
    blk = Observation(d_top.ref, Blocked("wait", d_ok.ref), ())
    obs_retry: dict[Ref, Observation] = {
        d_ok.ref: inc,
        d_top.ref: blk,
        Ref("ghost"): Observation(Ref("wrong_ref"), Rejected("ignored"), ()),
    }
    emitted = plan.extend(d_top.ref, obs_retry, budget=_budget())
    assert isinstance(emitted, tuple) and [j.artifact.ref for j in emitted] == [d_ok.ref, d_top.ref]


def test_single_observed_lookup_on_diamond_and_shared_blocked_chain_rejected() -> None:
    d0 = _defn("d0")
    left, right = _defn("left", deps=("d0",)), _defn("right", deps=("d0",))
    join = _defn("join", deps=("left", "right"))
    plan = Plan(VerificationContext((d0, left, right, join)), budget=_budget())
    counting = _CountingMapping({d0.ref: _checked(d0.ref), left.ref: _checked(left.ref)})
    res = plan.extend(join.ref, counting, budget=_budget())
    assert isinstance(res, tuple) and [j.artifact.ref for j in res] == [right.ref, join.ref]
    assert all(count <= 1 for count in counting.lookups.values())

    chain = [_defn("c0", deps=("m0",))] + [_defn(f"c{i}", deps=(f"c{i - 1}",)) for i in range(1, 8)]
    w1, w2, unrel = _defn("w1", deps=("c7",)), _defn("w2", deps=("c7",)), _defn("unrel")
    p2 = Plan(VerificationContext((*chain, w1, w2, unrel)), budget=_budget())
    assert p2.extend(w1.ref, {}, budget=_budget()) == PlanningFailure(
        Ref("m0"), "missing", "missing_input", ()
    )
    assert p2.extend(
        w2.ref, {unrel.ref: _rejected(unrel.ref)}, budget=_budget()
    ) == PlanningFailure(Ref("m0"), "missing", "missing_input", ())
    assert p2.extend(
        w2.ref, {Ref("c3"): _rejected(Ref("c3"))}, budget=_budget()
    ) == PlanningFailure(Ref("c3"), "invalid", "rejected_input", ())
    big_obs = {Ref(f"c{i}"): _checked(Ref(f"c{i}")) for i in range(8)}
    big_obs.update(
        {Ref("c2"): _rejected(Ref("c2")), w2.ref: _checked(w2.ref), unrel.ref: _checked(unrel.ref)}
    )
    assert p2.extend(w2.ref, big_obs, budget=_budget()) == PlanningFailure(
        Ref("c2"), "invalid", "rejected_input", ()
    )


def test_committed_base_rejected_ancestor_beats_missing_dep() -> None:
    d0, d1 = _defn("d0"), _defn("d1", deps=("d0",))
    w = _defn("w", deps=("d1", "m_dep"))
    plan = Plan(VerificationContext((d0, d1, w)), budget=_budget())
    assert isinstance(plan.extend(d1.ref, {}, budget=_budget()), tuple)
    assert plan.extend(w.ref, {d0.ref: _rejected(d0.ref)}, budget=_budget()) == PlanningFailure(
        d0.ref, "invalid", "rejected_input", ()
    )


def test_observation_ref_mismatch_raises_value_error() -> None:
    d = _defn("d")
    plan = Plan(VerificationContext((d,)), budget=_budget())
    mismatched = Observation(Ref("other"), Checked(b"i", b"t"), ())
    with pytest.raises(ValueError, match="mismatch"):
        plan.extend(d.ref, {d.ref: mismatched}, budget=_budget())


def test_observation_ref_mismatch_on_memoized_missing_chain() -> None:
    chain = [_defn("c0", deps=("m0",))] + [_defn(f"c{i}", deps=(f"c{i - 1}",)) for i in range(1, 4)]
    w1, w2, extra = _defn("w1", deps=("c3",)), _defn("w2", deps=("c3",)), _defn("extra")
    plan = Plan(VerificationContext((*chain, w1, w2, extra)), budget=_budget())
    assert plan.extend(w1.ref, {}, budget=_budget()) == PlanningFailure(
        Ref("m0"), "missing", "missing_input", ()
    )
    bad_c0 = Observation(Ref("wrong"), Checked(b"i", b"t"), ())
    with pytest.raises(ValueError, match="mismatch"):
        plan.extend(w2.ref, {Ref("c0"): bad_c0}, budget=_budget())
    big_obs = {Ref(f"c{i}"): _checked(Ref(f"c{i}")) for i in range(1, 4)}
    big_obs.update({Ref("c0"): bad_c0, w2.ref: _checked(w2.ref), extra.ref: _checked(extra.ref)})
    with pytest.raises(ValueError, match="mismatch"):
        plan.extend(w2.ref, big_obs, budget=_budget())
    assert plan.extend(w2.ref, {extra.ref: bad_c0}, budget=_budget()) == PlanningFailure(
        Ref("m0"), "missing", "missing_input", ()
    )


# --- Group 8: BudgetExceeded cut-point atomicity & DoS caps ---


def _try_init_once(ctx: VerificationContext, limit: int, mem_cap: int) -> bool:
    b = Budget(Limits(work=limit, transient_bytes=mem_cap, seconds=5.0))
    try:
        Plan(ctx, budget=b)
    except BudgetExceeded as err:
        assert err.cause == "work"
        with b.reserve(mem_cap):
            pass
        return False
    return True


def _try_extend_once(
    plan: Plan,
    root: Ref,
    obs: dict[Ref, Observation],
    limit: int,
    mem_cap: int,
) -> tuple[PlannedJob, ...] | PlanningFailure | None:
    b_ext = Budget(Limits(work=limit, transient_bytes=mem_cap, seconds=5.0))
    try:
        return plan.extend(root, obs, budget=b_ext)
    except BudgetExceeded as err:
        assert err.cause == "work"
        with b_ext.reserve(mem_cap):
            pass
        with pytest.raises(BudgetExceeded):
            b_ext.charge(limit)
        return None


def test_budget_work_cut_points_are_atomic_with_zero_leaked_bytes() -> None:
    d0, d1, d2 = _defn("d0"), _defn("d1", deps=("d0",)), _defn("d2", deps=("d1",))
    ctx = VerificationContext((d0, d1, d2))
    mem_cap = 200_000
    assert any(_try_init_once(ctx, limit, mem_cap) for limit in range(1, 20))
    plan = Plan(ctx, budget=_budget())
    assert isinstance(plan.extend(d0.ref, {}, budget=_budget()), tuple)
    obs = {d0.ref: _checked(d0.ref)}
    for limit in range(1, 30):
        res = _try_extend_once(plan, d2.ref, obs, limit, mem_cap)
        if res is None:
            assert d1.ref not in plan._committed and d2.ref not in plan._committed
            continue
        assert isinstance(res, tuple) and [j.artifact.ref for j in res] == [d1.ref, d2.ref]
        return
    raise AssertionError("extend never succeeded within sweep")


def test_budget_deadline_pre_commit_rollback_and_expanding_premises_dos() -> None:
    clock = _FakeClock(10.0)
    d0, d1 = _defn("d0"), _defn("d1", deps=("d0",))
    plan = Plan(VerificationContext((d0, d1)), budget=_budget())
    b_dead = Budget(Limits(work=10_000, transient_bytes=100_000, seconds=1.0), _clock=clock)
    obs = _CountingMapping(
        {d1.ref: _checked(d1.ref)},
        on_lookup=lambda ref: clock.advance(2.0) if ref == d0.ref else None,
    )
    with pytest.raises(BudgetExceeded) as exc_d:
        plan.extend(d1.ref, obs, budget=b_dead)
    assert exc_d.value.cause == "deadline" and not plan._committed

    n = 256
    claims = [_claim(f"c{i}") for i in range(n)]
    proofs = [
        _proof(f"p{i}", deps=(f"p{i - 1}",) if i > 0 else (), assumps=(f"c{i}",)) for i in range(n)
    ]
    dos_plan = Plan(VerificationContext((*claims, *proofs)), budget=_budget())
    with pytest.raises(BudgetExceeded) as exc_w:
        dos_plan.extend(proofs[-1].ref, {}, budget=_budget(work=5_000))
    assert exc_w.value.cause == "work" and not dos_plan._committed
    b_mem = _budget(work=5_000_000, mem=120_000)
    with pytest.raises(BudgetExceeded) as exc_m:
        dos_plan.extend(proofs[-1].ref, {}, budget=b_mem)
    assert exc_m.value.cause == "transient_bytes" and not dos_plan._committed
    with b_mem.reserve(120_000):
        pass


# --- Group 9: Invalid ref values & folded name ---


def test_invalid_ref_values_and_folded_name() -> None:
    for bad_ref in (Ref(""), Ref("   "), Ref("a\x00b"), Ref("x" * 513), Ref("\ud800")):
        with pytest.raises(ValueError, match="invalid artifact ref"):
            Plan(VerificationContext((_defn(bad_ref),)), budget=_budget())
    bad_dep = _defn("bad_dep", deps=("   ",))
    plan = Plan(VerificationContext((bad_dep,)), budget=_budget())
    assert plan.extend(bad_dep.ref, {}, budget=_budget()) == PlanningFailure(
        bad_dep.ref, "invalid", "invalid_artifact", ()
    )
    for bad_root in (Ref(""), Ref("   "), Ref("a\x00b"), Ref("x" * 513)):
        with pytest.raises(ValueError, match="invalid root ref"):
            plan.extend(bad_root, {}, budget=_budget())
    assert modules_mod.folded_name("Foo") == "foo"


# --- Group 10: Phase 1 / Phase 2 decoupling & observation overlay edge cases ---


def _patch_structural_counters(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    counts = {"self_trie": 0, "merge": 0, "imports": 0}
    orig_self = modules_mod.build_self_trie
    orig_merge = modules_mod.merge_tries
    orig_imp = imports_mod.extract_imports

    def count_self(*args: object, **kwargs: object) -> object:
        counts["self_trie"] += 1
        return orig_self(*args, **kwargs)  # type: ignore[arg-type]

    def count_merge(*args: object, **kwargs: object) -> object:
        counts["merge"] += 1
        return orig_merge(*args, **kwargs)  # type: ignore[arg-type]

    def count_imp(*args: object, **kwargs: object) -> object:
        counts["imports"] += 1
        return orig_imp(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(modules_mod, "build_self_trie", count_self)
    monkeypatch.setattr(modules_mod, "merge_tries", count_merge)
    monkeypatch.setattr(imports_mod, "extract_imports", count_imp)
    return counts


def test_unrelated_rejected_on_memoized_missing_chain_skips_structural_rebuild(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chain = [_defn("c0", deps=("m0",))] + [_defn(f"c{i}", deps=(f"c{i - 1}",)) for i in range(1, 5)]
    w1, w2, unrel = _defn("w1", deps=("c4",)), _defn("w2", deps=("c4",)), _defn("unrel")
    plan = Plan(VerificationContext((*chain, w1, w2, unrel)), budget=_budget())
    assert plan.extend(w1.ref, {}, budget=_budget()) == PlanningFailure(
        Ref("m0"), "missing", "missing_input", ()
    )
    counts = _patch_structural_counters(monkeypatch)
    obs = {unrel.ref: _rejected(unrel.ref)}
    assert plan.extend(w2.ref, obs, budget=_budget()) == PlanningFailure(
        Ref("m0"), "missing", "missing_input", ()
    )
    assert counts["self_trie"] == 1 and counts["imports"] == 1
    first_merges = counts["merge"]
    assert plan.extend(w2.ref, obs, budget=_budget()) == PlanningFailure(
        Ref("m0"), "missing", "missing_input", ()
    )
    assert counts["self_trie"] == 1 and counts["imports"] == 1 and counts["merge"] == first_merges


def test_phase0_rejected_root_with_missing_branch_checks_descendants_and_single_lookup() -> None:
    d0 = _defn("d0")
    d1 = _defn("d1", deps=("d0", "m0"))
    plan = Plan(VerificationContext((d0, d1)), budget=_budget())
    bad_d0 = Observation(Ref("wrong_ref"), Checked(b"i", b"t"), ())
    with pytest.raises(ValueError, match="mismatch"):
        plan.extend(d1.ref, {d1.ref: _rejected(d1.ref), d0.ref: bad_d0}, budget=_budget())
    assert plan.extend(
        d1.ref, {d1.ref: _rejected(d1.ref), d0.ref: _rejected(d0.ref)}, budget=_budget()
    ) == PlanningFailure(d0.ref, "invalid", "rejected_input", ())
    counting = _CountingMapping({d1.ref: _checked(d1.ref)})
    assert plan.extend(d1.ref, counting, budget=_budget()) == PlanningFailure(
        Ref("m0"), "missing", "missing_input", ()
    )
    assert counting.lookups.get(d1.ref, 0) == 1


def test_missing_branch_with_complete_rejected_sibling_preserves_atomicity() -> None:
    d0, d1 = _defn("d0"), _defn("d1", deps=("d0",))
    root = _defn("root", deps=("d1", "m_missing"))
    plan = Plan(VerificationContext((d0, d1, root)), budget=_budget())
    assert plan.extend(root.ref, {d0.ref: _rejected(d0.ref)}, budget=_budget()) == PlanningFailure(
        d0.ref, "invalid", "rejected_input", ()
    )
    assert not plan._committed and root.ref not in plan._dag_memo
    assert isinstance(plan.extend(d1.ref, {}, budget=_budget()), tuple)
    assert plan.extend(root.ref, {d0.ref: _rejected(d0.ref)}, budget=_budget()) == PlanningFailure(
        d0.ref, "invalid", "rejected_input", ()
    )
    assert root.ref not in plan._dag_memo
