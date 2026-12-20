"""Standalone contract, oracle, regression, budget, and hostile-input tests for evaluation."""

import ast
import itertools
import os
import random
import subprocess
import sys
from collections.abc import Iterator, Mapping
from dataclasses import FrozenInstanceError, fields, is_dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, TypeAliasType, get_args, get_type_hints

import pytest

from discovery_net.verification_v2 import evaluation
from discovery_net.verification_v2.budget import Budget, BudgetExceeded, Limits
from discovery_net.verification_v2.evaluation import (
    AssessmentResult,
    AssessmentStatus,
    DerivationResult,
    DerivationStatus,
    assess,
    check_derivation,
)
from discovery_net.verification_v2.models import (
    Artifact,
    Axiom,
    Blocked,
    Checked,
    Claim,
    Definition,
    Derivation,
    Discharge,
    Incomplete,
    LocalOutcome,
    Observation,
    Proof,
    Ref,
    Refutation,
    Rejected,
    Source,
    VerificationContext,
    VerificationRequest,
)

_PIN = "leanprover/lean4:v4.36.0"
_SRC = (Source("Main.lean", b"theorem ok : True := trivial\n"),)
_OK = Checked(b"inst-1", b"type-1")
_EXPECTED_EXPORTS = [
    "AssessmentResult",
    "AssessmentStatus",
    "DerivationResult",
    "DerivationStatus",
    "assess",
    "check_derivation",
]
_EVAL_DIR = Path(evaluation.__file__).resolve().parent


class _HostileStr(str):
    def __hash__(self) -> int:
        raise AssertionError("must not hash hostile str")

    def __len__(self) -> int:
        raise AssertionError("must not measure hostile str")

    def __eq__(self, _other: object) -> bool:
        raise AssertionError("must not compare hostile str")


class _HostileBytes(bytes):
    def __hash__(self) -> int:
        raise AssertionError("must not hash hostile bytes")

    def __len__(self) -> int:
        raise AssertionError("must not measure hostile bytes")

    def __eq__(self, _other: object) -> bool:
        raise AssertionError("must not compare hostile bytes")


class _SubClaim(Claim):
    pass


class _SubBudget(Budget):
    pass


class _SubTuple(tuple[Artifact, ...]):
    pass


class _FakeClock:
    def __init__(self, initial: float = 100.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, delta: float) -> None:
        self.now += delta


class _SingleReadMapping(Mapping[Any, Any]):
    """Yields raw pairs on the first items() call and raises on any second read."""

    def __init__(self, pairs: list[tuple[Any, Any]]) -> None:
        self._pairs = list(pairs)
        self.items_calls = 0

    def __getitem__(self, _key: Any) -> Any:
        raise AssertionError("must snapshot via items(), never __getitem__")

    def __iter__(self) -> Iterator[Any]:
        raise AssertionError("must snapshot via items(), never __iter__")

    def __len__(self) -> int:
        raise AssertionError("must snapshot via items(), never __len__")

    def items(self) -> Any:
        self.items_calls += 1
        if self.items_calls > 1:
            raise AssertionError("observations.items() must be read only once")
        return iter(self._pairs)


def _budget(work: int = 1_000_000, transient_bytes: int = 32_000_000) -> Budget:
    return Budget(Limits(work=work, transient_bytes=transient_bytes, seconds=60.0))


def _defn(name: str, *, deps: tuple[str, ...] = ()) -> Definition:
    return Definition(
        ref=Ref(name),
        toolchain=_PIN,
        entrypoint="Main.lean",
        sources=_SRC,
        dependencies=tuple(Ref(d) for d in deps),
    )


def _claim(name: str, *, deps: tuple[str, ...] = ()) -> Claim:
    return Claim(
        ref=Ref(name),
        toolchain=_PIN,
        entrypoint="Main.lean",
        sources=_SRC,
        declaration=f"D.{name}",
        dependencies=tuple(Ref(d) for d in deps),
    )


def _axiom(name: str, *, deps: tuple[str, ...] = ()) -> Axiom:
    return Axiom(
        ref=Ref(name),
        toolchain=_PIN,
        entrypoint="Main.lean",
        sources=_SRC,
        declaration=f"Ax.{name}",
        dependencies=tuple(Ref(d) for d in deps),
    )


def _proof(
    name: str,
    *,
    target: str | None = None,
    assumptions: tuple[str, ...] = (),
    deps: tuple[str, ...] = (),
) -> Proof:
    return Proof(
        ref=Ref(name),
        toolchain=_PIN,
        entrypoint="Main.lean",
        sources=_SRC,
        declaration=f"P.{name}",
        dependencies=tuple(Ref(d) for d in deps),
        assumptions=tuple(Ref(a) for a in assumptions),
        target=None if target is None else Ref(target),
    )


def _refut(
    name: str,
    target: str,
    *,
    assumptions: tuple[str, ...] = (),
    deps: tuple[str, ...] = (),
) -> Refutation:
    return Refutation(
        ref=Ref(name),
        toolchain=_PIN,
        entrypoint="Main.lean",
        sources=_SRC,
        declaration=f"R.{name}",
        target=Ref(target),
        dependencies=tuple(Ref(d) for d in deps),
        assumptions=tuple(Ref(a) for a in assumptions),
    )


def _obs(
    name: str,
    result: LocalOutcome = _OK,
    premises: tuple[str, ...] = (),
) -> tuple[Ref, Observation]:
    ref = Ref(name)
    return ref, Observation(ref, result, tuple(Ref(p) for p in premises))


def _req(artifacts: tuple[Artifact, ...], root: str) -> VerificationRequest:
    return VerificationRequest(context=VerificationContext(artifacts), root=Ref(root))


def _contains_none(annotation: object) -> bool:
    if annotation is type(None):
        return True
    if isinstance(annotation, TypeAliasType):
        return _contains_none(annotation.__value__)
    return any(_contains_none(arg) for arg in get_args(annotation))


# ---------------------------------------------------------------------------
# 1. Public contract, boundaries, AST import allowlist & isolated import
# ---------------------------------------------------------------------------


def test_public_exports_stub_deleted_and_no_evaluator_class() -> None:
    assert evaluation.__all__ == _EXPECTED_EXPORTS
    assert evaluation.__all__ == sorted(evaluation.__all__)
    assert not hasattr(evaluation, "Evaluator")
    assert not (_EVAL_DIR / "__init__.pyi").exists()
    defined_here = {
        name
        for name, val in vars(evaluation).items()
        if not name.startswith("_") and getattr(val, "__module__", None) == evaluation.__name__
    }
    assert defined_here == set(_EXPECTED_EXPORTS)
    init_source = (_EVAL_DIR / "__init__.py").read_text(encoding="utf-8")
    assert "from __future__ import annotations" not in init_source


def test_result_types_frozen_slotted_hashable_and_zero_none() -> None:
    assert [m.value for m in AssessmentStatus] == [
        "verified",
        "failed",
        "conditional",
        "well_formed",
        "unverifiable",
    ]
    assert [m.value for m in DerivationStatus] == [
        "closed",
        "conditional",
        "failed",
        "incomplete",
    ]
    ar = AssessmentResult(AssessmentStatus.VERIFIED, (Ref("a"),), (Ref("b"),))
    dr = DerivationResult(DerivationStatus.CLOSED, (), (Ref("c"),))
    for cls, inst in ((AssessmentResult, ar), (DerivationResult, dr)):
        assert is_dataclass(cls) and cls.__bases__ == (object,)
        assert not hasattr(inst, "__dict__")
        assert hash(inst) == hash(inst)
        with pytest.raises(FrozenInstanceError):
            inst.status = AssessmentStatus.FAILED  # type: ignore[misc]
        assert not any(_contains_none(get_type_hints(cls)[fld.name]) for fld in fields(cls))
    for fn in (assess, check_derivation):
        assert not any(_contains_none(hint) for hint in get_type_hints(fn).values())


def test_zero_cancellation_surface_across_package() -> None:
    for obj in (evaluation, AssessmentStatus, AssessmentResult, DerivationStatus, DerivationResult):
        assert not any("cancel" in name.lower() for name in dir(obj))
    for py_file in sorted(_EVAL_DIR.glob("*.py")):
        text = py_file.read_text(encoding="utf-8").lower()
        assert "cancel" not in text, f"unexpected cancel reference in {py_file.name}"


def _node_import_targets(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Import):
        return [alias.name.split(".")[0] for alias in node.names]
    if not isinstance(node, ast.ImportFrom):
        return []
    if node.level > 0:
        return [f"{'.' * node.level}{node.module or ''}"]
    return [node.module.split(".")[0]] if node.module else []


def _imported_targets(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {t for node in ast.walk(tree) for t in _node_import_targets(node)}


def test_ast_import_allowlist_and_solver_purity() -> None:
    stdlib = sys.stdlib_module_names
    solver_imports = _imported_targets(_EVAL_DIR / "_solver.py")
    assert solver_imports - stdlib <= {"..budget"}
    allowed_rel = {".", "..budget", "..models", "._solver", "._compiler", "._derivation"}
    for name in ("_compiler.py", "_derivation.py", "__init__.py"):
        imports = _imported_targets(_EVAL_DIR / name)
        assert imports - stdlib <= allowed_rel, (name, imports - stdlib)


_ISOLATED_SCRIPT = """\
import importlib.util, pathlib, sys, types

root = pathlib.Path(sys.argv[1])
before = set(sys.modules)

def load(name, path, is_pkg=False):
    locs = [str(path.parent)] if is_pkg else None
    spec = importlib.util.spec_from_file_location(name, path, submodule_search_locations=locs)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

pkg = types.ModuleType("_v2_iso")
pkg.__path__ = [str(root)]
sys.modules["_v2_iso"] = pkg
m = load("_v2_iso.models", root / "models.py")
b_mod = load("_v2_iso.budget", root / "budget.py")
ev = load("_v2_iso.evaluation", root / "evaluation" / "__init__.py", is_pkg=True)

src = (m.Source("M.lean", b"theorem t : True := trivial\\n"),)
c = m.Claim(ref=m.Ref("C"), toolchain="p", entrypoint="M.lean", sources=src, declaration="C")
p = m.Proof(
    ref=m.Ref("P"), toolchain="p", entrypoint="M.lean", sources=src, declaration="P", target=c.ref
)
req = m.VerificationRequest(context=m.VerificationContext((c, p)), root=c.ref)
obs = {
    c.ref: m.Observation(c.ref, m.Checked(b"i", b"t"), ()),
    p.ref: m.Observation(p.ref, m.Checked(b"i", b"t"), ()),
}
b = b_mod.Budget(b_mod.Limits(work=10_000, transient_bytes=1_000_000, seconds=10.0))
assert ev.assess(req, obs, budget=b).status is ev.AssessmentStatus.VERIFIED
der = ev.check_derivation(req, m.Derivation(p.ref), obs, budget=b)
assert der.status is ev.DerivationStatus.CLOSED

added = {name.split(".")[0] for name in set(sys.modules) - before}
assert added <= (sys.stdlib_module_names | {"_v2_iso"}), added
forbidden = {"discovery_net", "cryptography", "pydantic", "grpc", "strawberry", "tomlkit"}
assert {name.split(".")[0] for name in sys.modules}.isdisjoint(forbidden)
"""


def test_isolated_import_without_host_package() -> None:
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-c", _ISOLATED_SCRIPT, str(_EVAL_DIR.parent)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


# ---------------------------------------------------------------------------
# 2. Independent RFC §3 & 3-Valued Oracles, M1 Sweep, Completion Soundness
# ---------------------------------------------------------------------------


class _Val3(StrEnum):
    FALSE = "false"
    UNDEFINED = "undefined"
    TRUE = "true"


type _OracleRule = tuple[str, frozenset[str], str | None]
type _OracleOut = tuple[frozenset[str], frozenset[str], frozenset[str], frozenset[str]]


def _rfc_reference_statuses(
    statements: set[str],
    axioms: set[str],
    positive: list[tuple[str, frozenset[str]]],
    negative: list[tuple[str, frozenset[str]]],
) -> _OracleOut:
    """Direct RFC 0004 §3 reference_statuses plus grounded conflicts."""
    universe = frozenset(statements)
    ax = frozenset(axioms)

    def ground(blocked: frozenset[str]) -> frozenset[str]:
        proved: frozenset[str] = frozenset()
        while True:
            heads = {h for h, body in positive if body <= proved}
            updated = proved | (heads - blocked - ax)
            if updated == proved:
                return proved
            proved = frozenset(updated)

    low: frozenset[str] = frozenset()
    high: frozenset[str] = universe
    while True:
        g_high, g_low = ground(high), ground(low)
        next_low = frozenset(h for h, body in negative if body <= g_high)
        next_high = frozenset(h for h, body in negative if body <= g_low)
        assert low <= next_low <= next_high <= high
        if (low, high) == (next_low, next_high):
            pos_grounded = frozenset(h for h, body in positive if body <= g_high)
            return g_high, low, high - low, pos_grounded & low
        low, high = next_low, next_high


def _neg3(v: _Val3) -> _Val3:
    if v is _Val3.TRUE:
        return _Val3.FALSE
    if v is _Val3.FALSE:
        return _Val3.TRUE
    return _Val3.UNDEFINED


def _max3(a: _Val3, b: _Val3) -> _Val3:
    if a is _Val3.TRUE or b is _Val3.TRUE:
        return _Val3.TRUE
    if a is _Val3.UNDEFINED or b is _Val3.UNDEFINED:
        return _Val3.UNDEFINED
    return _Val3.FALSE


def _eval_atom_3v(
    atom_rules: list[tuple[frozenset[str], str | None]], val: dict[str, _Val3]
) -> _Val3:
    best = _Val3.FALSE
    for body, neg in atom_rules:
        neg_v = _Val3.TRUE if neg is None else _neg3(val[neg])
        vals = [val[b] for b in body] + [neg_v]
        if _Val3.FALSE in vals:
            rule_v = _Val3.FALSE
        elif _Val3.UNDEFINED in vals:
            rule_v = _Val3.UNDEFINED
        else:
            rule_v = _Val3.TRUE
        best = _max3(best, rule_v)
    return best


def _eval_rules_3v(rules: list[_OracleRule], val: dict[str, _Val3]) -> dict[str, _Val3]:
    """Single Fitting 3-valued immediate-consequence step over normal rules."""
    heads: dict[str, list[tuple[frozenset[str], str | None]]] = {}
    for head, body, neg in rules:
        heads.setdefault(head, []).append((body, neg))
    return {atom: _eval_atom_3v(heads.get(atom, []), val) for atom in val}


def _unfounded_step_3v(
    rules: list[_OracleRule],
    val: dict[str, _Val3],
    non_false: set[str],
    founded: set[str],
) -> bool:
    added = False
    for head, body, neg in rules:
        if head in founded or head not in non_false:
            continue
        if neg is not None and val[neg] is _Val3.TRUE:
            continue
        if body <= founded:
            founded.add(head)
            added = True
    return added


def _unfounded_3v(rules: list[_OracleRule], val: dict[str, _Val3]) -> set[str]:
    """Greatest unfounded set relative to partial interpretation ``val``."""
    non_false = {a for a, v in val.items() if v is not _Val3.FALSE}
    founded: set[str] = set()
    while _unfounded_step_3v(rules, val, non_false, founded):
        pass
    return non_false - founded


def _three_valued_oracle(
    statements: set[str],
    axioms: set[str],
    positive: list[tuple[str, frozenset[str]]],
    negative: list[tuple[str, frozenset[str]]],
) -> _OracleOut:
    """Independently authored Van Gelder-Ross-Schlipf 3-valued WFS oracle."""
    rules: list[_OracleRule] = []
    atoms: set[str] = set()
    for s in statements:
        atoms.update((f"p:{s}", f"n:{s}", f"u:{s}"))
        if s not in axioms:
            rules.append((f"u:{s}", frozenset({f"p:{s}"}), f"n:{s}"))
    for h, body in positive:
        rules.append((f"p:{h}", frozenset(f"u:{b}" for b in body), None))
    for h, body in negative:
        rules.append((f"n:{h}", frozenset(f"u:{b}" for b in body), None))
    val = dict.fromkeys(atoms, _Val3.UNDEFINED)
    while True:
        step = _eval_rules_3v(rules, val)
        nxt = {a: (_Val3.TRUE if v is _Val3.TRUE else val[a]) for a, v in step.items()}
        for atom in _unfounded_3v(rules, nxt):
            nxt[atom] = _Val3.FALSE
        if nxt == val:
            break
        val = nxt
    return (
        frozenset(s for s in statements if val[f"u:{s}"] is _Val3.TRUE),
        frozenset(s for s in statements if val[f"n:{s}"] is _Val3.TRUE),
        frozenset(s for s in statements if val[f"n:{s}"] is _Val3.UNDEFINED),
        frozenset(
            s for s in statements if val[f"p:{s}"] is _Val3.TRUE and val[f"n:{s}"] is _Val3.TRUE
        ),
    )


_M1_BODIES: tuple[frozenset[str], ...] = (
    frozenset(),
    frozenset({"A"}),
    frozenset({"B"}),
    frozenset({"A", "B"}),
)
type _M1Prebuilt = tuple[
    dict[str, Claim],
    dict[str, Axiom],
    dict[tuple[str, int], Proof],
    dict[tuple[str, int], Refutation],
    dict[Ref, Observation],
]


def _m1_prebuilt() -> _M1Prebuilt:
    claims = {s: _claim(s) for s in ("A", "B")}
    axioms = {s: _axiom(s) for s in ("A", "B")}
    proofs: dict[tuple[str, int], Proof] = {}
    refuts: dict[tuple[str, int], Refutation] = {}
    obs: dict[Ref, Observation] = dict(_obs(s) for s in ("A", "B"))
    for h, idx in itertools.product(("A", "B"), range(4)):
        prem = tuple(sorted(_M1_BODIES[idx]))
        p = _proof(f"p_{h}_{idx}", target=h, assumptions=prem)
        r = _refut(f"r_{h}_{idx}", h, assumptions=prem)
        proofs[(h, idx)] = p
        refuts[(h, idx)] = r
        obs[p.ref] = Observation(p.ref, _OK, tuple(Ref(x) for x in prem))
        obs[r.ref] = Observation(r.ref, _OK, tuple(Ref(x) for x in prem))
    return claims, axioms, proofs, refuts, obs


def _expected_stmt_status(
    stmt: str, is_axiom: bool, grounded: frozenset[str], refuted: frozenset[str]
) -> AssessmentStatus:
    if stmt in refuted:
        return AssessmentStatus.FAILED
    if not is_axiom and stmt in grounded:
        return AssessmentStatus.VERIFIED
    return AssessmentStatus.WELL_FORMED


def _m1_case_graph(
    masks: tuple[int, int, int, int, int], prebuilt: _M1Prebuilt
) -> tuple[
    VerificationContext,
    set[str],
    list[tuple[str, frozenset[str]]],
    list[tuple[str, frozenset[str]]],
]:
    ax_mask, pa, pb, na, nb = masks
    claims, axioms, proofs, refuts, _ = prebuilt
    ax_set = {s for bit, s in enumerate(("A", "B")) if ax_mask & (1 << bit)}
    arts: list[Artifact] = [axioms[s] if s in ax_set else claims[s] for s in ("A", "B")]
    pos_rules: list[tuple[str, frozenset[str]]] = []
    neg_rules: list[tuple[str, frozenset[str]]] = []
    for (h, pmask, nmask), idx in itertools.product((("A", pa, na), ("B", pb, nb)), range(4)):
        if pmask & (1 << idx):
            arts.append(proofs[(h, idx)])
            pos_rules.append((h, _M1_BODIES[idx]))
        if nmask & (1 << idx):
            arts.append(refuts[(h, idx)])
            neg_rules.append((h, _M1_BODIES[idx]))
    return VerificationContext(tuple(arts)), ax_set, pos_rules, neg_rules


def _verify_m1_case(
    masks: tuple[int, int, int, int, int],
    prebuilt: _M1Prebuilt,
    budget: Budget,
    *,
    check_3v: bool,
) -> None:
    ctx, ax_set, pos_rules, neg_rules = _m1_case_graph(masks, prebuilt)
    all_obs = prebuilt[4]
    rfc_out = _rfc_reference_statuses({"A", "B"}, ax_set, pos_rules, neg_rules)
    if check_3v:
        assert _three_valued_oracle({"A", "B"}, ax_set, pos_rules, neg_rules) == rfc_out
    grounded, refuted, _, conflicts = rfc_out
    for s in ("A", "B"):
        res = assess(VerificationRequest(context=ctx, root=Ref(s)), all_obs, budget=budget)
        assert res.status is _expected_stmt_status(s, s in ax_set, grounded, refuted)
        assert res.open_premises == ()
        assert set(res.conflicts) <= {Ref(x) for x in conflicts}
        if s in conflicts:
            assert Ref(s) in res.conflicts


def test_m1_stratified_oracle_agreement_with_rfc_and_3v() -> None:
    prebuilt = _m1_prebuilt()
    budget = _budget(work=50_000_000)
    rng = random.Random(20261220)
    cases: list[tuple[int, int, int, int, int]] = []
    for ax_mask in range(4):
        pa_choices = (0,) if (ax_mask & 1) else tuple(range(16))
        pb_choices = (0,) if (ax_mask & 2) else tuple(range(16))
        cases.extend(
            (
                ax_mask,
                rng.choice(pa_choices),
                rng.choice(pb_choices),
                rng.randrange(16),
                rng.randrange(16),
            )
            for _ in range(256)
        )
    cases.extend((3, 0, 0, na, nb) for na, nb in itertools.product(range(16), range(16)))
    for masks in cases:
        _verify_m1_case(masks, prebuilt, budget, check_3v=True)


@pytest.mark.skipif(
    os.getenv("RUN_EXHAUSTIVE_M1") != "1",
    reason="set RUN_EXHAUSTIVE_M1=1 for exhaustive 73,984-graph M1 sweep",
)
def test_m1_exhaustive_73984_graphs_oracle_agreement() -> None:
    prebuilt = _m1_prebuilt()
    budget = _budget(work=2_000_000_000)
    count = 0
    for ax_mask in range(4):
        pa_range = (0,) if (ax_mask & 1) else range(16)
        pb_range = (0,) if (ax_mask & 2) else range(16)
        for pa, pb, na, nb in itertools.product(pa_range, pb_range, range(16), range(16)):
            _verify_m1_case((ax_mask, pa, pb, na, nb), prebuilt, budget, check_3v=False)
            count += 1
    assert count == 73_984


def _all_completions_statuses(
    claims: tuple[Claim, ...],
    fixed: tuple[Proof | Refutation, ...],
    optional: tuple[Proof | Refutation, ...],
    root: str,
    budget: Budget,
) -> set[AssessmentStatus]:
    outcomes: set[AssessmentStatus] = set()
    for mask in range(1 << len(optional)):
        chosen = [w for i, w in enumerate(optional) if mask & (1 << i)]
        arts: tuple[Artifact, ...] = (*claims, *fixed, *chosen)
        obs = {
            a.ref: Observation(
                a.ref, _OK, a.assumptions if isinstance(a, Proof | Refutation) else ()
            )
            for a in arts
        }
        outcomes.add(assess(_req(arts, root), obs, budget=budget).status)
    return outcomes


def _check_one_envelope(
    claims: tuple[Claim, ...],
    witnesses: tuple[Proof | Refutation, ...],
    rng: random.Random,
    budget: Budget,
) -> None:
    fixed: list[Proof | Refutation] = []
    optional: list[Proof | Refutation] = []
    for w in witnesses:
        roll = rng.randrange(3)
        if roll == 1:
            fixed.append(w)
        elif roll == 2:
            optional.append(w)
    arts: tuple[Artifact, ...] = (*claims, *fixed, *optional)
    obs: dict[Ref, Observation] = dict(_obs(c.ref) for c in claims)
    obs.update({w.ref: Observation(w.ref, _OK, w.assumptions) for w in fixed})
    obs.update({w.ref: Observation(w.ref, Incomplete("timeout"), ()) for w in optional})
    for root in ("A", "B"):
        got = assess(_req(arts, root), obs, budget=budget).status
        poss = _all_completions_statuses(claims, tuple(fixed), tuple(optional), root, budget)
        if got is not AssessmentStatus.UNVERIFIABLE:
            assert poss == {got}


def test_completion_soundness_small_envelopes() -> None:
    budget = _budget(work=5_000_000)
    claims = (_claim("A"), _claim("B"))
    witnesses: tuple[Proof | Refutation, ...] = (
        _proof("pA", target="A"),
        _proof("pB", target="B"),
        _proof("pAB", target="B", assumptions=("A",)),
        _refut("rA", "A", assumptions=("B",)),
        _refut("rB", "B", assumptions=("A",)),
    )
    rng = random.Random(7)
    for _ in range(96):
        _check_one_envelope(claims, witnesses, rng, budget)


def test_completion_soundness_nonmonotonic_3node() -> None:
    # |-A, |-B, B|-~A, C|-~B, uncertain |-C -> A, B, C all UNVERIFIABLE
    arts3: tuple[Artifact, ...] = (
        _claim("A"),
        _claim("B"),
        _claim("C"),
        _proof("pA", target="A"),
        _proof("pB", target="B"),
        _proof("pC", target="C"),
        _refut("rA", "A", assumptions=("B",)),
        _refut("rB", "B", assumptions=("C",)),
    )
    obs3 = dict(
        [
            _obs("A"),
            _obs("B"),
            _obs("C"),
            _obs("pA"),
            _obs("pB"),
            _obs("pC", Incomplete("timeout")),
            _obs("rA", _OK, ("B",)),
            _obs("rB", _OK, ("C",)),
        ]
    )
    budget = _budget()
    for root in ("A", "B", "C"):
        assert (
            assess(_req(arts3, root), obs3, budget=budget).status is AssessmentStatus.UNVERIFIABLE
        )


# ---------------------------------------------------------------------------
# 3. RFC 0004 §2 Worked Example (all 10 rows) + Named-Route Variant
# ---------------------------------------------------------------------------


def _rfc_section2_artifacts() -> dict[str, Artifact]:
    return {
        "A": _claim("A"),
        "B": _claim("B"),
        "C": _claim("C"),
        "P": _proof("P", target="B", assumptions=("A",)),
        "Q": _proof("Q", target="C", assumptions=("B",)),
        "R": _refut("R", "A"),
        "S": _proof("S", target="B"),
    }


def _rfc_section2_obs() -> dict[Ref, Observation]:
    return dict(
        [
            _obs("A"),
            _obs("B"),
            _obs("C"),
            _obs("P", _OK, ("A",)),
            _obs("Q", _OK, ("B",)),
            _obs("R"),
            _obs("S"),
        ]
    )


def test_rfc_section2_all_ten_rows() -> None:
    arts = _rfc_section2_artifacts()
    obs = _rfc_section2_obs()
    b = _budget()

    def run(names: str, root: str, custom_obs: dict[Ref, Observation] = obs) -> AssessmentResult:
        return assess(_req(tuple(arts[n] for n in names), root), custom_obs, budget=b)

    assert run("ABCPQ", "Q") == AssessmentResult(AssessmentStatus.CONDITIONAL, (Ref("B"),), ())
    assert run("ABCPQR", "A") == AssessmentResult(AssessmentStatus.FAILED, (), ())
    assert run("ABCPQR", "P") == AssessmentResult(AssessmentStatus.FAILED, (), ())
    assert run("ABCPQR", "B") == AssessmentResult(AssessmentStatus.WELL_FORMED, (), ())
    assert run("ABCPQR", "Q") == AssessmentResult(AssessmentStatus.CONDITIONAL, (Ref("B"),), ())
    assert run("ABCPQRS", "C") == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    assert run("BCQS", "C") == AssessmentResult(AssessmentStatus.VERIFIED, (), ())
    assert run("BCQ", "C") == AssessmentResult(AssessmentStatus.WELL_FORMED, (), ())
    assert run("BCQ", "Q") == AssessmentResult(AssessmentStatus.CONDITIONAL, (Ref("B"),), ())
    obs10 = dict([_obs("C"), _obs("Q", Blocked("missing", Ref("B")))])
    assert run("CQ", "Q", obs10) == AssessmentResult(AssessmentStatus.UNVERIFIABLE, (), ())


def test_rfc_section2_named_route_non_substitution_variant() -> None:
    a, b, c = _claim("A"), _claim("B"), _claim("C")
    s = _proof("S", target="B")
    q = _proof("Q", target="C", assumptions=("B",), deps=("S",))
    budget = _budget()
    p_closed = _proof("P", target="B")
    ctx1 = (a, b, c, s, q, p_closed)
    obs1 = dict([_obs("A"), _obs("B"), _obs("C"), _obs("S"), _obs("Q", _OK, ("B",)), _obs("P")])
    deriv = Derivation(Ref("Q"), (Discharge(Ref("Q"), Ref("B"), Ref("P")),))

    assert assess(_req(ctx1, "C"), obs1, budget=budget).status is AssessmentStatus.VERIFIED
    assert check_derivation(_req(ctx1, "C"), deriv, obs1, budget=budget) == DerivationResult(
        DerivationStatus.CLOSED, (), ()
    )
    # Imported proof S does NOT substitute for an explicit discharge of B
    assert check_derivation(_req(ctx1, "C"), Derivation(Ref("Q")), obs1, budget=budget) == (
        DerivationResult(DerivationStatus.CONDITIONAL, (Ref("B"),), ())
    )
    ctx2 = (a, b, c, s, q, _proof("P", target="B", assumptions=("A",)))
    obs2 = {**obs1, Ref("P"): Observation(Ref("P"), _OK, (Ref("A"),))}
    assert check_derivation(_req(ctx2, "C"), deriv, obs2, budget=budget) == DerivationResult(
        DerivationStatus.CONDITIONAL, (Ref("A"),), ()
    )
    ctx3 = (a, b, c, s, q, _proof("P", target="A"))
    assert check_derivation(_req(ctx3, "C"), deriv, obs1, budget=budget) == DerivationResult(
        DerivationStatus.FAILED, (), ()
    )
    obs4 = {**obs1, Ref("P"): Observation(Ref("P"), Incomplete("timeout"), ())}
    assert assess(_req(ctx1, "C"), obs4, budget=budget).status is AssessmentStatus.VERIFIED
    assert check_derivation(_req(ctx1, "C"), deriv, obs4, budget=budget) == DerivationResult(
        DerivationStatus.INCOMPLETE, (), ()
    )


# ---------------------------------------------------------------------------
# 4. Full 6 x 8 Root-Shape x Observation-State Matrix & Refuted Premise Precedence
# ---------------------------------------------------------------------------


def _matrix_fixture(root_kind: str) -> tuple[tuple[Artifact, ...], dict[Ref, Observation]]:
    c_tgt, a_pre = _claim("T"), _claim("A")
    base_arts: dict[str, Artifact] = {
        "def": _defn("root"),
        "axiom": _axiom("root"),
        "claim": _claim("root"),
        "proof_free": _proof("root", assumptions=("A",)),
        "proof_tgt": _proof("root", target="T", assumptions=("A",)),
        "refut": _refut("root", "T", assumptions=("A",)),
    }
    arts: tuple[Artifact, ...] = (
        c_tgt,
        a_pre,
        _proof("pA", target="A"),
        _defn("dRej"),
        _defn("dInc"),
        _defn("b1"),
        _defn("b2"),
        base_arts[root_kind],
    )
    obs = dict(
        [
            _obs("T"),
            _obs("A"),
            _obs("pA"),
            _obs("dRej", Rejected("bad")),
            _obs("dInc", Incomplete("timeout")),
            _obs("b1", Blocked("loop", Ref("b2"))),
            _obs("b2", Blocked("loop", Ref("b1"))),
        ]
    )
    return arts, obs


@pytest.mark.parametrize("root_kind", ["def", "axiom", "claim", "proof_free", "proof_tgt", "refut"])
@pytest.mark.parametrize(
    ("obs_mode", "outcome_factory"),
    [
        ("checked", lambda: _OK),
        ("rejected", lambda: Rejected("err")),
        ("incomplete", lambda: Incomplete("timeout")),
        ("unobserved", lambda: None),
        ("blocked_rejected", lambda: Blocked("neutral_cause", Ref("dRej"))),
        ("blocked_incomplete", lambda: Blocked("rejected_decoy", Ref("dInc"))),
        ("blocked_missing", lambda: Blocked("missing", Ref("not_in_ctx"))),
        ("blocked_cycle", lambda: Blocked("loop", Ref("b1"))),
    ],
)
def test_root_shape_by_observation_state_matrix(
    root_kind: str, obs_mode: str, outcome_factory: Any
) -> None:
    arts, obs = _matrix_fixture(root_kind)
    is_witness = root_kind in {"proof_free", "proof_tgt", "refut"}
    outcome = outcome_factory()
    if outcome is not None:
        prems = (Ref("A"),) if is_witness and outcome is _OK else ()
        obs[Ref("root")] = Observation(Ref("root"), outcome, prems)
    res = assess(_req(arts, "root"), obs, budget=_budget())
    if obs_mode in {"rejected", "blocked_rejected"}:
        assert res == AssessmentResult(AssessmentStatus.FAILED, (), ())
    elif obs_mode == "checked":
        expected = AssessmentStatus.VERIFIED if is_witness else AssessmentStatus.WELL_FORMED
        assert res == AssessmentResult(expected, (), ())
    else:
        assert res == AssessmentResult(AssessmentStatus.UNVERIFIABLE, (), ())


def _witness_pair(witness_kind: str) -> tuple[Artifact, Artifact]:
    if witness_kind == "proof_free":
        return _proof("w", assumptions=("A", "O")), _proof("w", deps=("dep",), assumptions=("O",))
    if witness_kind == "proof_tgt":
        return (
            _proof("w", target="T", assumptions=("A", "O")),
            _proof("w", target="T", deps=("dep",), assumptions=("O",)),
        )
    return (
        _refut("w", "T", assumptions=("A", "O")),
        _refut("w", "T", deps=("dep",), assumptions=("O",)),
    )


@pytest.mark.parametrize("witness_kind", ["proof_free", "proof_tgt", "refut"])
@pytest.mark.parametrize("w_outcome", [Incomplete("timeout"), Blocked("dep", Ref("dep")), None])
def test_uncertain_witness_fails_on_direct_and_inherited_refuted_premise(
    witness_kind: str, w_outcome: LocalOutcome | None
) -> None:
    c_tgt, c_a, c_open = _claim("T"), _claim("A"), _claim("O")
    r_a, dep = _refut("rA", "A"), _proof("dep", assumptions=("A",))
    witnesses = _witness_pair(witness_kind)
    base_obs = dict([_obs("T"), _obs("A"), _obs("O"), _obs("rA")])
    dep_options = (
        Observation(Ref("dep"), _OK, (Ref("A"),)),
        Observation(Ref("dep"), Incomplete("t"), ()),
    )
    for dep_obs, witness in itertools.product(dep_options, witnesses):
        obs = {**base_obs, Ref("dep"): dep_obs}
        if w_outcome is not None:
            obs[Ref("w")] = Observation(Ref("w"), w_outcome, ())
        res = assess(_req((c_tgt, c_a, c_open, r_a, dep, witness), "w"), obs, budget=_budget())
        assert res == AssessmentResult(AssessmentStatus.FAILED, (Ref("O"),), ())


# ---------------------------------------------------------------------------
# 5. Semantic Regressions (Self-Defeat, Conflicts, Cycles, Axioms, M4, M6)
# ---------------------------------------------------------------------------


def test_self_defeat_and_two_node_negative_oscillation() -> None:
    arts1 = (
        _claim("A"),
        _proof("pA", target="A"),
        _refut("rA", "A", assumptions=("A",)),
        _proof("w", assumptions=("A",)),
    )
    obs1 = dict([_obs("A"), _obs("pA"), _obs("rA", _OK, ("A",)), _obs("w", _OK, ("A",))])
    assert assess(_req(arts1, "A"), obs1, budget=_budget()) == AssessmentResult(
        AssessmentStatus.WELL_FORMED, (), ()
    )
    assert assess(_req(arts1, "w"), obs1, budget=_budget()) == AssessmentResult(
        AssessmentStatus.CONDITIONAL, (Ref("A"),), ()
    )
    arts2 = (
        _claim("A"),
        _claim("B"),
        _proof("pA", target="A"),
        _proof("pB", target="B"),
        _refut("rA", "A", assumptions=("B",)),
        _refut("rB", "B", assumptions=("A",)),
    )
    obs2 = dict(
        [
            _obs("A"),
            _obs("B"),
            _obs("pA"),
            _obs("pB"),
            _obs("rA", _OK, ("B",)),
            _obs("rB", _OK, ("A",)),
        ]
    )
    for root in ("A", "B"):
        assert assess(_req(arts2, root), obs2, budget=_budget()) == AssessmentResult(
            AssessmentStatus.WELL_FORMED, (), ()
        )


def test_grounded_conflict_non_explosion_and_conditional_non_conflict() -> None:
    arts = (
        _claim("A"),
        _claim("B"),
        _proof("pA", target="A"),
        _refut("rA", "A"),
        _proof("pB", target="B", assumptions=("A",)),
        _refut("rB", "B", assumptions=("A",)),
    )
    obs = dict(
        [
            _obs("A"),
            _obs("B"),
            _obs("pA"),
            _obs("rA"),
            _obs("pB", _OK, ("A",)),
            _obs("rB", _OK, ("A",)),
        ]
    )
    assert assess(_req(arts, "A"), obs, budget=_budget()) == AssessmentResult(
        AssessmentStatus.FAILED, (), (Ref("A"),)
    )
    assert assess(_req(arts, "B"), obs, budget=_budget()) == AssessmentResult(
        AssessmentStatus.WELL_FORMED, (), (Ref("A"),)
    )
    arts2 = (
        _claim("A"),
        _claim("B"),
        _proof("pB", target="B", assumptions=("A",)),
        _refut("rB", "B"),
    )
    obs2 = dict([_obs("A"), _obs("B"), _obs("pB", _OK, ("A",)), _obs("rB")])
    assert assess(_req(arts2, "B"), obs2, budget=_budget()) == AssessmentResult(
        AssessmentStatus.FAILED, (), ()
    )
    assert assess(_req(arts2, "pB"), obs2, budget=_budget()) == AssessmentResult(
        AssessmentStatus.CONDITIONAL, (Ref("A"),), ()
    )


def test_positive_cycles_and_custom_axiom() -> None:
    a, b = _claim("A"), _claim("B")
    p_ab = _proof("pAB", target="B", assumptions=("A",))
    p_ba = _proof("pBA", target="A", assumptions=("B",))
    obs = dict([_obs("A"), _obs("B"), _obs("pAB", _OK, ("A",)), _obs("pBA", _OK, ("B",))])
    assert assess(_req((a, b, p_ab, p_ba), "A"), obs, budget=_budget()).status is (
        AssessmentStatus.WELL_FORMED
    )
    p_b = _proof("pB", target="B")
    obs_s = {**obs, Ref("pB"): Observation(Ref("pB"), _OK, ())}
    assert assess(_req((a, b, p_ab, p_ba, p_b), "A"), obs_s, budget=_budget()).status is (
        AssessmentStatus.VERIFIED
    )
    ax, p_ax, r_ax = (
        _axiom("Ax"),
        _proof("pAx", target="B", assumptions=("Ax",)),
        _refut("rAx", "Ax"),
    )
    obs_ax = dict([_obs("Ax"), _obs("B"), _obs("pAx", _OK, ("Ax",)), _obs("pB"), _obs("rAx")])
    assert assess(_req((ax, b, p_ax), "B"), obs_ax, budget=_budget()).status is (
        AssessmentStatus.WELL_FORMED
    )
    assert assess(_req((ax, b, p_ax), "pAx"), obs_ax, budget=_budget()) == AssessmentResult(
        AssessmentStatus.CONDITIONAL, (Ref("Ax"),), ()
    )
    assert assess(_req((ax, b, p_ax, r_ax, p_b), "pAx"), obs_ax, budget=_budget()).status is (
        AssessmentStatus.FAILED
    )
    assert assess(_req((ax, b, p_ax, r_ax, p_b), "B"), obs_ax, budget=_budget()).status is (
        AssessmentStatus.VERIFIED
    )


def test_three_node_alternating_challenge() -> None:
    a, b, c = _claim("A"), _claim("B"), _claim("C")
    ch = (
        a,
        b,
        c,
        _proof("pA", target="A"),
        _proof("pB", target="B"),
        _proof("pC", target="C"),
        _refut("rA", "A", assumptions=("B",)),
        _refut("rB", "B", assumptions=("C",)),
    )
    obs_ch = dict(
        [
            _obs("A"),
            _obs("B"),
            _obs("C"),
            _obs("pA"),
            _obs("pB"),
            _obs("pC"),
            _obs("rA", _OK, ("B",)),
            _obs("rB", _OK, ("C",)),
        ]
    )
    assert [assess(_req(ch, x), obs_ch, budget=_budget()).status for x in ("A", "B", "C")] == [
        AssessmentStatus.VERIFIED,
        AssessmentStatus.FAILED,
        AssessmentStatus.VERIFIED,
    ]
    obs_ch[Ref("rC")] = Observation(Ref("rC"), _OK, ())
    flipped = (*ch, _refut("rC", "C"))
    assert [assess(_req(flipped, x), obs_ch, budget=_budget()).status for x in ("A", "B", "C")] == [
        AssessmentStatus.FAILED,
        AssessmentStatus.VERIFIED,
        AssessmentStatus.FAILED,
    ]


def test_relevant_slice_scoping_out_of_context_and_invalid_pending_witness() -> None:
    a, z, ax = _claim("A"), _claim("Z"), _axiom("Ax")
    pz, rz, bad_pending = _proof("pZ", target="Z"), _refut("rZ", "Z"), _proof("badP", target="Ax")
    arts = (a, z, ax, pz, rz, bad_pending)
    obs = dict(
        [
            _obs("A"),
            _obs("Z"),
            _obs("Ax"),
            _obs("pZ"),
            _obs("rZ"),
            _obs("outside_cached", _OK, ("missing_outside_prem",)),
        ]
    )
    assert assess(_req(arts, "A"), obs, budget=_budget()) == AssessmentResult(
        AssessmentStatus.WELL_FORMED, (), ()
    )
    assert assess(_req(arts, "Ax"), obs, budget=_budget()) == AssessmentResult(
        AssessmentStatus.WELL_FORMED, (), ()
    )


def test_rfc_m4_m6_and_factored_pending_imports() -> None:
    a, p1, p2, r1 = (
        _claim("A"),
        _proof("p1", target="A"),
        _proof("p2", target="A"),
        _refut("r1", "A"),
    )
    assert assess(
        _req((a, p1), "A"), dict([_obs("A"), _obs("p1", Incomplete("t"))]), budget=_budget()
    ).status is (AssessmentStatus.UNVERIFIABLE)
    assert assess(
        _req((a, p1), "A"), dict([_obs("A"), _obs("p1", Rejected("b"))]), budget=_budget()
    ).status is (AssessmentStatus.WELL_FORMED)
    assert (
        assess(
            _req((a, p1, p2), "A"),
            dict([_obs("A"), _obs("p1", Incomplete("t")), _obs("p2")]),
            budget=_budget(),
        ).status
        is AssessmentStatus.VERIFIED
    )
    assert assess(
        _req((a, p1, r1), "A"), dict([_obs("A"), _obs("p1"), _obs("r1")]), budget=_budget()
    ) == (AssessmentResult(AssessmentStatus.FAILED, (), (Ref("A"),)))
    assert assess(
        _req((a, p1, r1), "A"),
        dict([_obs("A"), _obs("p1", Incomplete("t")), _obs("r1")]),
        budget=_budget(),
    ) == AssessmentResult(AssessmentStatus.FAILED, (), ())
    c1, c2 = _proof("c1", target="A", deps=("c2",)), _proof("c2", deps=("c1",))
    assert assess(_req((a, c1, c2), "A"), dict([_obs("A")]), budget=_budget()).status is (
        AssessmentStatus.WELL_FORMED
    )


# ---------------------------------------------------------------------------
# 6. Named Derivation Regressions (check_derivation)
# ---------------------------------------------------------------------------


def test_derivation_incomplete_consumer_direct_and_inherited_defeat() -> None:
    a, c = _claim("A"), _claim("C")
    r_a, dep = _refut("rA", "A"), _proof("dep", assumptions=("A",))
    p_dir = _proof("P", target="C", assumptions=("A",))
    p_inh = _proof("P", target="C", deps=("dep",))
    obs = dict(
        [_obs("A"), _obs("C"), _obs("rA"), _obs("dep", _OK, ("A",)), _obs("P", Incomplete("t"))]
    )
    for w in (p_dir, p_inh):
        res = check_derivation(
            _req((a, c, r_a, dep, w), "C"), Derivation(Ref("P")), obs, budget=_budget()
        )
        assert res == DerivationResult(DerivationStatus.FAILED, (), (Ref("A"),))


def test_derivation_extraneous_discharge_finalized_vs_unfinalized() -> None:
    a, b, c = _claim("A"), _claim("B"), _claim("C")
    p_a, dep = _proof("pA", target="A"), _proof("dep")
    q_no_dep = _proof("Q", target="C", assumptions=("B",))
    q_with_dep = _proof("Q", target="C", assumptions=("B",), deps=("dep",))
    extra = Derivation(Ref("Q"), (Discharge(Ref("Q"), Ref("A"), Ref("pA")),))

    obs_chk = dict([_obs("A"), _obs("B"), _obs("C"), _obs("pA"), _obs("Q", _OK, ("B",))])
    assert (
        check_derivation(
            _req((a, b, c, p_a, q_no_dep), "C"), extra, obs_chk, budget=_budget()
        ).status
        is DerivationStatus.FAILED
    )
    obs_fin = dict([_obs("A"), _obs("B"), _obs("C"), _obs("pA"), _obs("Q", Incomplete("t"))])
    assert (
        check_derivation(
            _req((a, b, c, p_a, q_no_dep), "C"), extra, obs_fin, budget=_budget()
        ).status
        is DerivationStatus.FAILED
    )
    obs_unfin = {**obs_fin, Ref("dep"): Observation(Ref("dep"), Incomplete("t"), ())}
    assert (
        check_derivation(
            _req((a, b, c, p_a, dep, q_with_dep), "C"), extra, obs_unfin, budget=_budget()
        ).status
        is DerivationStatus.INCOMPLETE
    )


def test_derivation_conflicted_root_refutation_vs_proof_and_rejected() -> None:
    a, c = _claim("A"), _claim("C")
    p_c, r_c = _proof("pC", target="C"), _refut("rC", "C")
    obs = dict([_obs("C"), _obs("pC"), _obs("rC")])
    assert check_derivation(
        _req((c, p_c, r_c), "C"), Derivation(Ref("rC")), obs, budget=_budget()
    ) == DerivationResult(DerivationStatus.CLOSED, (), ())
    assert check_derivation(
        _req((c, p_c, r_c), "C"), Derivation(Ref("pC")), obs, budget=_budget()
    ) == DerivationResult(DerivationStatus.FAILED, (), ())
    p_a = _proof("pA", target="C", assumptions=("A",))
    obs_rej = dict([_obs("A", Rejected("bad")), _obs("C"), _obs("pA", Blocked("rej", Ref("A")))])
    assert check_derivation(
        _req((a, c, p_a), "C"), Derivation(Ref("pA")), obs_rej, budget=_budget()
    ) == DerivationResult(DerivationStatus.FAILED, (), ())


def test_derivation_role_bindings_and_disconnected_discharge() -> None:
    d, ax, c = _defn("D"), _axiom("Ax"), _claim("C")
    p_c, r_ax, p_ax = _proof("pC", target="C"), _refut("rAx", "Ax"), _proof("pAx", target="Ax")
    obs_misc = dict([_obs("D"), _obs("Ax"), _obs("rAx"), _obs("C"), _obs("pC")])
    assert (
        check_derivation(
            _req((d, c, p_c), "D"), Derivation(Ref("pC")), obs_misc, budget=_budget()
        ).status
        is DerivationStatus.FAILED
    )
    assert (
        check_derivation(
            _req((ax, p_ax), "Ax"), Derivation(Ref("pAx")), obs_misc, budget=_budget()
        ).status
        is DerivationStatus.FAILED
    )
    assert (
        check_derivation(
            _req((ax, r_ax), "Ax"), Derivation(Ref("rAx")), obs_misc, budget=_budget()
        ).status
        is DerivationStatus.CLOSED
    )
    disc = Derivation(Ref("pC"), (Discharge(Ref("rAx"), Ref("C"), Ref("pC")),))
    assert (
        check_derivation(_req((ax, c, p_c, r_ax), "C"), disc, obs_misc, budget=_budget()).status
        is DerivationStatus.FAILED
    )


def _add_diamond_layer(
    lvl: int,
    depth: int,
    arts: list[Artifact],
    obs: dict[Ref, Observation],
    discharges: list[Discharge],
) -> None:
    cl_l, cl_r = _claim(f"L{lvl}"), _claim(f"R{lvl}")
    prems = ("BASE",) if lvl == depth - 1 else (f"L{lvl + 1}", f"R{lvl + 1}")
    pl = _proof(f"pL{lvl}", target=f"L{lvl}", assumptions=prems)
    pr = _proof(f"pR{lvl}", target=f"R{lvl}", assumptions=prems)
    arts.extend((cl_l, cl_r, pl, pr))
    obs[cl_l.ref] = Observation(cl_l.ref, _OK, ())
    obs[cl_r.ref] = Observation(cl_r.ref, _OK, ())
    obs[pl.ref] = Observation(pl.ref, _OK, pl.assumptions)
    obs[pr.ref] = Observation(pr.ref, _OK, pr.assumptions)
    targets = (
        ((Ref("BASE"), Ref("pBASE")),)
        if lvl == depth - 1
        else (
            (Ref(f"L{lvl + 1}"), Ref(f"pL{lvl + 1}")),
            (Ref(f"R{lvl + 1}"), Ref(f"pR{lvl + 1}")),
        )
    )
    for p, (prem, wit) in itertools.product((pl, pr), targets):
        discharges.append(Discharge(p.ref, prem, wit))


def test_derivation_depth_48_shared_diamond_linear_budget() -> None:
    depth = 48
    top, p_top = _claim("TOP"), _proof("pTOP", target="TOP", assumptions=("L0", "R0"))
    base, p_base = _claim("BASE"), _proof("pBASE", target="BASE")
    arts: list[Artifact] = [top, p_top, base, p_base]
    obs: dict[Ref, Observation] = dict(
        [_obs("TOP"), _obs("pTOP", _OK, ("L0", "R0")), _obs("BASE"), _obs("pBASE")]
    )
    discharges: list[Discharge] = [
        Discharge(p_top.ref, Ref("L0"), Ref("pL0")),
        Discharge(p_top.ref, Ref("R0"), Ref("pR0")),
    ]
    for lvl in range(depth):
        _add_diamond_layer(lvl, depth, arts, obs, discharges)
    tight = _budget(work=25_000, transient_bytes=2_000_000)
    res = check_derivation(
        _req(tuple(arts), "TOP"),
        Derivation(p_top.ref, tuple(discharges)),
        obs,
        budget=tight,
    )
    assert res == DerivationResult(DerivationStatus.CLOSED, (), ())


def test_derivation_support_cycle_and_h_minus_l() -> None:
    a, b, c = _claim("A"), _claim("B"), _claim("C")
    p_ab = _proof("pAB", target="B", assumptions=("A",))
    p_ba = _proof("pBA", target="A", assumptions=("B",))
    p_ac = _proof("pAC", target="C", assumptions=("A",))
    obs_cyc = dict(
        [
            _obs("A"),
            _obs("B"),
            _obs("C"),
            _obs("pAB", _OK, ("A",)),
            _obs("pBA", _OK, ("B",)),
            _obs("pAC", _OK, ("A",)),
        ]
    )
    d_cyc = Derivation(
        Ref("pAC"),
        (Discharge(Ref("pAC"), Ref("A"), Ref("pBA")), Discharge(Ref("pBA"), Ref("B"), Ref("pAB"))),
    )
    assert check_derivation(
        _req((a, b, c, p_ab, p_ba, p_ac), "C"), d_cyc, obs_cyc, budget=_budget()
    ) == (DerivationResult(DerivationStatus.CONDITIONAL, (Ref("A"),), ()))
    p_a, r_a = _proof("pA", target="A"), _refut("rA", "A", assumptions=("B",))
    obs_hl = dict(
        [
            _obs("A"),
            _obs("B"),
            _obs("C"),
            _obs("pA"),
            _obs("pAB", _OK, ("A",)),
            _obs("rA", _OK, ("B",)),
            _obs("pAC", _OK, ("A",)),
        ]
    )
    d_hl = Derivation(Ref("pAC"), (Discharge(Ref("pAC"), Ref("A"), Ref("pA")),))
    assert check_derivation(
        _req((a, b, c, p_a, p_ab, r_a, p_ac), "C"), d_hl, obs_hl, budget=_budget()
    ) == DerivationResult(DerivationStatus.CONDITIONAL, (Ref("A"),), ())


def test_derivation_pending_challenges_and_obstruction() -> None:
    a, c, x = _claim("A"), _claim("C"), _claim("X")
    p_a, p_ac = _proof("pA", target="A"), _proof("pAC", target="C", assumptions=("A",))
    d_hl = Derivation(Ref("pAC"), (Discharge(Ref("pAC"), Ref("A"), Ref("pA")),))
    r_pend = _refut("rPend", "A")
    obs_pend = dict(
        [_obs("A"), _obs("C"), _obs("pA"), _obs("pAC", _OK, ("A",)), _obs("rPend", Incomplete("t"))]
    )
    assert check_derivation(
        _req((a, c, p_a, p_ac, r_pend), "C"), d_hl, obs_pend, budget=_budget()
    ) == DerivationResult(DerivationStatus.INCOMPLETE, (), ())
    p_x, r_x, r_xa = (
        _proof("pX", target="X"),
        _refut("rX", "X", assumptions=("X",)),
        _refut("rXA", "A", assumptions=("X",)),
    )
    obs_obs = dict(
        [
            _obs("X"),
            _obs("pX"),
            _obs("rX", _OK, ("X",)),
            _obs("A"),
            _obs("C"),
            _obs("pA"),
            _obs("pAC", _OK, ("A",)),
            _obs("rXA", Incomplete("t")),
        ]
    )
    assert check_derivation(
        _req((x, p_x, r_x, a, c, p_a, p_ac, r_xa), "C"), d_hl, obs_obs, budget=_budget()
    ) == DerivationResult(DerivationStatus.INCOMPLETE, (), ())


def test_derivation_malformed_envelopes_raise_value_error() -> None:
    a, b, c = _claim("A"), _claim("B"), _claim("C")
    p_ab = _proof("pAB", target="B", assumptions=("A",))
    p_ba = _proof("pBA", target="A", assumptions=("B",))
    p_ac = _proof("pAC", target="C", assumptions=("A",))
    base_req = _req((a, b, c, p_ab, p_ba, p_ac), "C")
    obs_cyc = dict(
        [
            _obs("A"),
            _obs("B"),
            _obs("C"),
            _obs("pAB", _OK, ("A",)),
            _obs("pBA", _OK, ("B",)),
            _obs("pAC", _OK, ("A",)),
        ]
    )
    malformed = [
        Derivation(Ref("missing")),
        Derivation(Ref("pAC"), (Discharge(Ref("pAC"), Ref("missing"), Ref("pBA")),)),
        Derivation(
            Ref("pAC"),
            (
                Discharge(Ref("pAC"), Ref("A"), Ref("pBA")),
                Discharge(Ref("pAC"), Ref("A"), Ref("pAB")),
            ),
        ),
        Derivation(Ref("pAC"), (Discharge(Ref("pAC"), Ref("A"), Ref("pAC")),)),
        Derivation(
            Ref("pAC"),
            (
                Discharge(Ref("pAB"), Ref("A"), Ref("pBA")),
                Discharge(Ref("pBA"), Ref("B"), Ref("pAB")),
            ),
        ),
    ]
    for bad in malformed:
        with pytest.raises(ValueError):
            check_derivation(base_req, bad, obs_cyc, budget=_budget())


# ---------------------------------------------------------------------------
# 7. Permutation Invariance, Budget Cut-Point Sweeps & Hostile Inputs
# ---------------------------------------------------------------------------


def test_permutation_invariance_assess_and_derivation() -> None:
    arts = [*_rfc_section2_artifacts().values(), _proof("pPend", target="C", assumptions=("A",))]
    obs_items = [*_rfc_section2_obs().items(), _obs("pPend", Incomplete("t"))]
    deriv = Derivation(Ref("Q"), (Discharge(Ref("Q"), Ref("B"), Ref("S")),))
    base_req = _req(tuple(arts), "C")
    base_obs = dict(obs_items)
    expected_a = assess(base_req, base_obs, budget=_budget())
    expected_d = check_derivation(base_req, deriv, base_obs, budget=_budget())
    rng = random.Random(42)
    for _ in range(24):
        rng.shuffle(arts)
        rng.shuffle(obs_items)
        req, obs = _req(tuple(arts), "C"), dict(obs_items)
        assert assess(req, obs, budget=_budget()) == expected_a
        assert check_derivation(req, deriv, obs, budget=_budget()) == expected_d


def _try_work_limit(req: VerificationRequest, obs: dict[Ref, Observation], limit: int) -> bool:
    b = _budget(work=limit)
    try:
        assess(req, obs, budget=b)
    except BudgetExceeded as err:
        assert (err.scope, err.cause) == ("operation", "work")
        with b.reserve(32_000_000):
            pass
        return False
    return True


def _find_min_work(req: VerificationRequest, obs: dict[Ref, Observation]) -> int:
    lo, hi = 1, 5000
    while lo < hi:
        mid = (lo + hi) // 2
        if _try_work_limit(req, obs, mid):
            hi = mid
        else:
            lo = mid + 1
    return lo


def test_budget_work_cut_point_sweep_and_no_refund() -> None:
    req = _req(tuple(_rfc_section2_artifacts().values()), "C")
    obs = _rfc_section2_obs()
    min_work = _find_min_work(req, obs)
    assert min_work > 1
    for cut in (1, max(1, min_work // 2), min_work - 1):
        b = _budget(work=cut)
        with pytest.raises(BudgetExceeded) as exc:
            assess(req, obs, budget=b)
        assert (exc.value.scope, exc.value.cause) == ("operation", "work")
        with b.reserve(32_000_000):
            pass
    b_nr = _budget(work=min_work - 1)
    with pytest.raises(BudgetExceeded):
        assess(req, obs, budget=b_nr)
    with pytest.raises(BudgetExceeded):
        b_nr.charge(min_work - 1)


def test_budget_memory_deadline_and_nested_scopes() -> None:
    req = _req(tuple(_rfc_section2_artifacts().values()), "C")
    obs = _rfc_section2_obs()
    b_mem = _budget(work=100_000, transient_bytes=128)
    with pytest.raises(BudgetExceeded) as exc_mem:
        assess(req, obs, budget=b_mem)
    assert (exc_mem.value.scope, exc_mem.value.cause) == ("operation", "transient_bytes")
    with b_mem.reserve(128):
        pass
    clock = _FakeClock(100.0)
    outer = Budget(Limits(work=100_000, transient_bytes=1_000_000, seconds=1.0), _clock=clock)
    inner = outer.restrict(Limits(work=50_000, transient_bytes=500_000, seconds=5.0), scope="call")
    clock.advance(2.0)
    with pytest.raises(BudgetExceeded) as exc_dl:
        assess(req, obs, budget=inner)
    assert (exc_dl.value.scope, exc_dl.value.cause) == ("operation", "deadline")


def test_budget_enforced_on_large_observation_premises() -> None:
    c, p = _claim("A"), _proof("P", target="A")
    req = _req((c, p), "A")
    many_premises = tuple(Ref(f"prem_{i}") for i in range(2_000))
    out_of_ctx_obs = {
        Ref("A"): Observation(Ref("A"), _OK, ()),
        Ref("EXT"): Observation(Ref("EXT"), _OK, many_premises),
    }
    in_ctx_obs = {
        Ref("A"): Observation(Ref("A"), _OK, ()),
        Ref("P"): Observation(Ref("P"), Incomplete("timeout"), many_premises),
    }
    for obs in (out_of_ctx_obs, in_ctx_obs):
        b_work = _budget(work=100, transient_bytes=32_000_000)
        with pytest.raises(BudgetExceeded) as exc_work:
            assess(req, obs, budget=b_work)
        assert (exc_work.value.scope, exc_work.value.cause) == ("operation", "work")
        with b_work.reserve(32_000_000):
            pass
        b_mem = _budget(work=1_000_000, transient_bytes=16_384)
        with pytest.raises(BudgetExceeded) as exc_mem:
            assess(req, obs, budget=b_mem)
        assert (exc_mem.value.scope, exc_mem.value.cause) == ("operation", "transient_bytes")
        with b_mem.reserve(16_384):
            pass
    # Hostile element at index 0 of obs.premises still raises TypeError cleanly on tight work.
    hostile_obs = {Ref("P"): Observation(Ref("P"), Incomplete("t"), (Ref(_HostileStr("x")),))}
    with pytest.raises(TypeError):
        assess(req, hostile_obs, budget=_budget(work=2))


def test_hostile_request_and_budget_inputs() -> None:
    hs, hb = _HostileStr("A"), _HostileBytes(b"ok")
    valid_c = _claim("A")
    valid_req, valid_obs = _req((valid_c,), "A"), dict([_obs("A")])
    sub_c = _SubClaim(ref=Ref("A"), toolchain=_PIN, entrypoint="M", sources=_SRC, declaration="A")
    hostile_c = Claim(ref=Ref(hs), toolchain=_PIN, entrypoint="M", sources=_SRC, declaration="A")
    hostile_b = Claim(
        ref=Ref("A"), toolchain=_PIN, entrypoint="M", sources=(Source("M", hb),), declaration="A"
    )
    bad_requests: list[Any] = [
        None,
        object.__new__(VerificationRequest),
        VerificationRequest(context=object.__new__(VerificationContext), root=Ref("A")),
        VerificationRequest(context=VerificationContext(_SubTuple((valid_c,))), root=Ref("A")),
        VerificationRequest(context=VerificationContext((valid_c,)), root=Ref(hs)),
        _req((sub_c,), "A"),
        _req((object.__new__(Claim),), "A"),
        _req((hostile_c,), "A"),
        _req((hostile_b,), "A"),
    ]
    for bad in bad_requests:
        with pytest.raises(TypeError):
            assess(bad, valid_obs, budget=_budget())
    bad_budgets: list[Any] = [
        None,
        object.__new__(Budget),
        _SubBudget(Limits(work=10, transient_bytes=1024, seconds=1.0)),
    ]
    for bad_b in bad_budgets:
        with pytest.raises(TypeError):
            assess(valid_req, valid_obs, budget=bad_b)


def test_hostile_observations_derivation_and_mutating_mapping() -> None:
    hs, hb = _HostileStr("A"), _HostileBytes(b"ok")
    valid_c, valid_p = _claim("A"), _proof("P", target="A")
    valid_req, valid_obs = _req((valid_c, valid_p), "A"), dict([_obs("A"), _obs("P")])
    bad_obs_cases: list[Any] = [
        None,
        _SingleReadMapping([(Ref(hs), Observation(Ref("A"), _OK, ()))]),
        {Ref("A"): object.__new__(Observation)},
        {Ref("A"): Observation(Ref("A"), Checked(hb, b"t"), ())},
        {Ref("A"): Observation(Ref("A"), Checked(b"i", hb), ())},
        {Ref("A"): Observation(Ref("A"), Rejected(hs), ())},
        {Ref("A"): Observation(Ref("A"), Blocked("c", Ref(hs)), ())},
    ]
    for bad_o in bad_obs_cases:
        with pytest.raises(TypeError):
            assess(valid_req, bad_o, budget=_budget())
    bad_derivs: list[Any] = [
        None,
        object.__new__(Derivation),
        Derivation(Ref(hs)),
        Derivation(Ref("P"), (object.__new__(Discharge),)),
        Derivation(Ref("P"), (Discharge(Ref(hs), Ref("A"), Ref("P")),)),
    ]
    for bad_d in bad_derivs:
        with pytest.raises(TypeError):
            check_derivation(valid_req, bad_d, valid_obs, budget=_budget())
    mm = _SingleReadMapping(list(valid_obs.items()))
    assert assess(valid_req, mm, budget=_budget()).status is AssessmentStatus.VERIFIED
    assert mm.items_calls == 1
    mm2 = _SingleReadMapping(list(valid_obs.items()))
    assert check_derivation(valid_req, Derivation(Ref("P")), mm2, budget=_budget()).status is (
        DerivationStatus.CLOSED
    )
    assert mm2.items_calls == 1


def test_value_error_validation_contracts() -> None:
    a, b, ax, d = _claim("A"), _claim("B"), _axiom("Ax"), _defn("D")
    p_ab, p_dep = _proof("pAB", target="B", assumptions=("A",)), _proof("pDep", deps=("pAB",))
    obs_dep_miss = dict([_obs("A"), _obs("B"), _obs("pAB", _OK, ("A",)), _obs("pDep", _OK, ())])
    bad_cases: list[tuple[VerificationRequest, dict[Ref, Observation]]] = [
        (_req((a, _claim("A")), "A"), {}),
        (_req((a,), "missing"), {}),
        (_req((a,), "A"), {Ref("A"): Observation(Ref("B"), _OK, ())}),
        (
            _req((a, p_ab), "A"),
            {Ref("pAB"): Observation(Ref("pAB"), Incomplete("t"), (Ref("A"), Ref("A")))},
        ),
        (_req((d,), "D"), {Ref("D"): Observation(Ref("D"), _OK, (Ref("A"),))}),
        (_req((a,), "A"), {Ref("A"): Observation(Ref("A"), Checked(b"", b"t"), ())}),
        (_req((a,), "A"), {Ref("A"): Observation(Ref("A"), Checked(b"i", b""), ())}),
        (_req((a, b, p_ab), "B"), dict([_obs("B"), _obs("pAB", _OK, ("A",))])),
        (_req((a, b, p_ab), "B"), dict([_obs("A"), _obs("B"), _obs("pAB", _OK, ())])),
        (_req((a, b, p_ab, p_dep), "pDep"), obs_dep_miss),
        (_req((ax, _proof("pAx", target="Ax")), "Ax"), dict([_obs("Ax"), _obs("pAx")])),
        (_req((d, _refut("rD", "D")), "D"), dict([_obs("D"), _obs("rD")])),
        (
            _req((_defn("d1", deps=("d2",)), _defn("d2", deps=("d1",))), "d1"),
            dict([_obs("d1"), _obs("d2")]),
        ),
    ]
    for req, obs in bad_cases:
        with pytest.raises(ValueError):
            assess(req, obs, budget=_budget())
