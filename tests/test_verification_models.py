"""Unit tests for standalone verification value models."""

import ast
import subprocess
import sys
from collections.abc import Callable
from dataclasses import FrozenInstanceError, fields, is_dataclass
from pathlib import Path
from types import UnionType
from typing import Literal, TypeAliasType, get_args, get_origin

import pytest

from discovery_net.verification import models
from discovery_net.verification.models import (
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
    Mode,
    Observation,
    Proof,
    Ref,
    Refutation,
    Rejected,
    Source,
    VerificationContext,
    VerificationRequest,
)

EXPECTED_EXPORTS = [
    "Artifact",
    "Axiom",
    "Blocked",
    "Checked",
    "Claim",
    "Definition",
    "Derivation",
    "Discharge",
    "Incomplete",
    "LocalOutcome",
    "Mode",
    "Observation",
    "Proof",
    "Ref",
    "Refutation",
    "Rejected",
    "Source",
    "VerificationContext",
    "VerificationRequest",
]

ROLE_CLASSES: tuple[type[object], ...] = (Definition, Claim, Axiom, Proof, Refutation)

DATACLASS_FIELDS: list[tuple[type[object], tuple[str, ...]]] = [
    (Source, ("path", "content")),
    (Definition, ("ref", "toolchain", "entrypoint", "sources", "dependencies")),
    (Claim, ("ref", "toolchain", "entrypoint", "sources", "declaration", "dependencies")),
    (Axiom, ("ref", "toolchain", "entrypoint", "sources", "declaration", "dependencies")),
    (
        Proof,
        (
            "ref",
            "toolchain",
            "entrypoint",
            "sources",
            "declaration",
            "dependencies",
            "assumptions",
            "target",
        ),
    ),
    (
        Refutation,
        (
            "ref",
            "toolchain",
            "entrypoint",
            "sources",
            "declaration",
            "target",
            "dependencies",
            "assumptions",
        ),
    ),
    (VerificationContext, ("artifacts",)),
    (VerificationRequest, ("context", "root")),
    (Discharge, ("consumer", "premise", "witness")),
    (Derivation, ("root_witness", "discharges")),
    (Checked, ("instance", "checked_type")),
    (Rejected, ("cause",)),
    (Blocked, ("cause", "blocker")),
    (Incomplete, ("cause",)),
    (Observation, ("ref", "result", "premises")),
]

_TOOLCHAIN = "leanprover/lean4:v4.14.0"

_ISOLATED_IMPORT_SCRIPT = """\
import importlib.util
import sys

before = set(sys.modules)
spec = importlib.util.spec_from_file_location("models", sys.argv[1])
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
sys.modules["models"] = mod
spec.loader.exec_module(mod)

_ = (mod.Artifact.__value__, mod.LocalOutcome.__value__, mod.Mode.__value__)
src = mod.Source("Main.lean", b"def x := 1\\n")
tc = "leanprover/lean4:v4.14.0"
defn = mod.Definition(ref=mod.Ref("d"), toolchain=tc, entrypoint="Main.lean", sources=(src,))
claim = mod.Claim(
    ref=mod.Ref("c"), toolchain=tc, entrypoint="Main.lean", sources=(src,), declaration="C"
)
axiom = mod.Axiom(
    ref=mod.Ref("a"), toolchain=tc, entrypoint="Main.lean", sources=(src,), declaration="A"
)
proof = mod.Proof(
    ref=mod.Ref("p"), toolchain=tc, entrypoint="Main.lean", sources=(src,), declaration="P"
)
refut = mod.Refutation(
    ref=mod.Ref("r"),
    toolchain=tc,
    entrypoint="Main.lean",
    sources=(src,),
    declaration="R",
    target=claim.ref,
)
ctx = mod.VerificationContext((defn, claim, axiom, proof, refut))
req = mod.VerificationRequest(context=ctx, root=claim.ref)
dis = mod.Discharge(proof.ref, axiom.ref, proof.ref)
der = mod.Derivation(proof.ref, (dis,))
obs = (
    mod.Observation(claim.ref, mod.Checked(b"i", b"t"), ()),
    mod.Observation(claim.ref, mod.Rejected("bad"), ()),
    mod.Observation(claim.ref, mod.Blocked("missing", defn.ref), (defn.ref,)),
    mod.Observation(claim.ref, mod.Incomplete("timeout"), ()),
)
assert req.root == obs[0].ref and der.root_witness == proof.ref

added_roots = {name.split(".")[0] for name in set(sys.modules) - before}
assert added_roots <= (sys.stdlib_module_names | {"models"}), added_roots
loaded_roots = {name.split(".")[0] for name in sys.modules}
forbidden = {
    "discovery_net",
    "cryptography",
    "pydantic",
    "grpc",
    "strawberry",
    "multiformats",
    "tomlkit",
}
assert loaded_roots.isdisjoint(forbidden), loaded_roots & forbidden
"""


class _HostileStr(str):
    def __hash__(self) -> int:
        raise AssertionError("construction must not hash values")

    def __len__(self) -> int:
        raise AssertionError("construction must not inspect lengths")

    def __eq__(self, _other: object) -> bool:
        raise AssertionError("construction must not compare values")


class _HostileBytes(bytes):
    def __hash__(self) -> int:
        raise AssertionError("construction must not hash bytes")

    def __len__(self) -> int:
        raise AssertionError("construction must not inspect byte lengths")

    def __eq__(self, _other: object) -> bool:
        raise AssertionError("construction must not compare bytes")


def _sample_source(path: str = "Main.lean") -> Source:
    return Source(path=path, content=b"theorem t : True := trivial\n")


def _sample_definition(ref: str = "def-1") -> Definition:
    return Definition(
        ref=Ref(ref), toolchain=_TOOLCHAIN, entrypoint="Main.lean", sources=(_sample_source(),)
    )


def _sample_claim(ref: str = "claim-1") -> Claim:
    return Claim(
        ref=Ref(ref),
        toolchain=_TOOLCHAIN,
        entrypoint="Main.lean",
        sources=(_sample_source(),),
        declaration="My.claim",
    )


def _sample_axiom(ref: str = "ax-1") -> Axiom:
    return Axiom(
        ref=Ref(ref),
        toolchain=_TOOLCHAIN,
        entrypoint="Main.lean",
        sources=(_sample_source(),),
        declaration="My.axiom",
    )


def _sample_proof(ref: str = "proof-1", target: Ref | None = None) -> Proof:
    return Proof(
        ref=Ref(ref),
        toolchain=_TOOLCHAIN,
        entrypoint="Main.lean",
        sources=(_sample_source(),),
        declaration="My.proof",
        target=target,
    )


def _sample_refutation(ref: str = "refut-1", target: str = "claim-1") -> Refutation:
    return Refutation(
        ref=Ref(ref),
        toolchain=_TOOLCHAIN,
        entrypoint="Main.lean",
        sources=(_sample_source(),),
        declaration="My.refutation",
        target=Ref(target),
    )


def _contains_none_type(annotation: object) -> bool:
    if annotation is type(None):
        return True
    if isinstance(annotation, TypeAliasType):
        return _contains_none_type(annotation.__value__)
    return any(_contains_none_type(arg) for arg in get_args(annotation))


def _rich_witnesses(defn_ref: Ref, axiom_ref: Ref, claim_ref: Ref) -> tuple[Proof, Refutation]:
    sources = (_sample_source(), _sample_source("Helper.lean"))
    proof = Proof(
        ref=Ref("proof-1"),
        toolchain=_TOOLCHAIN,
        entrypoint="Main.lean",
        sources=sources,
        declaration="My.proof",
        dependencies=(defn_ref,),
        assumptions=(axiom_ref,),
        target=claim_ref,
    )
    refut = Refutation(
        ref=Ref("refut-1"),
        toolchain=_TOOLCHAIN,
        entrypoint="Main.lean",
        sources=(_sample_source(),),
        declaration="My.refutation",
        target=claim_ref,
        dependencies=(defn_ref,),
        assumptions=(axiom_ref,),
    )
    return proof, refut


def _hashable_records() -> list[object]:
    defn, claim, axiom = _sample_definition(), _sample_claim(), _sample_axiom()
    proof, refut = _rich_witnesses(defn.ref, axiom.ref, claim.ref)
    context = VerificationContext((defn, claim, axiom, proof, refut))
    discharge = Discharge(proof.ref, axiom.ref, Ref("w"))
    return [
        _sample_source(),
        defn,
        claim,
        axiom,
        proof,
        refut,
        context,
        VerificationRequest(context=context, root=claim.ref),
        discharge,
        Derivation(proof.ref, (discharge,)),
        Checked(b"i", b"t"),
        Rejected("bad"),
        Blocked("missing", defn.ref),
        Incomplete("timeout"),
        Observation(claim.ref, Checked(b"i", b"t"), (axiom.ref,)),
        Observation(claim.ref, Rejected("bad"), ()),
        Observation(claim.ref, Blocked("missing", defn.ref), (defn.ref,)),
        Observation(claim.ref, Incomplete("timeout"), (axiom.ref, defn.ref)),
    ]


def _sample_instances() -> list[tuple[object, str]]:
    defn = _sample_definition()
    claim = _sample_claim()
    axiom = _sample_axiom()
    proof = _sample_proof()
    refut = _sample_refutation()
    context = VerificationContext((claim,))
    discharge = Discharge(proof.ref, claim.ref, Ref("w"))
    return [
        (_sample_source(), "path"),
        (defn, "toolchain"),
        (claim, "declaration"),
        (axiom, "declaration"),
        (proof, "target"),
        (refut, "target"),
        (context, "artifacts"),
        (VerificationRequest(context=context, root=claim.ref), "root"),
        (discharge, "witness"),
        (Derivation(proof.ref, (discharge,)), "discharges"),
        (Checked(b"inst", b"type"), "instance"),
        (Rejected("bad-type"), "cause"),
        (Blocked("missing-dep", Ref("dep")), "blocker"),
        (Incomplete("timeout"), "cause"),
        (Observation(claim.ref, Checked(b"inst", b"type"), (axiom.ref,)), "premises"),
    ]


def test_module_public_exports_and_boundaries() -> None:
    assert models.__all__ == EXPECTED_EXPORTS
    assert models.__all__ == sorted(models.__all__)

    stdlib_imports = {"dataclass", "Literal", "NewType", "Self"}
    public_names = {
        name for name in vars(models) if not name.startswith("__") and name not in stdlib_imports
    }
    assert public_names == set(EXPECTED_EXPORTS)

    defined_here = {
        name
        for name, value in vars(models).items()
        if not name.startswith("__") and getattr(value, "__module__", None) == models.__name__
    }
    assert defined_here == set(EXPECTED_EXPORTS)

    for excluded in (
        "Kind",
        "AssessmentResult",
        "DerivationResult",
        "author",
        "signature",
        "timestamp",
    ):
        assert not hasattr(models, excluded)


@pytest.mark.parametrize(("cls", "expected_fields"), DATACLASS_FIELDS)
def test_dataclass_field_layouts_and_flat_inheritance(
    cls: type[object], expected_fields: tuple[str, ...]
) -> None:
    assert is_dataclass(cls)
    assert cls.__bases__ == (object,)
    assert tuple(f.name for f in fields(cls)) == expected_fields


def test_forbidden_role_outcome_and_ledger_fields_absent() -> None:
    ledger_fields = {
        "author",
        "authors",
        "signature",
        "signatures",
        "timestamp",
        "created_at",
        "digest",
        "required",
    }
    for role_cls in ROLE_CLASSES:
        assert is_dataclass(role_cls)
        assert not hasattr(role_cls, "required")
        assert {f.name for f in fields(role_cls)}.isdisjoint(ledger_fields)

    assert {f.name for f in fields(Definition)}.isdisjoint({"declaration", "assumptions", "target"})
    assert {f.name for f in fields(Claim)}.isdisjoint({"assumptions", "target"})
    assert {f.name for f in fields(Axiom)}.isdisjoint({"assumptions", "target"})
    assert "blocker" not in {f.name for f in fields(Incomplete)}


def test_proof_target_is_the_only_nullable_field() -> None:
    nullable_fields: list[tuple[str, str]] = []
    for cls, _ in DATACLASS_FIELDS:
        assert is_dataclass(cls)
        nullable_fields.extend(
            (cls.__name__, field.name) for field in fields(cls) if _contains_none_type(field.type)
        )
    assert nullable_fields == [("Proof", "target")]


def test_definition_claim_and_axiom_fields_and_defaults() -> None:
    src = _sample_source()
    defn = _sample_definition()
    assert (defn.ref, defn.toolchain, defn.entrypoint, defn.sources, defn.dependencies) == (
        Ref("def-1"),
        _TOOLCHAIN,
        "Main.lean",
        (src,),
        (),
    )
    claim = Claim(
        ref=Ref("c-1"),
        toolchain=_TOOLCHAIN,
        entrypoint="Main.lean",
        sources=(src,),
        declaration="My.claim",
        dependencies=(defn.ref,),
    )
    axiom = Axiom(
        ref=Ref("c-1"),
        toolchain=_TOOLCHAIN,
        entrypoint="Main.lean",
        sources=(src,),
        declaration="My.claim",
        dependencies=(defn.ref,),
    )
    expected_core = (Ref("c-1"), _TOOLCHAIN, "Main.lean", (src,))
    assert (claim.ref, claim.toolchain, claim.entrypoint, claim.sources) == expected_core
    assert (axiom.ref, axiom.toolchain, axiom.entrypoint, axiom.sources) == expected_core
    assert (claim.declaration, claim.dependencies) == ("My.claim", (defn.ref,))
    assert (axiom.declaration, axiom.dependencies) == ("My.claim", (defn.ref,))
    assert _sample_claim().dependencies == () and _sample_axiom().dependencies == ()
    claim_art: Artifact = claim
    axiom_art: Artifact = axiom
    assert claim_art != axiom_art


def test_proof_fields_defaults_and_equality() -> None:
    src = _sample_source()
    standalone = _sample_proof("proof-1")
    assert (standalone.ref, standalone.toolchain, standalone.entrypoint, standalone.sources) == (
        Ref("proof-1"),
        _TOOLCHAIN,
        "Main.lean",
        (src,),
    )
    assert (
        standalone.declaration,
        standalone.dependencies,
        standalone.assumptions,
        standalone.target,
    ) == ("My.proof", (), (), None)

    targeted = Proof(
        ref=Ref("proof-1"),
        toolchain=_TOOLCHAIN,
        entrypoint="Main.lean",
        sources=(src,),
        declaration="My.proof",
        dependencies=(Ref("def-1"),),
        assumptions=(Ref("ax-1"),),
        target=Ref("claim-1"),
    )
    assert (targeted.dependencies, targeted.assumptions, targeted.target) == (
        (Ref("def-1"),),
        (Ref("ax-1"),),
        Ref("claim-1"),
    )
    assert targeted != standalone


def test_refutation_fields_and_defaults() -> None:
    src = _sample_source()
    minimal = _sample_refutation()
    assert (minimal.dependencies, minimal.assumptions) == ((), ())

    refut = Refutation(
        ref=Ref("refut-1"),
        toolchain=_TOOLCHAIN,
        entrypoint="Main.lean",
        sources=(src,),
        declaration="My.refutation",
        target=Ref("claim-1"),
        dependencies=(Ref("def-1"),),
        assumptions=(Ref("ax-1"),),
    )
    assert (refut.ref, refut.toolchain, refut.entrypoint, refut.sources) == (
        Ref("refut-1"),
        _TOOLCHAIN,
        "Main.lean",
        (src,),
    )
    assert (refut.declaration, refut.target, refut.dependencies, refut.assumptions) == (
        "My.refutation",
        Ref("claim-1"),
        (Ref("def-1"),),
        (Ref("ax-1"),),
    )
    assert refut != minimal


def test_context_request_and_derivation_fields() -> None:
    src = Source("Proof.lean", b"example : True := trivial\n")
    assert (src.path, src.content) == ("Proof.lean", b"example : True := trivial\n")

    artifacts: tuple[Artifact, ...] = (
        _sample_definition(),
        _sample_claim(),
        _sample_axiom(),
        _sample_proof(),
        _sample_refutation(),
    )
    ctx = VerificationContext(artifacts)
    req = VerificationRequest(context=ctx, root=Ref("claim-1"))
    assert ctx.artifacts == artifacts
    assert req.context == ctx
    assert req.root == Ref("claim-1")

    discharge = Discharge(Ref("proof-1"), Ref("lemma-1"), Ref("proof-2"))
    assert (discharge.consumer, discharge.premise, discharge.witness) == (
        Ref("proof-1"),
        Ref("lemma-1"),
        Ref("proof-2"),
    )
    default_deriv = Derivation(Ref("proof-1"))
    full_deriv = Derivation(Ref("proof-1"), (discharge,))
    assert (default_deriv.root_witness, default_deriv.discharges) == (Ref("proof-1"), ())
    assert full_deriv.discharges == (discharge,)
    assert default_deriv != full_deriv


def test_local_outcomes_and_observations() -> None:
    checked = Checked(b"\x01\x02", b"\x03\x04")
    rejected = Rejected("kernel-mismatch")
    blocked = Blocked("missing-input", Ref("dep-1"))
    incomplete = Incomplete("timeout")

    assert (checked.instance, checked.checked_type) == (b"\x01\x02", b"\x03\x04")
    assert rejected.cause == "kernel-mismatch"
    assert (blocked.cause, blocked.blocker) == ("missing-input", Ref("dep-1"))
    assert incomplete.cause == "timeout"
    rej_outcome: LocalOutcome = rejected
    inc_outcome: LocalOutcome = incomplete
    assert rej_outcome != inc_outcome

    outcomes: tuple[LocalOutcome, ...] = (checked, rejected, blocked, incomplete)
    modes: tuple[Mode, ...] = ("reuse", "replay", "rebuild", "rebuild_closure")
    assert len(modes) == 4
    observations = tuple(Observation(Ref("art-1"), outcome, (Ref("ax-1"),)) for outcome in outcomes)
    assert (observations[0].ref, observations[0].result, observations[0].premises) == (
        Ref("art-1"),
        checked,
        (Ref("ax-1"),),
    )
    assert observations[1].result == rejected
    assert observations[2].result == blocked
    assert observations[3].result == incomplete
    assert observations[2] != observations[3]


def test_removing_proof_from_context_leaves_original_unchanged() -> None:
    claim = _sample_claim()
    proof = _sample_proof(target=claim.ref)
    full_context = VerificationContext((claim, proof))
    reduced_context = VerificationContext(
        tuple(artifact for artifact in full_context.artifacts if artifact.ref != proof.ref)
    )

    assert full_context.artifacts == (claim, proof)
    assert reduced_context.artifacts == (claim,)
    assert reduced_context != full_context
    assert VerificationRequest(context=full_context, root=claim.ref) != VerificationRequest(
        context=reduced_context, root=claim.ref
    )


@pytest.mark.parametrize(
    ("ctor", "args"),
    [
        (Definition, (Ref("d"), _TOOLCHAIN, "Main.lean", ())),
        (Claim, (Ref("c"), _TOOLCHAIN, "Main.lean", (), "C")),
        (Axiom, (Ref("a"), _TOOLCHAIN, "Main.lean", (), "A")),
        (Proof, (Ref("p"), _TOOLCHAIN, "Main.lean", (), "P")),
        (Refutation, (Ref("r"), _TOOLCHAIN, "Main.lean", (), "R", Ref("c"))),
        (VerificationRequest, (VerificationContext(()), Ref("c"))),
    ],
)
def test_kw_only_dataclasses_reject_positional_args(
    ctor: Callable[..., object], args: tuple[object, ...]
) -> None:
    with pytest.raises(TypeError):
        ctor(*args)


def test_positional_and_keyword_construction_match_for_non_kw_only_types() -> None:
    claim = _sample_claim()
    discharge = Discharge(Ref("c"), Ref("p"), Ref("w"))
    pairs: list[tuple[object, object]] = [
        (Source("a.lean", b"x"), Source(path="a.lean", content=b"x")),
        (VerificationContext((claim,)), VerificationContext(artifacts=(claim,))),
        (discharge, Discharge(consumer=Ref("c"), premise=Ref("p"), witness=Ref("w"))),
        (
            Derivation(Ref("r"), (discharge,)),
            Derivation(root_witness=Ref("r"), discharges=(discharge,)),
        ),
        (Checked(b"i", b"t"), Checked(instance=b"i", checked_type=b"t")),
        (Rejected("err"), Rejected(cause="err")),
        (Blocked("err", Ref("b")), Blocked(cause="err", blocker=Ref("b"))),
        (Incomplete("err"), Incomplete(cause="err")),
        (
            Observation(Ref("a"), Rejected("err"), (Ref("p"),)),
            Observation(ref=Ref("a"), result=Rejected("err"), premises=(Ref("p"),)),
        ),
    ]
    for positional, keyword in pairs:
        assert positional == keyword


@pytest.mark.parametrize(
    ("ctor", "args", "kwargs"),
    [
        (Source, ("only-path",), {}),
        (Definition, (), {"ref": Ref("d"), "toolchain": _TOOLCHAIN, "entrypoint": "Main.lean"}),
        (
            Claim,
            (),
            {"ref": Ref("c"), "toolchain": _TOOLCHAIN, "entrypoint": "Main.lean", "sources": ()},
        ),
        (
            Axiom,
            (),
            {"ref": Ref("a"), "toolchain": _TOOLCHAIN, "entrypoint": "Main.lean", "sources": ()},
        ),
        (
            Proof,
            (),
            {"ref": Ref("p"), "toolchain": _TOOLCHAIN, "entrypoint": "Main.lean", "sources": ()},
        ),
        (
            Refutation,
            (),
            {
                "ref": Ref("r"),
                "toolchain": _TOOLCHAIN,
                "entrypoint": "Main.lean",
                "sources": (),
                "target": Ref("c"),
            },
        ),
        (
            Refutation,
            (),
            {
                "ref": Ref("r"),
                "toolchain": _TOOLCHAIN,
                "entrypoint": "Main.lean",
                "sources": (),
                "declaration": "R",
            },
        ),
        (VerificationContext, (), {}),
        (VerificationRequest, (), {"context": VerificationContext(())}),
        (VerificationRequest, (), {"root": Ref("a")}),
        (Discharge, (Ref("c"), Ref("p")), {}),
        (Derivation, (), {}),
        (Checked, (b"only-instance",), {}),
        (Rejected, (), {}),
        (Blocked, ("missing",), {}),
        (Blocked, (), {"blocker": Ref("b")}),
        (Incomplete, (), {}),
        (Observation, (Ref("a"), Rejected("err")), {}),
    ],
)
def test_omitting_required_fields_raises_type_error(
    ctor: Callable[..., object], args: tuple[object, ...], kwargs: dict[str, object]
) -> None:
    with pytest.raises(TypeError):
        ctor(*args, **kwargs)


@pytest.mark.parametrize(
    ("instance", "field_name", "expected_slots"),
    [
        (instance, field_name, dict(DATACLASS_FIELDS)[type(instance)])
        for instance, field_name in _sample_instances()
    ],
)
def test_dataclasses_are_frozen_and_slotted(
    instance: object, field_name: str, expected_slots: tuple[str, ...]
) -> None:
    cls = type(instance)
    with pytest.raises(FrozenInstanceError):
        setattr(instance, field_name, None)
    with pytest.raises(FrozenInstanceError):
        delattr(instance, field_name)

    assert "__dict__" not in cls.__dict__
    assert not hasattr(instance, "__dict__")
    assert cls.__dict__["__slots__"] == expected_slots
    unknown_attr = "unexpected_attr"
    with pytest.raises((AttributeError, TypeError)):
        setattr(instance, unknown_attr, 1)
    with pytest.raises(AttributeError):
        object.__setattr__(instance, unknown_attr, 1)


def test_all_dataclasses_are_hashable_in_sets_and_dicts() -> None:
    first_batch = _hashable_records()
    second_batch = _hashable_records()
    for first, second in zip(first_batch, second_batch, strict=True):
        assert first is not second
        assert first == second
        assert hash(first) == hash(second)
        assert len({first, second}) == 1
        assert {first: "ok"}[second] == "ok"
    assert len({record: idx for idx, record in enumerate(first_batch)}) == len(first_batch)


def test_ref_newtype_and_type_aliases() -> None:
    assert Ref.__name__ == "Ref"
    assert vars(Ref)["__supertype__"] is str
    raw = "artifact:42"
    ref = Ref(raw)
    assert ref is raw
    assert type(ref) is str

    artifact_alias: object = vars(models)["Artifact"]
    local_outcome_alias: object = vars(models)["LocalOutcome"]
    mode_alias: object = vars(models)["Mode"]

    assert isinstance(artifact_alias, TypeAliasType)
    assert artifact_alias.__name__ == "Artifact"
    assert isinstance(artifact_alias.__value__, UnionType)
    assert set(get_args(artifact_alias.__value__)) == set(ROLE_CLASSES)

    assert isinstance(local_outcome_alias, TypeAliasType)
    assert local_outcome_alias.__name__ == "LocalOutcome"
    assert isinstance(local_outcome_alias.__value__, UnionType)
    assert set(get_args(local_outcome_alias.__value__)) == {Checked, Rejected, Blocked, Incomplete}

    assert isinstance(mode_alias, TypeAliasType)
    assert mode_alias.__name__ == "Mode"
    assert get_origin(mode_alias.__value__) is Literal
    assert get_args(mode_alias.__value__) == ("reuse", "replay", "rebuild", "rebuild_closure")


@pytest.mark.parametrize(("cls", "_fields"), DATACLASS_FIELDS)
def test_no_dataclass_defines_post_init(cls: type[object], _fields: tuple[str, ...]) -> None:
    assert not hasattr(cls, "__post_init__")


def test_unvalidated_values_round_trip_verbatim() -> None:
    bad_src = Source("../escape.lean", b"\xff\xfe\x00")
    empty_src = Source("", b"")
    self_ref = Ref("self")
    refut = Refutation(
        ref=self_ref,
        toolchain="",
        entrypoint="",
        sources=(bad_src, empty_src, bad_src),
        declaration="",
        target=self_ref,
        dependencies=(Ref("z"), self_ref, Ref("a"), self_ref),
        assumptions=(Ref("b"), Ref("a"), Ref("b")),
    )
    assert refut.sources == (bad_src, empty_src, bad_src)
    assert refut.dependencies == (Ref("z"), self_ref, Ref("a"), self_ref)
    assert refut.assumptions == (Ref("b"), Ref("a"), Ref("b"))
    assert refut.target is self_ref

    dup_discharge = Discharge(self_ref, self_ref, self_ref)
    derivation = Derivation(self_ref, (dup_discharge, dup_discharge))
    checked = Checked(b"", b"not-a-digest\xff")
    blocked = Blocked("", self_ref)
    obs = Observation(self_ref, blocked, (Ref("b"), Ref("a"), Ref("b")))
    assert derivation.discharges == (dup_discharge, dup_discharge)
    assert (checked.instance, checked.checked_type) == (b"", b"not-a-digest\xff")
    assert obs.result is blocked and obs.premises == (Ref("b"), Ref("a"), Ref("b"))


def test_construction_does_not_invoke_hostile_dunders_for_roles() -> None:
    s = _HostileStr("x")
    b = _HostileBytes(b"x")
    for probe in (s, b):
        with pytest.raises(AssertionError):
            hash(probe)
        with pytest.raises(AssertionError):
            len(probe)
        with pytest.raises(AssertionError):
            _ = probe == probe

    r = Ref(s)
    src = Source(s, b)
    defn = Definition(ref=r, toolchain=s, entrypoint=s, sources=(src,), dependencies=(r,))
    clm = Claim(ref=r, toolchain=s, entrypoint=s, sources=(src,), declaration=s, dependencies=(r,))
    axm = Axiom(ref=r, toolchain=s, entrypoint=s, sources=(src,), declaration=s, dependencies=(r,))
    prf = Proof(
        ref=r,
        toolchain=s,
        entrypoint=s,
        sources=(src,),
        declaration=s,
        dependencies=(r,),
        assumptions=(r,),
        target=r,
    )
    rft = Refutation(
        ref=r,
        toolchain=s,
        entrypoint=s,
        sources=(src,),
        declaration=s,
        target=r,
        dependencies=(r,),
        assumptions=(r,),
    )
    assert src.path is s and src.content is b
    assert defn.ref is r and clm.declaration is s and axm.declaration is s
    assert prf.target is r and rft.target is r


def test_construction_does_not_invoke_hostile_dunders_for_requests_and_outcomes() -> None:
    s = _HostileStr("x")
    b = _HostileBytes(b"x")
    r = Ref(s)
    src = Source(s, b)
    ctx = VerificationContext((Definition(ref=r, toolchain=s, entrypoint=s, sources=(src,)),))
    req = VerificationRequest(context=ctx, root=r)
    dis = Discharge(r, r, r)
    der = Derivation(r, (dis,))
    chk = Checked(b, b)
    rej = Rejected(s)
    blk = Blocked(s, r)
    inc = Incomplete(s)
    obs = Observation(r, blk, (r,))

    assert req.context is ctx and req.root is r
    assert dis.witness is r and der.root_witness is r
    assert chk.instance is b and chk.checked_type is b
    assert rej.cause is s and blk.cause is s and blk.blocker is r
    assert inc.cause is s and obs.ref is r and obs.result is blk


def test_models_imports_are_stdlib_only_ast() -> None:
    assert models.__file__ is not None
    path = Path(models.__file__)
    assert path.suffix == ".py"
    assert not path.with_suffix(".pyi").exists()

    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            assert node.module is not None
            assert node.module != "__future__"
            imported_roots.add(node.module.split(".")[0])

    assert imported_roots == {"dataclasses", "typing"}


def test_source_from_text_encodes_utf8_and_preserves_line_endings() -> None:
    text = "def \u03b1 : Nat := 1\r\ntheorem t : \u03b1 = 1 := rfl\n"
    src = Source.from_text("Demo/Main.lean", text)
    assert src == Source(path="Demo/Main.lean", content=text.encode("utf-8"))
    assert src.content == b"def \xce\xb1 : Nat := 1\r\ntheorem t : \xce\xb1 = 1 := rfl\n"
    with pytest.raises(UnicodeEncodeError):
        Source.from_text("Bad.lean", "\ud800")


def test_models_loads_isolated_without_site_packages_or_host_imports() -> None:
    assert models.__file__ is not None
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-c", _ISOLATED_IMPORT_SCRIPT, models.__file__],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
