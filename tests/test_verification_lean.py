"""Unit, fuzz, mock-runner, isolation, and live Lean 4.36.0 tests for verification.lean."""

import ast
import hashlib
import json
import logging
import os
import random
import stat
import struct
import subprocess
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Iterator
from dataclasses import dataclass
from importlib.util import resolve_name
from pathlib import Path
from types import MappingProxyType

import pytest

from discovery_net.verification._lean_syntax import MAX_LEAN_FILENAME_BYTES
from discovery_net.verification.budget import Budget, BudgetExceeded, Limits
from discovery_net.verification.checking import open_session
from discovery_net.verification.checking.backends import (
    Binding,
    Bundle,
    CheckedBundle,
    CheckRequest,
)
from discovery_net.verification.lean import (
    DEFAULT_MATHLIB_VERSION,
    LeanArtifactChecker,
    LeanCheckerConfig,
    SandboxConfig,
)
from discovery_net.verification.lean._bundle import (
    BundleFileInput,
    BundleMetadata,
    decode_bundle,
    encode_bundle,
)
from discovery_net.verification.lean._closure import (
    _ClosureBuilder,
    _ClosureError,
    _ClosurePolicy,
)
from discovery_net.verification.lean._diagnostics import sanitize_log_detail
from discovery_net.verification.lean._exec import _BoundedSubprocessRunner
from discovery_net.verification.lean._paths import (
    BUNDLE_MAGIC,
    OLEAN_MAGIC,
    ArtifactRole,
    BundleError,
    BundleFileKind,
    compute_instance_digest,
    folded_module_name,
    is_valid_module_name,
    module_to_rel_path,
    path_to_module,
    type_digest_prefix,
)
from discovery_net.verification.lean._protocol import (
    _REJECTED_CODES,
    _CheckerAccepted,
    _CheckerRejected,
    parse_checker_response,
)
from discovery_net.verification.lean._runner import (
    _UNAVAILABLE_RUNNER,
    _HostCommandSpec,
    _ProcessExited,
    _ProcessFileSizeExceeded,
    _ProcessMemoryExceeded,
    _ProcessOutcome,
    _ProcessOutputExceeded,
    _ProcessSandboxUnavailable,
    _ProcessSignaled,
    _ProcessSpawnError,
    _ProcessSpec,
    _ProcessTimedOut,
    _ResourceLimits,
    _SandboxMountSpec,
    build_clean_env,
    map_process_outcome,
)
from discovery_net.verification.lean._toolchain import (
    _DiscoveredLean,
    _InterpretedChecker,
    _NativeChecker,
    _ToolchainError,
    _ToolchainInfo,
    _ToolchainManager,
    load_checker_source,
    normalize_toolchain_version,
)
from discovery_net.verification.lean._workspace import (
    _UntrustedFileError,
    _Workspace,
    read_untrusted_file_nofollow,
    set_tree_readonly,
    stream_type_repr_digest,
    write_new_file,
)
from discovery_net.verification.models import (
    Axiom,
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
from discovery_net.verification.storage import MemoryCheckStore
from tests.lean_test_support import LEAN_436_BIN as _LEAN_436_BIN
from tests.lean_test_support import requires_lean_436

_FAKE_FP = b"\xab" * 32
_FAKE_FP_HEX = _FAKE_FP.hex()
_FAKE_OLEAN = OLEAN_MAGIC + b"\x00" * 27
_FAKE_SEALED = OLEAN_MAGIC + b"\x01" * 27
_FAKE_SERVER = OLEAN_MAGIC + b"\x02" * 27
_FAKE_PRIVATE = OLEAN_MAGIC + b"\x03" * 27
_FAKE_SEALED_SERVER = OLEAN_MAGIC + b"\x04" * 27
_FAKE_SEALED_PRIVATE = OLEAN_MAGIC + b"\x05" * 27
_TOOLCHAIN = "v4.36.0"

_HELGI_CLAIM_SRC = (
    b"theorem helgiClaim.{u} : Exists (fun A : Type (max u 3) => "
    b"Exists (fun f : Type 2 -> A => forall a b, f a = f b -> a = b)) := by sorry\n"
)
_HELGI_PROOF_SRC = (
    "theorem helgiProof.{u} : Exists (fun A : Type (max u 3) => "
    "Exists (fun f : Type 2 -> A => forall a b, f a = f b -> a = b)) :=\n"
    "  ⟨ULift.{u} (Type 2), ULift.up, fun _ _ h => congrArg ULift.down h⟩\n"
).encode()
_HELGI_BOGUS_REFUTE_SRC = (
    "open Classical in\n"
    "theorem bogus : (Exists (fun A : Type 2 =>\n"
    "    Exists (fun f : Type 2 -> A => forall a b, f a = f b -> a = b))) -> False := by\n"
    "  intro ⟨A, f, hf⟩\n"
    "  let inv : A -> Type 2 := fun a =>\n"
    "    if h : Exists (fun X : Type 2 => f X = a) then Classical.choose h\n"
    "    else ULift.{2, 0} PUnit\n"
    "  have hinv : forall X : Type 2, inv (f X) = X := by\n"
    "    intro X; have hex : Exists (fun Y : Type 2 => f Y = f X) := ⟨X, rfl⟩\n"
    "    have hEq : inv (f X) = Classical.choose hex := by simp [inv, hex]\n"
    "    rw [hEq]; exact hf _ _ (Classical.choose_spec hex)\n"
    "  let U : Type 2 := Sigma inv\n"
    "  let c : (U -> Prop) -> inv (f (U -> Prop)) := cast (hinv (U -> Prop)).symm\n"
    "  let emb : (U -> Prop) -> U := fun p => ⟨f (U -> Prop), c p⟩\n"
    "  have hemb : forall p q, emb p = emb q -> p = q := by\n"
    "    intro p q h; have h2 : HEq (c p) (c q) := (Sigma.mk.inj h).2\n"
    "    have h3 : c p = c q := eq_of_heq h2\n"
    "    simpa [c] using congrArg (cast (hinv (U -> Prop))) h3\n"
    "  let diag : U -> Prop :=\n"
    "    fun u => Exists (fun p : U -> Prop => emb p = u ∧ Not (p u))\n"
    "  have hnot : Not (diag (emb diag)) := by\n"
    "    intro ⟨p, hp, hnp⟩\n"
    "    have hd : diag (emb diag) := ⟨p, hp, hnp⟩\n"
    "    rw [hemb p diag hp] at hnp; exact hnp hd\n"
    "  exact hnot ⟨diag, rfl, hnot⟩\n"
).encode()


@dataclass(frozen=True, slots=True)
class _BundleOpts:
    role: ArtifactRole = "definition"
    module: str = "Main"
    declaration: str | None = None
    has_target: bool = False
    dep_instances: tuple[str, ...] = ()
    assumption_instances: tuple[str, ...] = ()
    extra_files: tuple[BundleFileInput, ...] = ()
    self_order: tuple[str, ...] | None = None
    fp_hex: str = _FAKE_FP_HEX


def _budget(
    work: int = 100_000, transient: int = 128 * 1024 * 1024, seconds: float = 60.0
) -> Budget:
    return Budget(Limits(work=work, transient_bytes=transient, seconds=seconds))


def _make_bundle(opts: _BundleOpts = _BundleOpts(), *, budget: Budget | None = None) -> Bundle:
    files: list[BundleFileInput] = [BundleFileInput("self_olean", opts.module, _FAKE_OLEAN)]
    if opts.role in {"claim", "axiom"}:
        files.append(BundleFileInput("sealed_olean", opts.module, _FAKE_SEALED))
    files.extend(opts.extra_files)
    decl = (
        opts.declaration
        if opts.declaration is not None
        else (None if opts.role == "definition" else "thm")
    )
    meta = BundleMetadata(
        policy_fingerprint_hex=opts.fp_hex,
        role=opts.role,
        declaration=decl,
        has_target=opts.has_target or (opts.role == "refutation"),
        toolchain=_TOOLCHAIN,
        entrypoint_module=opts.module,
        self_order=opts.self_order if opts.self_order is not None else (opts.module,),
        dep_instances=opts.dep_instances,
        assumption_instances=opts.assumption_instances,
    )
    return encode_bundle(
        meta,
        tuple(files),
        max_bundle_bytes=16 * 1024 * 1024,
        max_olean_bytes=8 * 1024 * 1024,
        budget=budget if budget is not None else _budget(),
    )


def _raw_frame(manifest_obj: object, body: bytes, *, magic: bytes = BUNDLE_MAGIC) -> bytes:
    manifest_bytes = json.dumps(
        manifest_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    return magic + struct.pack("!I", len(manifest_bytes)) + manifest_bytes + body


def _valid_manifest_dict(body: bytes = _FAKE_OLEAN) -> dict[str, object]:
    return {
        "policy_fingerprint_hex": _FAKE_FP_HEX,
        "role": "definition",
        "declaration": None,
        "has_target": False,
        "toolchain": _TOOLCHAIN,
        "entrypoint_module": "Main",
        "self_order": ["Main"],
        "dep_instances": [],
        "assumption_instances": [],
        "files": [
            {
                "kind": "self_olean",
                "module": "Main",
                "path": "Main.olean",
                "size": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
            }
        ],
    }


# ---------------------------------------------------------------------------
# Group 1: Binary bundle codec & hostile fuzzing (0 Lean dependency)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("role", "has_target"),
    [
        ("definition", False),
        ("claim", False),
        ("axiom", False),
        ("proof", False),
        ("proof", True),
        ("refutation", True),
    ],
)
def test_bundle_roundtrip_all_roles_and_sidecars(role: ArtifactRole, has_target: bool) -> None:
    extra = (
        BundleFileInput("self_server", "Main", _FAKE_SERVER),
        BundleFileInput("self_private", "Main", _FAKE_PRIVATE),
        BundleFileInput("self_olean", "Helper", _FAKE_OLEAN),
    )
    assumps = ("22" * 32,) if role in {"proof", "refutation"} else ()
    raw = _make_bundle(
        _BundleOpts(
            role=role,
            has_target=has_target,
            dep_instances=("11" * 32, "00" * 32),
            assumption_instances=assumps,
            extra_files=extra,
            self_order=("Helper", "Main"),
        )
    )
    decoded = decode_bundle(
        raw, max_bundle_bytes=1024 * 1024, max_olean_bytes=512 * 1024, budget=_budget()
    )
    meta = decoded.manifest.meta
    assert meta.role == role
    assert meta.has_target is has_target
    assert meta.self_order == ("Helper", "Main")
    assert meta.dep_instances == ("00" * 32, "11" * 32)
    assert meta.assumption_instances == assumps
    assert (decoded.entry_for("sealed_olean", "Main") is not None) == (role in {"claim", "axiom"})
    srv = decoded.entry_for("self_server", "Main")
    assert srv is not None and bytes(decoded.payload_view(srv)) == _FAKE_SERVER


def test_bundle_encoder_preserves_v1_bytes_and_reservation_boundary() -> None:
    first, second = "00" * 32, "11" * 32
    opts = _BundleOpts(dep_instances=(second, first, second))
    manifest = _valid_manifest_dict()
    manifest["dep_instances"] = [first, second]
    expected = _raw_frame(manifest, _FAKE_OLEAN, magic=b"DNLEAN\x01\x00")
    reservation = 2 * len(expected)

    assert _make_bundle(opts, budget=_budget(transient=reservation)) == expected
    with pytest.raises(BudgetExceeded) as exc:
        _make_bundle(opts, budget=_budget(transient=reservation - 1))
    assert exc.value.cause == "transient_bytes"


def test_bundle_sealed_sidecars_validation() -> None:
    ok_bundle = _make_bundle(
        _BundleOpts(
            role="claim",
            extra_files=(
                BundleFileInput("sealed_server", "Main", _FAKE_SEALED_SERVER),
                BundleFileInput("sealed_private", "Main", _FAKE_SEALED_PRIVATE),
            ),
        )
    )
    dec = decode_bundle(
        ok_bundle, max_bundle_bytes=1024 * 1024, max_olean_bytes=512 * 1024, budget=_budget()
    )
    srv = dec.entry_for("sealed_server", "Main")
    prv = dec.entry_for("sealed_private", "Main")
    assert srv is not None and bytes(dec.payload_view(srv)) == _FAKE_SEALED_SERVER
    assert prv is not None and bytes(dec.payload_view(prv)) == _FAKE_SEALED_PRIVATE
    with pytest.raises(BundleError, match="corrupt_bundle"):
        _make_bundle(
            _BundleOpts(
                role="claim",
                extra_files=(BundleFileInput("sealed_server", "Main", _FAKE_SEALED_SERVER),),
            )
        )
    with pytest.raises(BundleError, match="corrupt_bundle"):
        _make_bundle(
            _BundleOpts(
                role="definition",
                extra_files=(
                    BundleFileInput("sealed_server", "Main", _FAKE_SEALED_SERVER),
                    BundleFileInput("sealed_private", "Main", _FAKE_SEALED_PRIVATE),
                ),
            )
        )


@pytest.mark.parametrize("bad_sidecar", [b"short", b"NOTOLEAN" + b"\x00" * 24])
def test_bundle_rejects_invalid_sidecar_olean_magic(bad_sidecar: bytes) -> None:
    with pytest.raises(BundleError, match="corrupt_bundle"):
        _make_bundle(
            _BundleOpts(
                role="definition",
                extra_files=(
                    BundleFileInput("self_server", "Main", bad_sidecar),
                    BundleFileInput("self_private", "Main", _FAKE_PRIVATE),
                ),
            )
        )
    bad_manifest = _valid_manifest_dict()
    base_files = bad_manifest["files"]
    assert isinstance(base_files, list)
    extras = [
        {
            "kind": k,
            "module": "Main",
            "path": f"Main.olean.{s}",
            "size": len(b),
            "sha256": hashlib.sha256(b).hexdigest(),
        }
        for k, s, b in (
            ("self_private", "private", _FAKE_PRIVATE),
            ("self_server", "server", bad_sidecar),
        )
    ]
    bad_manifest["files"] = sorted(
        [*base_files, *extras], key=lambda x: (str(x["kind"]), str(x["module"]))
    )
    with pytest.raises(BundleError, match="corrupt_bundle"):
        decode_bundle(
            _raw_frame(bad_manifest, _FAKE_OLEAN + _FAKE_PRIVATE + bad_sidecar),
            max_bundle_bytes=1024 * 1024,
            max_olean_bytes=512 * 1024,
            budget=_budget(),
        )


def test_bundle_decoded_entry_for_uses_o1_mapping_index() -> None:
    mods = tuple(f"M{i}" for i in range(64))
    extra = tuple(BundleFileInput("self_olean", mod, _FAKE_OLEAN) for mod in mods[1:])
    raw = _make_bundle(
        _BundleOpts(role="definition", module=mods[0], extra_files=extra, self_order=mods)
    )
    dec = decode_bundle(
        raw, max_bundle_bytes=4 * 1024 * 1024, max_olean_bytes=512 * 1024, budget=_budget()
    )
    assert isinstance(dec._by_kind_and_module, MappingProxyType)
    assert len(dec._by_kind_and_module) == 64
    for mod in mods:
        entry = dec.entry_for("self_olean", mod)
        assert entry is not None and entry.module == mod
    assert dec.entry_for("self_server", mods[0]) is None
    assert dec.entry_for("self_olean", "DoesNotExist") is None


def test_bundle_path_helpers_and_digests() -> None:
    assert path_to_module("Foo/Bar.lean") == "Foo.Bar"
    assert module_to_rel_path("Foo.Bar", ".olean.private") == Path("Foo/Bar.olean.private")
    assert folded_module_name("Foo.Bar") == "foo.bar"
    assert is_valid_module_name("Alpha.Beta_1'")
    for bad in (
        "Init.Foo",
        "init",
        "Lean.Core",
        "Std.Data",
        "Mathlib.A",
        "../X",
        "A/B",
        "_",
        "_root_",
        "A._root_",
        "_root_.A",
        "A" * 228,
    ):
        assert not is_valid_module_name(bad)
    assert is_valid_module_name("A" * 227)
    assert path_to_module(f"Dir/{'A' * 227}.lean") == f"Dir.{'A' * 227}"
    for bad_path in (
        "../A.lean",
        "A/../B.lean",
        "/A.lean",
        "A\\B.lean",
        "A.txt",
        "Init/X.lean",
        "_root_.lean",
        "A/_root_.lean",
        f"Dir/{'A' * 228}.lean",
        f"Dir/{'é' * 114}.lean",
    ):
        with pytest.raises(BundleError, match="invalid_artifact"):
            path_to_module(bad_path)
    d1 = compute_instance_digest(_FAKE_FP, b"abc", budget=_budget())
    assert len(d1) == 32 and d1 == compute_instance_digest(_FAKE_FP, b"abc", budget=_budget())
    assert type_digest_prefix("claim", None) != type_digest_prefix("axiom", None)
    assert type_digest_prefix("proof", "proves") != type_digest_prefix("proof", "standalone")


def _hostile_framing_cases() -> list[tuple[str, bytes]]:
    good_m = _valid_manifest_dict()
    dup_key = b'{"a":1,"a":2}'
    non_canon = json.dumps(good_m, indent=2).encode("ascii")
    bad_olean = b"XXXXX" + b"\x00" * 20
    return [
        ("short", b"DNLEAN"),
        ("bad_magic", _raw_frame(good_m, _FAKE_OLEAN, magic=b"BADMAGIC")),
        ("zero_mlen", BUNDLE_MAGIC + struct.pack("!I", 0) + _FAKE_OLEAN),
        ("huge_mlen", BUNDLE_MAGIC + struct.pack("!I", 5 * 1024 * 1024)),
        ("mlen_oob", BUNDLE_MAGIC + struct.pack("!I", 999) + b"{}"),
        ("trailing", _raw_frame(good_m, _FAKE_OLEAN) + b"x"),
        ("truncated", _raw_frame(good_m, _FAKE_OLEAN)[:-1]),
        ("non_utf8", BUNDLE_MAGIC + struct.pack("!I", 2) + b"\xff\xfe"),
        ("json_list", _raw_frame([1, 2], b"")),
        ("dup_keys", BUNDLE_MAGIC + struct.pack("!I", len(dup_key)) + dup_key),
        ("non_canon", BUNDLE_MAGIC + struct.pack("!I", len(non_canon)) + non_canon + _FAKE_OLEAN),
        ("bad_magic_olean", _raw_frame(_valid_manifest_dict(bad_olean), bad_olean)),
        ("bad_sha", _raw_frame(good_m, OLEAN_MAGIC + b"\xff" * 27)),
    ]


def _hostile_manifest_cases() -> list[tuple[str, bytes]]:
    good_m = _valid_manifest_dict()
    f0 = good_m["files"][0]  # type: ignore[index]
    unpaired = {
        "kind": "self_server",
        "module": "Main",
        "path": "Main.olean.server",
        "size": 0,
        "sha256": hashlib.sha256(b"").hexdigest(),
    }
    muts: list[tuple[str, dict[str, object]]] = [
        ("extra_key", {**good_m, "extra": 1}),
        ("bad_role", {**good_m, "role": "bogus"}),
        ("def_with_decl", {**good_m, "declaration": "x"}),
        ("def_with_target", {**good_m, "has_target": True}),
        ("def_with_assump", {**good_m, "assumption_instances": ["00" * 32]}),
        (
            "refute_no_target",
            {**good_m, "role": "refutation", "declaration": "r", "has_target": False},
        ),
        ("claim_no_sealed", {**good_m, "role": "claim", "declaration": "c"}),
        ("reserved_mod", {**good_m, "entrypoint_module": "Init", "self_order": ["Init"]}),
        ("bad_hex_upper", {**good_m, "policy_fingerprint_hex": "AA" * 32}),
        ("unsorted_deps", {**good_m, "dep_instances": ["bb" * 32, "aa" * 32]}),
        ("traversal_path", {**good_m, "files": [{**f0, "path": "../Main.olean"}]}),
        ("bool_size", {**good_m, "files": [{**f0, "size": True}]}),
        ("float_size", {**good_m, "files": [{**f0, "size": 32.0}]}),
        ("unpaired_server", {**good_m, "files": [f0, unpaired]}),
    ]
    return [(name, _raw_frame(m, _FAKE_OLEAN)) for name, m in muts]


@pytest.mark.parametrize(("name", "payload"), _hostile_framing_cases() + _hostile_manifest_cases())
def test_bundle_rejects_hostile_corpus(name: str, payload: bytes) -> None:
    with pytest.raises(BundleError) as exc:
        decode_bundle(
            payload, max_bundle_bytes=1024 * 1024, max_olean_bytes=512 * 1024, budget=_budget()
        )
    assert exc.value.cause == "corrupt_bundle", name


def test_bundle_size_limits_and_prealloc_tracemalloc() -> None:
    big_blob = OLEAN_MAGIC + b"\x00" * (2 * 1024 * 1024)
    oversized = _raw_frame(_valid_manifest_dict(big_blob), big_blob)
    with pytest.raises(BundleError, match="bundle_size_limit"):
        decode_bundle(
            oversized, max_bundle_bytes=1024 * 1024, max_olean_bytes=1024 * 1024, budget=_budget()
        )
    with pytest.raises(BundleError, match="olean_size_limit"):
        decode_bundle(
            oversized,
            max_bundle_bytes=4 * 1024 * 1024,
            max_olean_bytes=1024 * 1024,
            budget=_budget(),
        )
    corrupt_big = oversized[:-1] + b"\xff"
    tracemalloc.start()
    try:
        before, _ = tracemalloc.get_traced_memory()
        with pytest.raises(BundleError, match="corrupt_bundle"):
            decode_bundle(
                corrupt_big,
                max_bundle_bytes=4 * 1024 * 1024,
                max_olean_bytes=4 * 1024 * 1024,
                budget=_budget(),
            )
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak - before < 256 * 1024


def test_bundle_150_mutation_fuzzer_and_budget_leak_check() -> None:
    base = _make_bundle(_BundleOpts(role="claim", declaration="goal"))
    rng = random.Random(157)
    for _ in range(150):
        buf = bytearray(base)
        op = rng.randrange(4)
        if op == 0:
            buf[rng.randrange(len(buf))] ^= rng.randrange(1, 256)
        elif op == 1:
            del buf[rng.randrange(len(buf)) :]
        elif op == 2:
            buf.extend(rng.randbytes(rng.randrange(1, 32)))
        else:
            buf[8:12] = struct.pack("!I", rng.randrange(0, 10_000))
        with pytest.raises(BundleError):
            decode_bundle(
                bytes(buf),
                max_bundle_bytes=1024 * 1024,
                max_olean_bytes=512 * 1024,
                budget=_budget(),
            )
    tight = _budget(transient=4096)
    with pytest.raises(BundleError):
        decode_bundle(
            base[:-1], max_bundle_bytes=1024 * 1024, max_olean_bytes=512 * 1024, budget=tight
        )
    with tight.reserve(4096):
        tight.check()


# ---------------------------------------------------------------------------
# Group 2: Workspace, O_NOFOLLOW, closure reconstruction, & response codec
# ---------------------------------------------------------------------------


def test_workspace_permissions_readonly_and_cleanup_on_error(tmp_path: Path) -> None:
    captured_root: Path | None = None
    with pytest.raises(RuntimeError, match="boom"), _Workspace(tmp_path) as ws:
        captured_root = ws.root
        assert stat.S_IMODE(ws.root.stat().st_mode) == 0o700
        for sub in (ws.ro_src, ws.ro_deps, ws.ro_self, ws.out, ws.home, ws.tmp):
            assert stat.S_IMODE(sub.stat().st_mode) == 0o700
        sample = ws.ro_src / "Sub" / "A.lean"
        write_new_file(sample, b"theorem x : True := trivial\n")
        set_tree_readonly(ws.ro_src)
        assert stat.S_IMODE(sample.stat().st_mode) == 0o444
        assert stat.S_IMODE(ws.ro_src.stat().st_mode) == 0o555
        raise RuntimeError("boom")
    assert captured_root is not None and not captured_root.exists()


def test_nofollow_rejects_symlinks_escape_bad_magic_and_oversized(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "secret.olean"
    outside.write_bytes(_FAKE_OLEAN)
    link = root / "link.olean"
    link.symlink_to(outside)
    with pytest.raises(_UntrustedFileError) as e1:
        read_untrusted_file_nofollow(link, root_dir=root, max_bytes=1024, budget=_budget())
    assert not e1.value.is_limit and e1.value.cause == "invalid_module"
    with pytest.raises(_UntrustedFileError):
        stream_type_repr_digest(link, root_dir=root, prefix=b"p", budget=_budget())
    bad = root / "bad.olean"
    bad.write_bytes(b"NOTOLEAN" * 4)
    with pytest.raises(_UntrustedFileError) as e2:
        read_untrusted_file_nofollow(
            bad, root_dir=root, max_bytes=1024, budget=_budget(), require_olean_magic=True
        )
    assert e2.value.cause == "invalid_module"
    big = root / "big.olean"
    big.write_bytes(_FAKE_OLEAN + b"\x00" * 200)
    with pytest.raises(_UntrustedFileError) as e3:
        read_untrusted_file_nofollow(big, root_dir=root, max_bytes=64, budget=_budget())
    assert e3.value.is_limit and e3.value.cause == "olean_size_limit"


def test_nofollow_rejects_symlink_parent_traversal_and_zero_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "secret.olean").write_bytes(_FAKE_OLEAN)
    (root / "escape_dir").symlink_to(outside_dir)
    real_sub = root / "real_sub"
    real_sub.mkdir()
    (real_sub / "ok.olean").write_bytes(_FAKE_OLEAN)
    (root / "inner_link").symlink_to(real_sub)
    for bad_path in (
        root / "escape_dir" / "secret.olean",
        root / "inner_link" / "ok.olean",
        root / "real_sub" / ".." / "real_sub" / "ok.olean",
        root,
    ):
        with pytest.raises(_UntrustedFileError) as exc:
            read_untrusted_file_nofollow(bad_path, root_dir=root, max_bytes=1024, budget=_budget())
        assert not exc.value.is_limit and exc.value.cause == "invalid_module"
    assert (
        read_untrusted_file_nofollow(
            real_sub / "ok.olean", root_dir=root, max_bytes=1024, budget=_budget()
        )
        == _FAKE_OLEAN
    )
    monkeypatch.setattr(os, "write", lambda _fd, _buf: 0)
    with pytest.raises(OSError, match="non-positive"):
        write_new_file(tmp_path / "zero_write.bin", b"abc")


def test_nofollow_rejects_symlink_loops_and_handles_mixed_prefix(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "ok.olean").write_bytes(_FAKE_OLEAN)
    self_loop = root / "self.olean"
    self_loop.symlink_to(self_loop)
    loop_a, loop_b = root / "loop_a.olean", root / "loop_b.olean"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    for bad in (self_loop, loop_a):
        with pytest.raises(_UntrustedFileError) as exc:
            read_untrusted_file_nofollow(bad, root_dir=root, max_bytes=1024, budget=_budget())
        assert not exc.value.is_limit and exc.value.cause == "invalid_module"
    alias_parent = tmp_path / "alias_parent"
    alias_parent.symlink_to(root)
    assert (
        read_untrusted_file_nofollow(
            alias_parent / "ok.olean", root_dir=root.resolve(), max_bytes=1024, budget=_budget()
        )
        == _FAKE_OLEAN
    )
    with pytest.raises(_UntrustedFileError):
        read_untrusted_file_nofollow(
            alias_parent / "self.olean", root_dir=root.resolve(), max_bytes=1024, budget=_budget()
        )


def test_sanitize_log_detail_strips_control_and_ansi_chars() -> None:
    raw = "err:\x1b[31mboom\x1b[0m\x00\x07\x7f\x9b\n\tline2\r\n"
    cleaned = sanitize_log_detail(raw)
    assert "\x1b" not in cleaned and "\x00" not in cleaned and "\x7f" not in cleaned
    assert "\x9b" not in cleaned and "\n" not in cleaned and "\r" not in cleaned
    assert cleaned == "err:[31mboom[0m line2"
    assert sanitize_log_detail("a" * 40, max_len=10) == "aaaaaaa..."
    assert sanitize_log_detail("abcdef", max_len=3) == "abc"
    assert sanitize_log_detail("abcdef", max_len=2) == "ab"
    assert sanitize_log_detail("abcdef", max_len=0) == ""


def test_lean_config_canonical_paths_and_eager_mathlib_validation(tmp_path: Path) -> None:
    assert DEFAULT_MATHLIB_VERSION == "4.36.0"
    with pytest.raises(ValueError, match="checker_cache_dir"):
        LeanCheckerConfig(checker_cache_dir=Path("/checker\x00bad"))
    sb = SandboxConfig(cgroup_root=Path("/sys/fs/cgroup/dn"))
    assert sb.cgroup_root == Path("/sys/fs/cgroup/dn")
    with pytest.raises(ValueError, match="cgroup_root"):
        SandboxConfig(cgroup_root=Path("   "))
    with pytest.raises(ValueError, match="cgroup_root"):
        SandboxConfig(cgroup_root=Path("/cg\x00bad"))

    cfg = LeanCheckerConfig(
        lean_binary=str(tmp_path / "lean"),
        mathlib_root=tmp_path / "mathlib4",
        sandbox=sb,
    )
    assert cfg.lean_binary == str(tmp_path / "lean")
    assert cfg.mathlib_root == tmp_path / "mathlib4"
    with pytest.raises(ValueError, match="mathlib_root"):
        LeanCheckerConfig(mathlib_root=Path("   "))
    with pytest.raises(ValueError, match="unsupported mathlib_version"):
        LeanCheckerConfig(mathlib_root=tmp_path, mathlib_version="9.9.9")
    cfg_no_mathlib = LeanCheckerConfig(mathlib_root=None, mathlib_version="9.9.9")
    assert cfg_no_mathlib.mathlib_root is None


def _checked_bundle(bundle: Bundle, fp: bytes = _FAKE_FP) -> CheckedBundle:
    inst = compute_instance_digest(fp, bundle, budget=_budget())
    return CheckedBundle(Checked(inst, b"\x01" * 32), bundle)


def test_closure_builder_transitive_shared_deps_and_collisions(tmp_path: Path) -> None:
    d0 = _checked_bundle(_make_bundle(_BundleOpts(role="definition", module="D0")))
    d0_hex = d0.checked.instance.hex()
    a0 = _checked_bundle(
        _make_bundle(_BundleOpts("axiom", "Ax0", "axDecl", dep_instances=(d0_hex,)))
    )
    claim = _checked_bundle(
        _make_bundle(_BundleOpts("claim", "Main", "goal", dep_instances=(d0_hex,)))
    )
    p_src = Source("Main.lean", b"")
    proof = Proof(
        ref=Ref("p"),
        toolchain=_TOOLCHAIN,
        entrypoint="Main.lean",
        sources=(p_src,),
        declaration="pf",
        dependencies=(Ref("d0"),),
        assumptions=(Ref("a0"),),
        target=Ref("claim"),
    )
    req = CheckRequest(
        proof,
        (p_src,),
        (
            Binding(Ref("d0"), "dependency", d0.checked, d0.bundle),
            Binding(Ref("a0"), "assumption", a0.checked, a0.bundle),
            Binding(Ref("claim"), "target", claim.checked, claim.bundle),
        ),
    )
    policy = _ClosurePolicy(_FAKE_FP, _TOOLCHAIN, 16 * 1024 * 1024, 8 * 1024 * 1024)
    with _Workspace(tmp_path) as ws:
        staged = _ClosureBuilder(policy, ws, _budget()).build(req, ("Main",))
        assert [m for m, _ in staged.dep_oleans] == ["D0", "Ax0"]
        assert staged.allowed_assumptions == ("axDecl",) and staged.target is not None
        assert staged.target.dep_oleans[0] == staged.dep_oleans[0]
        assert (ws.ro_deps / "Ax0.olean").read_bytes() == _FAKE_SEALED


def test_closure_builder_rejections_and_missing_ancestor(tmp_path: Path) -> None:
    d0 = _checked_bundle(_make_bundle(_BundleOpts(role="definition", module="D0")))
    d1 = _checked_bundle(
        _make_bundle(
            _BundleOpts(role="definition", module="D1", dep_instances=(d0.checked.instance.hex(),))
        )
    )
    src = Source("D2.lean", b"")
    art = Definition(
        ref=Ref("d2"),
        toolchain=_TOOLCHAIN,
        entrypoint="D2.lean",
        sources=(src,),
        dependencies=(Ref("d1"),),
    )
    policy = _ClosurePolicy(_FAKE_FP, _TOOLCHAIN, 16 * 1024 * 1024, 8 * 1024 * 1024)
    with _Workspace(tmp_path) as ws:
        req_miss = CheckRequest(
            art, (src,), (Binding(Ref("d1"), "dependency", d1.checked, d1.bundle),)
        )
        with pytest.raises(_ClosureError) as e_miss:
            _ClosureBuilder(policy, ws, _budget()).build(req_miss, ("D2",))
        assert e_miss.value.outcome == Incomplete("missing_ancestor_bundle")
    with _Workspace(tmp_path) as ws:
        coll_src = Source("d0.lean", b"")
        req_coll = CheckRequest(
            Definition(
                ref=Ref("d2"),
                toolchain=_TOOLCHAIN,
                entrypoint="d0.lean",
                sources=(coll_src,),
                dependencies=(Ref("d0"),),
            ),
            (coll_src,),
            (Binding(Ref("d0"), "dependency", d0.checked, d0.bundle),),
        )
        with pytest.raises(_ClosureError) as e_col:
            _ClosureBuilder(policy, ws, _budget()).build(req_coll, ("d0",))
        assert e_col.value.outcome == Rejected("module_collision")


def test_bundle_rejects_huge_json_int_without_value_error(tmp_path: Path) -> None:
    huge_manifest = b'{"a":' + b"9" * 5000 + b"}"
    raw = BUNDLE_MAGIC + struct.pack("!I", len(huge_manifest)) + huge_manifest
    with pytest.raises(BundleError, match="corrupt_bundle"):
        decode_bundle(
            raw, max_bundle_bytes=1024 * 1024, max_olean_bytes=512 * 1024, budget=_budget()
        )
    runner = _MockRunner(calls=[])
    checker = LeanArtifactChecker(
        LeanCheckerConfig(),
        _runner=runner,
        _workspace_base=tmp_path,
        _toolchain_info=_mock_toolchain(tmp_path),
    )
    src = Source("Main.lean", b"")
    req = CheckRequest(
        Definition(ref=Ref("d"), toolchain=_TOOLCHAIN, entrypoint="Main.lean", sources=(src,)),
        (src,),
        (),
    )
    assert checker.replay(req, Bundle(raw), budget=_budget()) == Rejected("corrupt_bundle")
    assert runner.calls == []


def test_parse_checker_response_rejects_huge_json_int_and_fifo(tmp_path: Path) -> None:
    huge_resp = tmp_path / "huge.json"
    huge_resp.write_bytes(b'{"ok":false,"code":"sorry_detected","n":' + b"9" * 5000 + b"}")
    assert parse_checker_response(huge_resp, root_dir=tmp_path, budget=_budget()) == Incomplete(
        "malformed_checker_response"
    )
    if not hasattr(os, "mkfifo"):
        return
    fifo = tmp_path / "hang.fifo"
    os.mkfifo(fifo)
    started = time.monotonic()
    with pytest.raises(_UntrustedFileError) as exc:
        read_untrusted_file_nofollow(fifo, root_dir=tmp_path, max_bytes=1024, budget=_budget())
    assert not exc.value.is_limit and exc.value.cause == "invalid_module"
    assert parse_checker_response(fifo, root_dir=tmp_path, budget=_budget()) == Incomplete(
        "malformed_checker_response"
    )
    assert time.monotonic() - started < 0.5


def test_closure_builder_rechecks_role_on_done_diamond_visit(tmp_path: Path) -> None:
    p3 = _checked_bundle(_make_bundle(_BundleOpts(role="proof", module="P3", declaration="lem3")))
    p3_hex = p3.checked.instance.hex()
    p2 = _checked_bundle(
        _make_bundle(
            _BundleOpts(role="proof", module="P2", declaration="lem2", dep_instances=(p3_hex,))
        )
    )
    df_cands = (
        _checked_bundle(
            _make_bundle(_BundleOpts(role="definition", module=f"DF{i}", dep_instances=(p3_hex,)))
        )
        for i in range(16)
    )
    d_forged = next(c for c in df_cands if c.checked.instance.hex() > p2.checked.instance.hex())
    assert p2.checked.instance.hex() < d_forged.checked.instance.hex()
    src = Source("Top.lean", b"")
    art = Proof(
        ref=Ref("top"),
        toolchain=_TOOLCHAIN,
        entrypoint="Top.lean",
        sources=(src,),
        declaration="top",
        dependencies=(Ref("p2"), Ref("df")),
    )
    inputs = (
        Binding(Ref("p2"), "dependency", p2.checked, p2.bundle),
        Binding(Ref("df"), "dependency", d_forged.checked, d_forged.bundle),
    )
    policy = _ClosurePolicy(_FAKE_FP, _TOOLCHAIN, 16 * 1024 * 1024, 8 * 1024 * 1024)
    with _Workspace(tmp_path) as ws, pytest.raises(_ClosureError) as exc:
        _ClosureBuilder(policy, ws, _budget()).build(
            CheckRequest(art, (src,), inputs, ancestors=(p3,)), ("Top",)
        )
    assert exc.value.outcome == Rejected("input_binding_mismatch")


def test_closure_builder_meters_repeated_done_diamond_visits(tmp_path: Path) -> None:
    nodes: list[CheckedBundle] = []
    for i in range(14):
        dep_hexes = tuple(n.checked.instance.hex() for n in nodes)
        nodes.append(
            _checked_bundle(
                _make_bundle(
                    _BundleOpts(role="definition", module=f"N{i}", dep_instances=dep_hexes)
                )
            )
        )
    top = nodes[-1]
    src = Source("Top.lean", b"")
    art = Definition(
        ref=Ref("top"),
        toolchain=_TOOLCHAIN,
        entrypoint="Top.lean",
        sources=(src,),
        dependencies=(Ref("n_top"),),
    )
    req = CheckRequest(
        art,
        (src,),
        (Binding(Ref("n_top"), "dependency", top.checked, top.bundle),),
        ancestors=tuple(nodes[:-1]),
    )
    policy = _ClosurePolicy(_FAKE_FP, _TOOLCHAIN, 16 * 1024 * 1024, 8 * 1024 * 1024)
    full_budget = _budget(work=100_000)
    with _Workspace(tmp_path) as ws:
        _ClosureBuilder(policy, ws, full_budget).build(req, ("Top",))
    total_work = full_budget._scopes[0].work_used
    assert total_work > 90
    with _Workspace(tmp_path) as ws, pytest.raises(BudgetExceeded) as exc:
        _ClosureBuilder(policy, ws, _budget(work=total_work - 1)).build(req, ("Top",))
    assert exc.value.cause == "work"


def test_parse_checker_response_contract(tmp_path: Path) -> None:
    ok_p = tmp_path / "ok.json"
    ok_p.write_text('{"ok": true, "axioms": []}\n', encoding="utf-8")
    assert parse_checker_response(ok_p, root_dir=tmp_path, budget=_budget()) == _CheckerAccepted()
    for code in sorted(_REJECTED_CODES):
        p = tmp_path / f"{code}.json"
        p.write_text(json.dumps({"ok": False, "code": code, "reason": "x"}), encoding="utf-8")
        assert parse_checker_response(p, root_dir=tmp_path, budget=_budget()) == _CheckerRejected(
            code=code, reason="x"
        )
    proto = tmp_path / "proto.json"
    proto.write_text('{"ok": false, "code": "invalid_request", "reason": "bad"}', encoding="utf-8")
    assert parse_checker_response(proto, root_dir=tmp_path, budget=_budget()) == Incomplete(
        "checker_protocol_error"
    )
    unknown = tmp_path / "unk.json"
    unknown.write_text('{"ok": false, "code": "not_in_set"}', encoding="utf-8")
    assert parse_checker_response(unknown, root_dir=tmp_path, budget=_budget()) == Incomplete(
        "malformed_checker_response"
    )


# ---------------------------------------------------------------------------
# Group 3: _runner.py with sys.executable (0 Lean dependency)
# ---------------------------------------------------------------------------


def _py_spec(
    args: tuple[str, ...],
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: float,
    max_output_bytes: int,
) -> _ProcessSpec:
    return _ProcessSpec(
        args=args,
        cwd=cwd,
        env=env,
        limits=_ResourceLimits(timeout_seconds=timeout_seconds, max_output_bytes=max_output_bytes),
        mounts=_SandboxMountSpec(exec_path=Path(args[0])),
    )


def test_runner_unavailable_and_clean_env_scrub(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _UNAVAILABLE_RUNNER.policy_tag == b"unavailable-v1"
    spec = _py_spec((sys.executable, "-c", "print('hi')"), tmp_path, {}, 5.0, 4096)
    unavail = _UNAVAILABLE_RUNNER.run(spec, budget=_budget())
    assert isinstance(unavail, _ProcessSandboxUnavailable) and unavail.detail
    monkeypatch.setenv("DN_TEST_SECRET_TOKEN", "top-secret-value")
    env = build_clean_env(
        lean_path="/lp", home_dir=tmp_path, tmp_dir=tmp_path, shared_lib_dir=tmp_path
    )
    assert "DN_TEST_SECRET_TOKEN" not in env
    runner = _BoundedSubprocessRunner()
    assert runner.policy_tag == b"unsandboxed-v1"
    cmd = (
        "import os, sys; "
        "print(os.environ.get('DN_TEST_SECRET_TOKEN', 'NONE')); "
        "print('err', file=sys.stderr)"
    )
    res = runner.run(
        _py_spec((sys.executable, "-c", cmd), tmp_path, env, 5.0, 4096), budget=_budget()
    )
    assert isinstance(res, _ProcessExited)
    assert res.returncode == 0 and b"NONE" in res.stdout and b"err" in res.stderr
    assert res.total_output_bytes > 0


def test_runner_output_bomb_spawn_error_and_memory_map(tmp_path: Path) -> None:
    runner = _BoundedSubprocessRunner()
    bomb = runner.run(
        _py_spec(
            (sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 200_000)"),
            tmp_path,
            build_clean_env(lean_path="", home_dir=tmp_path, tmp_dir=tmp_path),
            5.0,
            4096,
        ),
        budget=_budget(),
    )
    assert isinstance(bomb, _ProcessOutputExceeded)
    assert bomb.limit_bytes == 4096 and bomb.observed_bytes > 4096
    missing = runner.run(
        _py_spec(("/nonexistent/binary/dn_test",), tmp_path, {}, 5.0, 4096), budget=_budget()
    )
    assert isinstance(missing, _ProcessSpawnError) and missing.detail
    mem = _ProcessMemoryExceeded("oom")
    assert mem.detail == "oom"
    assert map_process_outcome(mem, non_zero=Rejected("compile_failed")) == Incomplete(
        "memory_limit"
    )
    assert map_process_outcome(
        _ProcessFileSizeExceeded(1024), non_zero=Rejected("compile_failed")
    ) == Incomplete("file_size_limit")
    assert map_process_outcome(
        _ProcessSignaled(9), non_zero=Rejected("compile_failed")
    ) == Incomplete("process_killed")


def test_runner_kills_process_group_and_respects_budget_deadline(tmp_path: Path) -> None:
    runner = _BoundedSubprocessRunner()
    pid_file = tmp_path / "grandchild.pid"
    script = (
        "import pathlib, subprocess, sys, time\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid))\n"
        "time.sleep(60)\n"
    )
    res = runner.run(
        _py_spec((sys.executable, "-c", script), tmp_path, {}, 0.4, 65536),
        budget=_budget(seconds=10.0),
    )
    assert isinstance(res, _ProcessTimedOut) and res.elapsed_seconds > 0.0
    gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 2.0
    alive = True
    while time.monotonic() < deadline:
        try:
            os.kill(gc_pid, 0)
            time.sleep(0.05)
        except ProcessLookupError:
            alive = False
            break
    assert not alive, f"grandchild PID {gc_pid} survived process-group kill!"
    with pytest.raises(BudgetExceeded) as exc:
        runner.run(
            _py_spec((sys.executable, "-c", "import time; time.sleep(5)"), tmp_path, {}, 5.0, 4096),
            budget=_budget(seconds=0.15),
        )
    assert exc.value.cause == "deadline"


# ---------------------------------------------------------------------------
# Group 4: Mock-runner LeanArtifactChecker tests (0 Lean dependency)
# ---------------------------------------------------------------------------


@dataclass
class _MockRunner:
    calls: list[tuple[str, ...]]
    fail_compile: bool = False
    fail_checker_code: str | None = None
    crash_checker: bool = False
    unpaired_sidecar: bool = False
    symlink_olean: bool = False
    sealed_bytes: bytes = _FAKE_SEALED
    type_repr: bytes = b"u=0;r=0\nconst(True,[])"
    custom_outcome: _ProcessOutcome | None = None

    @property
    def policy_tag(self) -> bytes:
        return b"mock-v1"

    def probe(self, *, budget: Budget) -> _ProcessSandboxUnavailable | None:
        budget.check()
        return None

    def run(self, spec: _ProcessSpec, *, budget: Budget) -> _ProcessOutcome:
        budget.charge(1)
        self.calls.append(spec.args)
        if self.custom_outcome is not None:
            return self.custom_outcome
        if "-o" in spec.args:
            return self._handle_compile(spec.args)
        return self._handle_checker(Path(spec.args[-1]))

    def _handle_compile(self, args: tuple[str, ...]) -> _ProcessOutcome:
        if self.fail_compile:
            return _ProcessExited(1, b"", b"syntax error", 12)
        out_path = Path(args[args.index("-o") + 1])
        if self.symlink_olean:
            target = out_path.parent / "real.olean"
            target.write_bytes(_FAKE_OLEAN)
            out_path.symlink_to(target)
        else:
            out_path.write_bytes(_FAKE_OLEAN)
        if self.unpaired_sidecar:
            out_path.with_name(out_path.name + ".server").write_bytes(b"only-server")
        return _ProcessExited(0, b"", b"", 0)

    def _handle_checker(self, req_path: Path) -> _ProcessOutcome:
        if self.crash_checker:
            return _ProcessExited(2, b"", b"segfault", 8)
        req = json.loads(req_path.read_text(encoding="utf-8"))
        resp_path = Path(req["response_path"])
        if self.fail_checker_code is not None:
            resp_path.write_text(
                json.dumps({"ok": False, "code": self.fail_checker_code, "reason": "mock"}),
                encoding="utf-8",
            )
            return _ProcessExited(0, b"", b"", 0)
        if "sealed_out_path" in req:
            Path(req["sealed_out_path"]).write_bytes(self.sealed_bytes)
        Path(req["type_repr_out_path"]).write_bytes(self.type_repr)
        resp_path.write_text('{"ok": true, "axioms": []}\n', encoding="utf-8")
        return _ProcessExited(0, b"", b"", 0)


def _mock_toolchain(tmp_path: Path) -> _ToolchainInfo:
    cdir = tmp_path / "mock_checker"
    cdir.mkdir(exist_ok=True)
    exe = cdir / "checker"
    exe.write_bytes(b"")
    lean = _DiscoveredLean("4.36.0", tmp_path, tmp_path, "/mock/lean")
    return _ToolchainInfo(lean, _NativeChecker(exe))


def test_toolchain_negative_discovery_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[str, ...]] = []

    class _FailProbeRunner:
        def run(self, spec: _HostCommandSpec, *, budget: Budget) -> _ProcessOutcome:
            budget.charge(1)
            calls.append(spec.args)
            return _ProcessSpawnError("not found")

    mgr = _ToolchainManager(
        LeanCheckerConfig(lean_binary="/nonexistent/lean", allow_unsandboxed=True),
        checker_source=b"",
        workspace_base=tmp_path,
    )
    monkeypatch.setattr(mgr, "_runner", _FailProbeRunner())
    for _ in range(5):
        with pytest.raises(_ToolchainError, match="toolchain_unavailable"):
            mgr.ensure(_budget())
    assert len(calls) == 1


class _ProbeCaptureRunner:
    def __init__(self, fake_sysroot: Path, *, fail: bool = False) -> None:
        self.fake_sysroot = fake_sysroot
        self.fail = fail
        self.specs: list[_HostCommandSpec] = []
        self.modes: list[int] = []

    def run(self, spec: _HostCommandSpec, *, budget: Budget) -> _ProcessOutcome:
        budget.charge(1)
        self.specs.append(spec)
        self.modes.append(stat.S_IMODE(spec.cwd.stat().st_mode))
        if self.fail:
            return _ProcessSpawnError("missing lean")
        flag = spec.args[1]
        if flag == "--version":
            return _ProcessExited(0, b"Lean (version 4.36.0, test)\n", b"", 27)
        if flag == "--print-prefix":
            return _ProcessExited(0, f"{self.fake_sysroot}\n".encode(), b"", 10)
        return _ProcessExited(0, f"{self.fake_sysroot / 'lib' / 'lean'}\n".encode(), b"", 10)


def test_toolchain_discovery_uses_private_cwd_and_preserves_elan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_sysroot = tmp_path / "sysroot"
    (fake_sysroot / "bin").mkdir(parents=True)
    (fake_sysroot / "lib" / "lean").mkdir(parents=True)
    (fake_sysroot / "bin" / "lean").write_bytes(b"")
    custom_elan = tmp_path / "custom_elan"
    custom_elan.mkdir()
    (custom_elan / "settings.toml").write_text(
        'default_toolchain = "leanprover/lean4:v4.36.0"\n', encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ELAN_TOOLCHAIN", raising=False)
    monkeypatch.setenv("ELAN_HOME", "custom_elan")
    mgr = _ToolchainManager(
        LeanCheckerConfig(lean_binary="lean", allow_unsandboxed=True),
        checker_source=b"",
        workspace_base=None,
    )
    spy = _ProbeCaptureRunner(fake_sysroot)
    monkeypatch.setattr(mgr, "_runner", spy)
    assert mgr._ensure_discovered(_budget()).version == "4.36.0"
    probe_cwd = spy.specs[0].cwd
    assert probe_cwd != Path(tempfile.gettempdir()).resolve() and not probe_cwd.exists()
    assert spy.modes == [0o700, 0o700, 0o700]
    for spec in spy.specs:
        assert spec.cwd == probe_cwd and spec.env["HOME"] == str(probe_cwd)
        assert spec.env["ELAN_HOME"] == str(custom_elan.resolve())
        assert spec.env["ELAN_TOOLCHAIN"] == "leanprover/lean4:v4.36.0"
        assert spec.env["ELAN_OFFLINE"] == "1"


def test_toolchain_discovery_falls_back_to_home_elan_and_cleans_on_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "fake_home"
    (fake_home / ".elan").mkdir(parents=True)
    (fake_home / ".elan" / "settings.toml").write_text(
        'default_toolchain = "leanprover/lean4:v4.36.0"\n', encoding="utf-8"
    )
    monkeypatch.delenv("ELAN_HOME", raising=False)
    monkeypatch.setenv("ELAN_TOOLCHAIN", "leanprover/lean4:override")
    monkeypatch.setenv("HOME", str(fake_home))
    err_mgr = _ToolchainManager(
        LeanCheckerConfig(lean_binary="lean", allow_unsandboxed=True),
        checker_source=b"",
        workspace_base=tmp_path,
    )
    spy = _ProbeCaptureRunner(tmp_path, fail=True)
    monkeypatch.setattr(err_mgr, "_runner", spy)
    with pytest.raises(_ToolchainError, match="toolchain_unavailable"):
        err_mgr._ensure_discovered(_budget())
    assert len(spy.specs) == 1 and spy.modes == [0o700]
    assert spy.specs[0].env["ELAN_HOME"] == str((fake_home / ".elan").resolve())
    assert spy.specs[0].env["ELAN_TOOLCHAIN"] == "leanprover/lean4:override"
    assert spy.specs[0].env["ELAN_OFFLINE"] == "1"
    assert not spy.specs[0].cwd.exists()


def test_checker_logs_actionable_warnings_with_canonical_causes(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    unavail = LeanArtifactChecker(
        LeanCheckerConfig(lean_binary="/nonexistent/lean"),
        _runner=_UNAVAILABLE_RUNNER,
        _workspace_base=tmp_path,
    )
    with caplog.at_level(logging.WARNING):
        res_sb = unavail.warm_up(budget=_budget())
    assert res_sb == Incomplete("sandbox_unavailable")
    assert any(
        "sandbox_unavailable" in r.message and "allow_unsandboxed" in r.message
        for r in caplog.records
    )
    caplog.clear()
    missing_tc = LeanArtifactChecker(
        LeanCheckerConfig(lean_binary="/nonexistent/lean_bin", allow_unsandboxed=True),
        _runner=_MockRunner(calls=[]),
        _workspace_base=tmp_path,
    )
    monkeypatch.setattr(
        missing_tc._toolchain,
        "_runner",
        type(
            "_SpawnFail",
            (),
            {
                "run": staticmethod(
                    lambda _s, *, budget: (budget.charge(1), _ProcessSpawnError("no such file"))[1]
                )
            },
        )(),
    )
    with caplog.at_level(logging.WARNING):
        res_tc = missing_tc.warm_up(budget=_budget())
    assert res_tc == Incomplete("toolchain_unavailable")
    assert any(
        "toolchain_unavailable" in r.message and "no such file" in r.message for r in caplog.records
    )


def test_toolchain_native_timeout_skips_interpreted_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    native_calls: list[tuple[str, ...]] = []
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "leanc").write_bytes(b"")

    class _TimeoutRunner:
        def run(self, spec: _HostCommandSpec, *, budget: Budget) -> _ProcessOutcome:
            budget.charge(1)
            native_calls.append(spec.args)
            return _ProcessTimedOut(60.0)

    mgr = _ToolchainManager(
        LeanCheckerConfig(lean_binary="/fake/lean", allow_unsandboxed=True),
        checker_source=b"",
        workspace_base=tmp_path,
    )
    monkeypatch.setattr(mgr, "_runner", _TimeoutRunner())
    mgr._discovered = _DiscoveredLean("4.36.0", tmp_path, tmp_path, "/fake/lean")
    with pytest.raises(_ToolchainError, match="timeout"):
        mgr.ensure(_budget())
    assert len(native_calls) == 1


def test_toolchain_noexec_mount_falls_back_to_interpreted_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[str, ...]] = []
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "leanc").write_bytes(b"")

    class _OkRunner:
        def run(self, spec: _HostCommandSpec, *, budget: Budget) -> _ProcessOutcome:
            budget.charge(1)
            calls.append(spec.args)
            return _ProcessExited(0, b"", b"", 0)

    @dataclass(frozen=True, slots=True)
    class _FakeStatVfs:
        f_flag: int

    monkeypatch.setattr(os, "ST_NOEXEC", 8, raising=False)
    monkeypatch.setattr(os, "statvfs", lambda _p: _FakeStatVfs(f_flag=8))
    mgr = _ToolchainManager(
        LeanCheckerConfig(lean_binary="/fake/lean", allow_unsandboxed=True),
        checker_source=b"",
        workspace_base=tmp_path,
    )
    monkeypatch.setattr(mgr, "_runner", _OkRunner())
    mgr._discovered = _DiscoveredLean("4.36.0", tmp_path, tmp_path, "/fake/lean")
    info = mgr.ensure(_budget())
    try:
        assert isinstance(info.checker, _InterpretedChecker)
        assert info.checker.path.is_file()
        assert len(calls) == 1 and "-o" in calls[0]
        assert not any("leanc" in arg for call in calls for arg in call)
    finally:
        mgr.close()


def test_toolchain_unexecutable_native_binary_falls_back_to_interpreted_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[str, ...]] = []
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "leanc").write_bytes(b"")

    class _EaccesSmokeRunner:
        def run(self, spec: _HostCommandSpec, *, budget: Budget) -> _ProcessOutcome:
            budget.charge(1)
            calls.append(spec.args)
            if "-o" in spec.args and "leanc" in spec.args[0]:
                out_path = Path(spec.args[spec.args.index("-o") + 1])
                out_path.write_bytes(b"#!/bin/sh\n")
                out_path.chmod(0o700)
                return _ProcessExited(0, b"", b"", 0)
            if spec.args[0].endswith("discovery_verify_checker"):
                return _ProcessSpawnError("Permission denied")
            return _ProcessExited(0, b"", b"", 0)

    mgr = _ToolchainManager(
        LeanCheckerConfig(lean_binary="/fake/lean", allow_unsandboxed=True),
        checker_source=b"",
        workspace_base=tmp_path,
    )
    monkeypatch.setattr(mgr, "_runner", _EaccesSmokeRunner())
    mgr._discovered = _DiscoveredLean("4.36.0", tmp_path, tmp_path, "/fake/lean")
    info = mgr.ensure(_budget())
    try:
        assert isinstance(info.checker, _InterpretedChecker)
        assert not (info.checker_dir / "discovery_verify_checker").exists()
        assert any(call[0].endswith("discovery_verify_checker") for call in calls)
        assert any("-o" in call and call[-1].endswith("Checker.lean") for call in calls)
    finally:
        mgr.close()


def test_warm_up_fail_closed_closed_and_config_utf8_guard(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="lean_binary"):
        LeanCheckerConfig(lean_binary="\ud800")
    fail_closed = LeanArtifactChecker(LeanCheckerConfig(), _runner=_UNAVAILABLE_RUNNER)
    assert fail_closed.warm_up(budget=_budget()) == Incomplete("sandbox_unavailable")
    ready = LeanArtifactChecker(
        LeanCheckerConfig(),
        _runner=_MockRunner(calls=[]),
        _workspace_base=tmp_path,
        _toolchain_info=_mock_toolchain(tmp_path),
    )
    assert ready.warm_up(budget=_budget()) is None
    assert ready.warm_up(budget=_budget()) is None
    ready.close()
    with pytest.raises(RuntimeError, match="closed"):
        ready.warm_up(budget=_budget())


def test_mock_compile_replay_zero_compile_and_heartbeat_scaling(tmp_path: Path) -> None:
    runner = _MockRunner(calls=[])
    cfg = LeanCheckerConfig(max_heartbeats=500_000)
    checker = LeanArtifactChecker(
        cfg, _runner=runner, _workspace_base=tmp_path, _toolchain_info=_mock_toolchain(tmp_path)
    )
    src = Source("Main.lean", b"theorem c : True := by sorry\n")
    art = Claim(
        ref=Ref("c"), toolchain=_TOOLCHAIN, entrypoint="Main.lean", sources=(src,), declaration="c"
    )
    req = CheckRequest(art, (src,), ())
    res = checker.compile_and_check(req, budget=_budget())
    assert isinstance(res, CheckedBundle)
    assert len(runner.calls) == 2 and "maxHeartbeats=500" in runner.calls[0]
    runner.calls.clear()
    rep = checker.replay(req, res.bundle, budget=_budget())
    assert rep == res.checked and len(runner.calls) == 1 and "-o" not in runner.calls[0]


def test_mock_replay_corrupt_forged_sealed_and_policy_mismatch(tmp_path: Path) -> None:
    runner = _MockRunner(calls=[])
    tc = _mock_toolchain(tmp_path)
    checker = LeanArtifactChecker(
        LeanCheckerConfig(), _runner=runner, _workspace_base=tmp_path, _toolchain_info=tc
    )
    src = Source("Main.lean", b"")
    art = Claim(
        ref=Ref("c"), toolchain=_TOOLCHAIN, entrypoint="Main.lean", sources=(src,), declaration="c"
    )
    req = CheckRequest(art, (src,), ())
    res = checker.compile_and_check(req, budget=_budget())
    assert isinstance(res, CheckedBundle)
    runner.calls.clear()
    assert checker.replay(req, Bundle(b"garbage"), budget=_budget()) == Rejected("corrupt_bundle")
    assert runner.calls == []
    runner.sealed_bytes = OLEAN_MAGIC + b"\x99" * 27
    assert checker.replay(req, res.bundle, budget=_budget()) == Rejected("sealed_mismatch")
    other = LeanArtifactChecker(
        LeanCheckerConfig(max_rec_depth=512),
        _runner=runner,
        _workspace_base=tmp_path,
        _toolchain_info=tc,
    )
    assert other.replay(req, res.bundle, budget=_budget()) == Rejected("policy_mismatch")


def test_mock_failure_mappings_and_closed_lifecycle(tmp_path: Path) -> None:
    tc = _mock_toolchain(tmp_path)
    src = Source("Main.lean", b"")
    art = Definition(ref=Ref("d"), toolchain=_TOOLCHAIN, entrypoint="Main.lean", sources=(src,))
    req = CheckRequest(art, (src,), ())
    cases: list[tuple[dict[str, object], Rejected | Incomplete]] = [
        ({"fail_compile": True}, Rejected("compile_failed")),
        ({"crash_checker": True}, Incomplete("checker_crashed")),
        ({"fail_checker_code": "sorry_detected"}, Rejected("sorry_detected")),
        ({"unpaired_sidecar": True}, Rejected("invalid_module")),
        ({"symlink_olean": True}, Rejected("invalid_module")),
        ({"custom_outcome": _ProcessTimedOut(1.0)}, Incomplete("timeout")),
    ]
    for kwargs, expected in cases:
        runner = _MockRunner(calls=[], **kwargs)  # type: ignore[arg-type]
        checker = LeanArtifactChecker(
            LeanCheckerConfig(), _runner=runner, _workspace_base=tmp_path, _toolchain_info=tc
        )
        assert checker.compile_and_check(req, budget=_budget()) == expected
    checker = LeanArtifactChecker(
        LeanCheckerConfig(),
        _runner=_MockRunner(calls=[]),
        _workspace_base=tmp_path,
        _toolchain_info=tc,
    )
    checker.close()
    checker.close()
    with pytest.raises(RuntimeError):
        checker.compile_and_check(req, budget=_budget())
    with pytest.raises(RuntimeError):
        checker.replay(req, Bundle(b""), budget=_budget())


# ---------------------------------------------------------------------------
# Group 5: Config validation, static fingerprint, -I -S isolation, open_session
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {"lean_binary": "   "},
        {"lean_binary": "lean\x00x"},
        {"timeout_seconds": 0.0},
        {"timeout_seconds": float("nan")},
        {"timeout_seconds": True},
        {"max_output_bytes": 0},
        {"max_output_bytes": False},
        {"max_heartbeats": -1},
        {"max_rec_depth": 63},
        {"max_olean_bytes": 200, "max_bundle_bytes": 100},
    ],
)
def test_config_validation_rejects_invalid_values(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        LeanCheckerConfig(**kwargs)  # type: ignore[arg-type]


def test_static_policy_fingerprint_and_fail_closed_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("discovery_net.verification.lean._sandbox.shutil.which", lambda _n: None)
    c1 = LeanArtifactChecker(
        LeanCheckerConfig(lean_binary="/nonexistent/lean", timeout_seconds=5.0)
    )
    c2 = LeanArtifactChecker(
        LeanCheckerConfig(
            lean_binary="/other/lean",
            checker_cache_dir=Path("/unused/checker"),
            timeout_seconds=99.0,
            max_output_bytes=1234,
            sandbox=SandboxConfig(
                memory_max_bytes=512 * 1024 * 1024,
                max_tmpfs_bytes=32 * 1024 * 1024,
                max_pids=16,
                max_file_size_bytes=64 * 1024 * 1024,
            ),
        )
    )
    c3 = LeanArtifactChecker(LeanCheckerConfig(max_heartbeats=123_456))
    c4 = LeanArtifactChecker(LeanCheckerConfig(allow_unsandboxed=True))
    assert len(c1.policy_fingerprint) == 32
    assert c1.policy_fingerprint == c2.policy_fingerprint
    assert c1.policy_fingerprint != c3.policy_fingerprint
    assert c1.policy_fingerprint != c4.policy_fingerprint
    assert normalize_toolchain_version("leanprover/lean4:v4.36.0") == "4.36.0"
    src = Source("Main.lean", b"")
    req = CheckRequest(
        Definition(ref=Ref("d"), toolchain=_TOOLCHAIN, entrypoint="Main.lean", sources=(src,)),
        (src,),
        (),
    )
    assert c1.compile_and_check(req, budget=_budget()) == Incomplete("sandbox_unavailable")
    assert c1.replay(req, Bundle(b"x"), budget=_budget()) == Incomplete("sandbox_unavailable")


def _assert_file_imports_allowed(py_file: Path, allowed: tuple[str, ...]) -> None:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(a.name.split(".")[0] in sys.stdlib_module_names for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level > 0:
            res = resolve_name(
                "." * node.level + (node.module or ""), "discovery_net.verification.lean"
            )
            assert any(res == p or res.startswith(p + ".") for p in allowed)


def _assert_os_limits_pure_leaf(os_limits_path: Path) -> None:
    tree = ast.parse(os_limits_path.read_text(encoding="utf-8"), filename=str(os_limits_path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(
                a.name != "logging" and not a.name.startswith("logging.") for a in node.names
            )
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module != "logging"
            assert node.module is None or not node.module.startswith("discovery_net")


def test_lean_import_allowlist_and_stdlib_only_isolation() -> None:
    lean_dir = Path(__file__).resolve().parents[1] / "src/discovery_net/verification/lean"
    allowed = (
        "discovery_net.verification.lean",
        "discovery_net.verification._lean_syntax",
        "discovery_net.verification.models",
        "discovery_net.verification.budget",
        "discovery_net.verification.checking.backends",
    )
    for py_file in sorted(lean_dir.glob("*.py")):
        _assert_file_imports_allowed(py_file, allowed)
    _assert_os_limits_pure_leaf(lean_dir / "_os_limits.py")
    src_root = Path(__file__).resolve().parents[1] / "src"
    script = (
        "import sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import discovery_net.verification\n"
        "import discovery_net.verification.lean\n"
        "import discovery_net.verification.storage\n"
        "bad = [m for m in sys.modules if m.startswith('discovery_net.') "
        "and not m.startswith('discovery_net.verification')]\n"
        "assert not bad, bad\n"
        "from discovery_net.verification.lean import (\n"
        "    LeanArtifactChecker,\n"
        "    LeanCheckerConfig,\n"
        "    SandboxConfig,\n"
        ")\n"
        "assert len(\n"
        "    LeanArtifactChecker(LeanCheckerConfig(sandbox=SandboxConfig())).policy_fingerprint\n"
        ") == 32\n"
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-c", script, str(src_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"


def test_open_session_reuse_replay_and_rebuild_with_mock_checker(tmp_path: Path) -> None:
    runner = _MockRunner(calls=[])
    checker = LeanArtifactChecker(
        LeanCheckerConfig(),
        _runner=runner,
        _workspace_base=tmp_path,
        _toolchain_info=_mock_toolchain(tmp_path),
    )
    store = MemoryCheckStore(max_bytes=16 * 1024 * 1024, max_entries=64)
    src = Source("Main.lean", b"def x := 1\n")
    art = Definition(ref=Ref("d"), toolchain=_TOOLCHAIN, entrypoint="Main.lean", sources=(src,))
    with open_session(checker=checker, store=store, budget=_budget()) as sess:
        r1 = sess.resolve(art, (src,), policy="reuse", budget=_budget())
        assert isinstance(r1, Checked) and len(runner.calls) == 2
    runner.calls.clear()
    with open_session(checker=checker, store=store, budget=_budget()) as sess:
        r2 = sess.resolve(art, (src,), policy="replay", budget=_budget())
        assert r2 == r1 and len(runner.calls) == 1 and "-o" not in runner.calls[0]


# ---------------------------------------------------------------------------
# Group 6: Live Lean 4.36.0 end-to-end & soundness red-team
# ---------------------------------------------------------------------------


@requires_lean_436
def test_live_bundled_checker_compiles_without_warnings(tmp_path: Path) -> None:
    assert _LEAN_436_BIN is not None
    source = tmp_path / "DiscoveryVerify.lean"
    source.write_bytes(load_checker_source())
    subprocess.run(
        [_LEAN_436_BIN, "-DwarningAsError=true", source.name], cwd=tmp_path, check=True, timeout=60
    )


@pytest.fixture(scope="module")
def live_checker() -> Iterator[LeanArtifactChecker]:
    if _LEAN_436_BIN is None:
        pytest.skip("Pinned Lean 4.36.0 toolchain not installed")
    cfg = LeanCheckerConfig(lean_binary=_LEAN_436_BIN, timeout_seconds=30.0)
    with LeanArtifactChecker(cfg) as checker:
        yield checker


def _live_proof_req(
    name: str, code: str, decl: str = "bad", path: str | None = None
) -> CheckRequest:
    rel = path if path is not None else f"Red/{name}.lean"
    src = Source(rel, code.encode())
    art = Proof(
        ref=Ref(name), toolchain=_TOOLCHAIN, entrypoint=rel, sources=(src,), declaration=decl
    )
    return CheckRequest(art, (src,), ())


def _compile_def(checker: LeanArtifactChecker, name: str, path: str, code: bytes) -> CheckedBundle:
    src = Source(path, code)
    art = Definition(ref=Ref(name), toolchain=_TOOLCHAIN, entrypoint=path, sources=(src,))
    res = checker.compile_and_check(CheckRequest(art, (src,), ()), budget=_budget())
    assert isinstance(res, CheckedBundle), res
    return res


def _compile_claim(
    checker: LeanArtifactChecker, name: str, path: str, code: bytes, decl: str
) -> CheckedBundle:
    src = Source(path, code)
    art = Claim(
        ref=Ref(name), toolchain=_TOOLCHAIN, entrypoint=path, sources=(src,), declaration=decl
    )
    res = checker.compile_and_check(CheckRequest(art, (src,), ()), budget=_budget())
    assert isinstance(res, CheckedBundle), res
    return res


@requires_lean_436
def test_live_all_five_roles_and_kahn_entrypoint(live_checker: LeanArtifactChecker) -> None:
    d_res = _compile_def(live_checker, "d", "Defs.lean", b"def dbl (n : Nat) : Nat := n + n\n")
    c_src = Source("Main.lean", b"import Defs\ntheorem goal : dbl 2 = 4 := by sorry\n")
    c_req = CheckRequest(
        Claim(
            ref=Ref("c"),
            toolchain=_TOOLCHAIN,
            entrypoint="Main.lean",
            sources=(c_src,),
            declaration="goal",
            dependencies=(Ref("d"),),
        ),
        (c_src,),
        (Binding(Ref("d"), "dependency", d_res.checked, d_res.bundle),),
    )
    c_res = live_checker.compile_and_check(c_req, budget=_budget())
    assert isinstance(c_res, CheckedBundle)
    pa = Source("A.lean", b"import Defs\ntheorem pf : dbl 2 = 4 := rfl\n")
    pz = Source("Z.lean", b"def unusedHelper : Nat := 7\n")
    p_req = CheckRequest(
        Proof(
            ref=Ref("p"),
            toolchain=_TOOLCHAIN,
            entrypoint="A.lean",
            sources=(pa, pz),
            declaration="pf",
            dependencies=(Ref("d"),),
            target=Ref("c"),
        ),
        (pa, pz),
        (
            Binding(Ref("d"), "dependency", d_res.checked, d_res.bundle),
            Binding(Ref("c"), "target", c_res.checked, c_res.bundle),
        ),
    )
    assert isinstance(live_checker.compile_and_check(p_req, budget=_budget()), CheckedBundle)


@requires_lean_436
def test_live_axiom_and_refutation(live_checker: LeanArtifactChecker) -> None:
    a_src = Source("Post.lean", b"axiom falseAx : False\n")
    a_req = CheckRequest(
        Axiom(
            ref=Ref("a"),
            toolchain=_TOOLCHAIN,
            entrypoint="Post.lean",
            sources=(a_src,),
            declaration="falseAx",
        ),
        (a_src,),
        (),
    )
    a_res = live_checker.compile_and_check(a_req, budget=_budget())
    assert isinstance(a_res, CheckedBundle)
    assert live_checker.replay(a_req, a_res.bundle, budget=_budget()) == a_res.checked
    r_src = Source("Refute.lean", b"theorem refAx : False -> False := id\n")
    r_req = CheckRequest(
        Refutation(
            ref=Ref("r"),
            toolchain=_TOOLCHAIN,
            entrypoint="Refute.lean",
            sources=(r_src,),
            declaration="refAx",
            target=Ref("a"),
        ),
        (r_src,),
        (Binding(Ref("a"), "target", a_res.checked, a_res.bundle),),
    )
    assert isinstance(live_checker.compile_and_check(r_req, budget=_budget()), CheckedBundle)


def _proof_against(
    name: str, code: bytes, decl: str, target_ref: Ref, target: CheckedBundle
) -> CheckRequest:
    path = f"{name}.lean"
    src = Source(path, code)
    art = Proof(
        ref=Ref(name),
        toolchain=_TOOLCHAIN,
        entrypoint=path,
        sources=(src,),
        declaration=decl,
        target=target_ref,
    )
    return CheckRequest(
        art, (src,), (Binding(target_ref, "target", target.checked, target.bundle),)
    )


@requires_lean_436
def test_live_universe_poly_alpha_binder_invariance(live_checker: LeanArtifactChecker) -> None:
    s1 = "theorem idP.{u, v} (A : Type u) (B : Type v) (a : A) (_ : B) : a = a := rfl\n"
    s2 = "theorem idQ.{b, a} {X : Type a} {Y : Type b} (x : X) (_ : Y) : x = x := rfl\n"
    c_res = _compile_claim(
        live_checker,
        "c",
        "C.lean",
        b"theorem idC.{w, z} (P : Type w) (Q : Type z) (p : P) (_ : Q) : p = p := by sorry\n",
        "idC",
    )
    r1 = live_checker.compile_and_check(
        _live_proof_req("p1", s1, decl="idP", path="P1.lean"), budget=_budget()
    )
    r2 = live_checker.compile_and_check(
        _live_proof_req("p2", s2, decl="idQ", path="P2.lean"), budget=_budget()
    )
    assert isinstance(r1, CheckedBundle) and isinstance(r2, CheckedBundle)
    assert r1.checked.checked_type == r2.checked.checked_type
    p_tgt = live_checker.compile_and_check(
        _proof_against("Pt2", s2.encode(), "idQ", Ref("c"), c_res), budget=_budget()
    )
    assert isinstance(p_tgt, CheckedBundle)


@requires_lean_436
def test_live_terminating_rec_and_module_sidecars(live_checker: LeanArtifactChecker) -> None:
    rec_code = (
        "def fact : Nat -> Nat | 0 => 1 | n + 1 => (n + 1) * fact n\n"
        "theorem f3 : fact 3 = 6 := rfl\n"
    )
    assert isinstance(
        live_checker.compile_and_check(
            _live_proof_req("Rec", rec_code, decl="f3"), budget=_budget()
        ),
        CheckedBundle,
    )
    d_res = _compile_def(
        live_checker,
        "md",
        "Mod/Defs.lean",
        b"module\n\n@[expose] public def trip (n : Nat) : Nat := n + n + n\n",
    )
    dec = decode_bundle(
        d_res.bundle, max_bundle_bytes=1024 * 1024, max_olean_bytes=1024 * 1024, budget=_budget()
    )
    assert dec.entry_for("self_server", "Mod.Defs") is not None
    assert dec.entry_for("self_private", "Mod.Defs") is not None
    p_src = Source(
        "Mod/Pf.lean",
        b"module\n\npublic import Mod.Defs\n\npublic theorem t3 : trip 2 = 6 := rfl\n",
    )
    p_art = Proof(
        ref=Ref("mp"),
        toolchain=_TOOLCHAIN,
        entrypoint="Mod/Pf.lean",
        sources=(p_src,),
        declaration="t3",
        dependencies=(Ref("md"),),
    )
    p_req = CheckRequest(
        p_art, (p_src,), (Binding(Ref("md"), "dependency", d_res.checked, d_res.bundle),)
    )
    p_res = live_checker.compile_and_check(p_req, budget=_budget())
    assert isinstance(p_res, CheckedBundle)
    assert live_checker.replay(p_req, p_res.bundle, budget=_budget()) == p_res.checked


@requires_lean_436
def test_live_module_attacks(live_checker: LeanArtifactChecker) -> None:
    assert live_checker.compile_and_check(
        _live_proof_req("ModSorry", "module\n\npublic theorem bad : False := by sorry\n"),
        budget=_budget(),
    ) == Rejected("sorry_detected")
    assert live_checker.compile_and_check(
        _live_proof_req(
            "ModLean", "module\n\nimport Lean\n\npublic theorem bad : True := trivial\n"
        ),
        budget=_budget(),
    ) == Rejected("disallowed_import")


def _def_node(
    name: str, path: str, code: bytes, deps: tuple[Ref, ...] = ()
) -> tuple[Definition, tuple[Source, ...]]:
    src = Source(path, code)
    return Definition(
        ref=Ref(name), toolchain=_TOOLCHAIN, entrypoint=path, sources=(src,), dependencies=deps
    ), (src,)


def _chain_defs() -> list[tuple[Definition | Axiom | Proof, tuple[Source, ...]]]:
    sa = Source("AssumpA.lean", b"import D1\naxiom hypA : inc1 = 3\n")
    ax = Axiom(
        ref=Ref("ax"),
        toolchain=_TOOLCHAIN,
        entrypoint=sa.path,
        sources=(sa,),
        declaration="hypA",
        dependencies=(Ref("d1"),),
    )
    return [
        _def_node("d0", "D0.lean", b"def baseN : Nat := 2\n"),
        _def_node("d1", "D1.lean", b"import D0\ndef inc1 : Nat := baseN + 1\n", (Ref("d0"),)),
        _def_node("d2", "D2.lean", b"import D0\ndef inc2 : Nat := baseN + 2\n", (Ref("d0"),)),
        (ax, (sa,)),
    ]


def _build_4deep_diamond_chain() -> tuple[
    list[tuple[Definition | Axiom | Proof, tuple[Source, ...]]], Proof, tuple[Source, ...]
]:
    sp2 = Source("P2.lean", b"import D1\nimport AssumpA\ntheorem lem2 : inc1 = 3 := hypA\n")
    sp1 = Source(
        "P1.lean", b"import D2\nimport P2\ntheorem top1 : inc1 + inc2 = 7 := by rw [lem2]; rfl\n"
    )
    p2 = Proof(
        ref=Ref("p2"),
        toolchain=_TOOLCHAIN,
        entrypoint=sp2.path,
        sources=(sp2,),
        declaration="lem2",
        dependencies=(Ref("d1"),),
        assumptions=(Ref("ax"),),
    )
    p1 = Proof(
        ref=Ref("p1"),
        toolchain=_TOOLCHAIN,
        entrypoint=sp1.path,
        sources=(sp1,),
        declaration="top1",
        dependencies=(Ref("d2"), Ref("p2")),
    )
    return [*_chain_defs(), (p2, (sp2,))], p1, (sp1,)


@requires_lean_436
def test_live_open_session_4deep_chain_assumptions_and_diamond(
    live_checker: LeanArtifactChecker,
) -> None:
    store = MemoryCheckStore(max_bytes=64 * 1024 * 1024, max_entries=128)
    chain, p1, p1_order = _build_4deep_diamond_chain()
    with open_session(checker=live_checker, store=store, budget=_budget()) as sess:
        for art, order in chain:
            assert isinstance(sess.resolve(art, order, policy="reuse", budget=_budget()), Checked)
        res_p1 = sess.resolve(p1, p1_order, policy="reuse", budget=_budget())
        assert isinstance(res_p1, Checked)
    with open_session(checker=live_checker, store=store, budget=_budget()) as sess:
        for art, order in chain:
            assert isinstance(sess.resolve(art, order, policy="reuse", budget=_budget()), Checked)
        assert sess.resolve(p1, p1_order, policy="replay", budget=_budget()) == res_p1


@requires_lean_436
@pytest.mark.parametrize(
    ("name", "code", "decl", "expected"),
    [
        ("sorry", "theorem bad : False := by sorry\n", "bad", "sorry_detected"),
        ("admit", "theorem bad : False := by admit\n", "bad", "sorry_detected"),
        (
            "custom_ax",
            "axiom boom : False\ntheorem bad : False := boom\n",
            "bad",
            "unexpected_axiom_declaration",
        ),
        (
            "unsafe_def",
            "unsafe def u : Nat := 0\ntheorem bad : True := trivial\n",
            "bad",
            "unsafe_constant",
        ),
        (
            "partial_def",
            "partial def loop (n : Nat) : Nat := loop n\ntheorem bad : True := trivial\n",
            "bad",
            "opaque_or_quot",
        ),
        (
            "opaque_def",
            "opaque op : Nat := 1\ntheorem bad : True := trivial\n",
            "bad",
            "opaque_or_quot",
        ),
        (
            "native_decide",
            "theorem bad : 2 + 2 = 4 := by native_decide\n",
            "bad",
            "unexpected_axiom_declaration",
        ),
        (
            "extern_attr",
            '@[extern "puts"] opaque extFn : String -> IO UInt32\ntheorem bad : True := trivial\n',
            "bad",
            "forbidden_extension",
        ),
        (
            "impl_by",
            "def f (n : Nat) : Nat := n\ndef g (n : Nat) : Nat := n + 1\n"
            "attribute [implemented_by g] f\ntheorem bad : True := trivial\n",
            "bad",
            "forbidden_extension",
        ),
        (
            "csimp",
            "def c1 (n : Nat) : Nat := n\ndef c2 (n : Nat) : Nat := n\n"
            "@[csimp] theorem cEq : @c1 = @c2 := rfl\ntheorem bad : True := trivial\n",
            "bad",
            "forbidden_extension",
        ),
        ("import_lean", "import Lean\ntheorem bad : True := trivial\n", "bad", "disallowed_import"),
        ("not_prop", "def bad : Nat := 42\n", "bad", "not_a_prop"),
        (
            "unsafe_rec_target",
            "def f : Nat -> Nat | 0 => 0 | n + 1 => f n\n",
            "f._unsafe_rec",
            "invalid_declaration_kind",
        ),
    ],
)
def test_live_soundness_red_team_matrix(
    live_checker: LeanArtifactChecker, name: str, code: str, decl: str, expected: str
) -> None:
    res = live_checker.compile_and_check(_live_proof_req(name, code, decl=decl), budget=_budget())
    assert res == Rejected(expected), f"{name}: got {res}"


@requires_lean_436
def test_live_init_hook_and_statement_kind_rules(
    live_checker: LeanArtifactChecker, tmp_path: Path
) -> None:
    sentinel = tmp_path / "pwned.txt"
    init_code = (
        f'initialize _p : Unit <- IO.FS.writeFile "{sentinel}" "pwn"\n'
        "theorem bad : True := trivial\n"
    )
    assert live_checker.compile_and_check(
        _live_proof_req("InitHook", init_code), budget=_budget()
    ) == Rejected("forbidden_extension")
    assert not sentinel.exists()
    bad_claim = Source(
        "BadC.lean", b"def evil : Prop := by sorry\ntheorem goal : evil := by sorry\n"
    )
    claim_art = Claim(
        ref=Ref("bc"),
        toolchain=_TOOLCHAIN,
        entrypoint="BadC.lean",
        sources=(bad_claim,),
        declaration="goal",
    )
    assert live_checker.compile_and_check(
        CheckRequest(claim_art, (bad_claim,), ()), budget=_budget()
    ) == Rejected("sorry_detected")
    thm_ax = Source("ThmAx.lean", b"theorem notAx : True := trivial\n")
    ax_art = Axiom(
        ref=Ref("ta"),
        toolchain=_TOOLCHAIN,
        entrypoint="ThmAx.lean",
        sources=(thm_ax,),
        declaration="notAx",
    )
    assert live_checker.compile_and_check(
        CheckRequest(ax_art, (thm_ax,), ()), budget=_budget()
    ) == Rejected("invalid_declaration_kind")


@requires_lean_436
def test_live_proof_cannot_target_axiom_and_shadowed_nat(live_checker: LeanArtifactChecker) -> None:
    ax_src = Source("RealAx.lean", b"axiom realAx : True\n")
    ax_art = Axiom(
        ref=Ref("ra"),
        toolchain=_TOOLCHAIN,
        entrypoint="RealAx.lean",
        sources=(ax_src,),
        declaration="realAx",
    )
    ax_res = live_checker.compile_and_check(CheckRequest(ax_art, (ax_src,), ()), budget=_budget())
    assert isinstance(ax_res, CheckedBundle)
    assert live_checker.compile_and_check(
        _proof_against("PfAx", b"theorem pf : True := trivial\n", "pf", Ref("ra"), ax_res),
        budget=_budget(),
    ) == Rejected("input_binding_mismatch")
    c_res = _compile_claim(
        live_checker, "c", "C.lean", b"theorem c : forall n : Nat, n = n := by sorry\n", "c"
    )
    sh_code = (
        b"namespace Shadow\ninductive Nat | z\n"
        b"theorem p : forall n : Nat, n = n := fun _ => rfl\nend Shadow\n"
    )
    assert live_checker.compile_and_check(
        _proof_against("Sh", sh_code, "Shadow.p", Ref("c"), c_res), budget=_budget()
    ) == Rejected("type_mismatch")


@requires_lean_436
def test_live_universe_mismatch_and_helgi_review_8(live_checker: LeanArtifactChecker) -> None:
    poly_res = _compile_claim(
        live_checker,
        "pc",
        "PolyC.lean",
        b"theorem pc.{u} (A : Type u) (a : A) : a = a := by sorry\n",
        "pc",
    )
    mono = b"theorem mp (A : Type 0) (a : A) : a = a := rfl\n"
    assert live_checker.compile_and_check(
        _proof_against("MonoP", mono, "mp", Ref("pc"), poly_res), budget=_budget()
    ) == Rejected("universe_mismatch")
    hc_res = _compile_claim(live_checker, "hc", "HC.lean", _HELGI_CLAIM_SRC, "helgiClaim")
    assert isinstance(
        live_checker.compile_and_check(
            _proof_against("HP", _HELGI_PROOF_SRC, "helgiProof", Ref("hc"), hc_res),
            budget=_budget(),
        ),
        CheckedBundle,
    )
    br_src = Source("BR.lean", _HELGI_BOGUS_REFUTE_SRC)
    br_art = Refutation(
        ref=Ref("br"),
        toolchain=_TOOLCHAIN,
        entrypoint="BR.lean",
        sources=(br_src,),
        declaration="bogus",
        target=Ref("hc"),
    )
    assert live_checker.compile_and_check(
        CheckRequest(
            br_art, (br_src,), (Binding(Ref("hc"), "target", hc_res.checked, hc_res.bundle),)
        ),
        budget=_budget(),
    ) == Rejected("type_mismatch")


@requires_lean_436
def test_live_cross_tempdir_determinism(live_checker: LeanArtifactChecker, tmp_path: Path) -> None:
    assert _LEAN_436_BIN is not None
    tc = live_checker._toolchain.ensure(_budget())
    src = Source("Det.lean", b"theorem detGoal : 1 + 1 = 2 := by sorry\n")
    req1 = CheckRequest(
        Claim(
            ref=Ref("alpha"),
            toolchain=_TOOLCHAIN,
            entrypoint="Det.lean",
            sources=(src,),
            declaration="detGoal",
        ),
        (src,),
        (),
    )
    req2 = CheckRequest(
        Claim(
            ref=Ref("beta"),
            toolchain=_TOOLCHAIN,
            entrypoint="Det.lean",
            sources=(src,),
            declaration="detGoal",
        ),
        (src,),
        (),
    )
    d1, d2 = tmp_path / "dir_one", tmp_path / "dir_two"
    d1.mkdir()
    d2.mkdir()
    cfg = LeanCheckerConfig(lean_binary=_LEAN_436_BIN, timeout_seconds=30.0)
    with (
        LeanArtifactChecker(cfg, _workspace_base=d1, _toolchain_info=tc) as c1,
        LeanArtifactChecker(cfg, _workspace_base=d2, _toolchain_info=tc) as c2,
    ):
        r1 = c1.compile_and_check(req1, budget=_budget())
        r2 = c2.compile_and_check(req2, budget=_budget())
    assert isinstance(r1, CheckedBundle) and isinstance(r2, CheckedBundle)
    assert r1.bundle == r2.bundle and r1.checked == r2.checked


@requires_lean_436
def test_live_forged_sealed_replay_rejected(live_checker: LeanArtifactChecker) -> None:
    src = Source("Forge.lean", b"theorem fg : 1 + 1 = 2 := by sorry\n")
    art = Claim(
        ref=Ref("fg"),
        toolchain=_TOOLCHAIN,
        entrypoint="Forge.lean",
        sources=(src,),
        declaration="fg",
    )
    req = CheckRequest(art, (src,), ())
    res = live_checker.compile_and_check(req, budget=_budget())
    assert isinstance(res, CheckedBundle)
    dec = decode_bundle(
        res.bundle, max_bundle_bytes=1024 * 1024, max_olean_bytes=1024 * 1024, budget=_budget()
    )
    self_entry = dec.entry_for("self_olean", "Forge")
    assert self_entry is not None
    files = (
        BundleFileInput("self_olean", "Forge", bytes(dec.payload_view(self_entry))),
        BundleFileInput("sealed_olean", "Forge", _FAKE_SEALED),
    )
    forged = encode_bundle(
        BundleMetadata(
            policy_fingerprint_hex=live_checker.policy_fingerprint.hex(),
            role="claim",
            declaration="fg",
            has_target=False,
            toolchain=_TOOLCHAIN,
            entrypoint_module="Forge",
            self_order=("Forge",),
            dep_instances=(),
            assumption_instances=(),
        ),
        files,
        max_bundle_bytes=1024 * 1024,
        max_olean_bytes=1024 * 1024,
        budget=_budget(),
    )
    assert live_checker.replay(req, forged, budget=_budget()) == Rejected("sealed_mismatch")


@requires_lean_436
def test_live_dos_output_bomb_and_toolchain_mismatch(live_checker: LeanArtifactChecker) -> None:
    assert _LEAN_436_BIN is not None
    tc = live_checker._toolchain.ensure(_budget())
    mm_src = Source("MM.lean", b"theorem t : True := trivial\n")
    mm_art = Proof(
        ref=Ref("mm"), toolchain="v4.99.0", entrypoint="MM.lean", sources=(mm_src,), declaration="t"
    )
    assert live_checker.compile_and_check(
        CheckRequest(mm_art, (mm_src,), ()), budget=_budget()
    ) == Incomplete("toolchain_mismatch")
    bomb = (
        "#eval IO.println (String.ofList (List.replicate 50000 'a'))\n"
        "theorem bad : True := trivial\n"
    )
    with LeanArtifactChecker(
        LeanCheckerConfig(lean_binary=_LEAN_436_BIN, max_output_bytes=2048),
        _toolchain_info=tc,
    ) as out_chk:
        assert out_chk.compile_and_check(
            _live_proof_req("Bomb", bomb), budget=_budget()
        ) == Incomplete("output_limit")


@requires_lean_436
def test_live_level_max_commutativity(live_checker: LeanArtifactChecker) -> None:
    s1 = (
        "theorem m1.{u, v} (A : Type u) (B : Type v) "
        "(h : Type (max u v) = Type (max u v)) : h = h := rfl\n"
    )
    s2 = (
        "theorem m2.{v, u} (X : Type v) (Y : Type u) "
        "(k : Type (max u v) = Type (max v u)) : k = k := rfl\n"
    )
    r1 = live_checker.compile_and_check(_live_proof_req("M1", s1, decl="m1"), budget=_budget())
    r2 = live_checker.compile_and_check(_live_proof_req("M2", s2, decl="m2"), budget=_budget())
    assert isinstance(r1, CheckedBundle) and isinstance(r2, CheckedBundle)
    assert r1.checked.checked_type == r2.checked.checked_type


@requires_lean_436
def test_live_duplicate_self_module_rejected(
    live_checker: LeanArtifactChecker, tmp_path: Path
) -> None:
    r1 = live_checker.compile_and_check(
        _live_proof_req("Dup", "theorem dup : True := trivial\n", decl="dup"), budget=_budget()
    )
    assert isinstance(r1, CheckedBundle)
    tc = live_checker._toolchain.ensure(_budget())
    dec = decode_bundle(
        r1.bundle, max_bundle_bytes=1024 * 1024, max_olean_bytes=1024 * 1024, budget=_budget()
    )
    entry = dec.entry_for("self_olean", "Red.Dup")
    assert entry is not None and isinstance(tc.checker, _NativeChecker)
    ol = tmp_path / "Dup.olean"
    ol.write_bytes(bytes(dec.payload_view(entry)))
    resp, req_file = tmp_path / "resp.json", tmp_path / "req.json"
    req_file.write_text(
        json.dumps(
            {
                "command": "verify_context",
                "sysroot": str(tc.lean.sysroot),
                "dep_oleans": [],
                "self_oleans": [{"module": "Red.Dup", "path": str(ol)}] * 2,
                "allowed_assumptions": [],
                "response_path": str(resp),
            }
        ),
        encoding="utf-8",
    )
    assert subprocess.run([str(tc.checker.path), str(req_file)], check=False).returncode == 0
    parsed_dup = parse_checker_response(resp, root_dir=tmp_path, budget=_budget())
    assert isinstance(parsed_dup, _CheckerRejected) and parsed_dup.code == "conflicting_module"


@requires_lean_436
def test_live_dos_timeout_and_olean_cap(live_checker: LeanArtifactChecker) -> None:
    assert _LEAN_436_BIN is not None
    tc = live_checker._toolchain.ensure(_budget())
    slow = "set_option maxHeartbeats 0\n#eval IO.sleep 10000\ntheorem bad : True := trivial\n"
    with LeanArtifactChecker(
        LeanCheckerConfig(lean_binary=_LEAN_436_BIN, timeout_seconds=1.2),
        _toolchain_info=tc,
    ) as to_chk:
        assert to_chk.compile_and_check(
            _live_proof_req("Slow", slow), budget=_budget()
        ) == Incomplete("timeout")
    with LeanArtifactChecker(
        LeanCheckerConfig(
            lean_binary=_LEAN_436_BIN,
            max_olean_bytes=256,
            max_bundle_bytes=1024,
        ),
        _toolchain_info=tc,
    ) as cap_chk:
        assert cap_chk.compile_and_check(
            _live_proof_req("Cap", "theorem bad : True := trivial\n"), budget=_budget()
        ) == Incomplete("olean_size_limit")


@requires_lean_436
def test_live_warm_up_idempotent() -> None:
    assert _LEAN_436_BIN is not None
    with LeanArtifactChecker(
        LeanCheckerConfig(lean_binary=_LEAN_436_BIN, allow_unsandboxed=True, timeout_seconds=30.0)
    ) as unsandboxed:
        assert unsandboxed.warm_up(budget=_budget()) is None
        info1 = unsandboxed._toolchain.ensure(_budget())
        assert unsandboxed.warm_up(budget=_budget()) is None
        info2 = unsandboxed._toolchain.ensure(_budget())
        assert info1 is info2


@requires_lean_436
def test_live_multi_ctor_inductives_deriving_and_mutual(
    live_checker: LeanArtifactChecker,
) -> None:
    ind_src = Source(
        "Inds.lean",
        (
            "universe u\n"
            "inductive Color | red | green | blue deriving BEq, DecidableEq\n"
            "inductive MyNat | zero | succ (n : MyNat) deriving DecidableEq\n"
            "inductive Vec (A : Type u) : Nat → Type u\n"
            "  | nil : Vec A 0\n"
            "  | cons {n : Nat} : A → Vec A n → Vec A (n + 1)\n"
            "def MyNat.add : MyNat -> MyNat -> MyNat\n"
            "  | a, .zero => a\n"
            "  | a, .succ b => .succ (MyNat.add a b)\n"
            "mutual\n"
            "  inductive Even : Type | zero : Even | succ : Odd -> Even\n"
            "  inductive Odd : Type | succ : Even -> Odd\n"
            "end\n"
            "theorem indOk : Color.red != Color.blue ∧ Vec.nil (A := Nat) = .nil\n"
            "    ∧ MyNat.add .zero .zero = .zero := ⟨rfl, rfl, rfl⟩\n"
        ).encode(),
    )
    art = Proof(
        ref=Ref("ind"),
        toolchain=_TOOLCHAIN,
        entrypoint="Inds.lean",
        sources=(ind_src,),
        declaration="indOk",
    )
    req = CheckRequest(art, (ind_src,), ())
    res = live_checker.compile_and_check(req, budget=_budget())
    assert isinstance(res, CheckedBundle)
    assert live_checker.replay(req, res.bundle, budget=_budget()) == res.checked


@requires_lean_436
def test_live_ctor_idx_impl_red_team_still_rejected(live_checker: LeanArtifactChecker) -> None:
    user_impl = (
        "unsafe def fImpl : Nat -> Nat := fun x => x\n"
        "@[implemented_by fImpl] def f : Nat -> Nat := fun x => x + 1\n"
        "theorem bad : True := trivial\n"
    )
    assert live_checker.compile_and_check(
        _live_proof_req("BadImpl", user_impl), budget=_budget()
    ) == Rejected("forbidden_extension")
    bogus_ctor = (
        "namespace Fake\nunsafe def ctorIdx._impl : Nat -> Nat := fun x => x\nend Fake\n"
        "theorem bad : True := trivial\n"
    )
    assert live_checker.compile_and_check(
        _live_proof_req("BogusCtor", bogus_ctor), budget=_budget()
    ) == Rejected("unsafe_constant")
    direct_target = "inductive Color | red | green | blue\ntheorem ok : True := trivial\n"
    assert live_checker.compile_and_check(
        _live_proof_req("DirectCtor", direct_target, decl="Color.ctorIdx._impl"), budget=_budget()
    ) == Rejected("invalid_declaration_kind")


@requires_lean_436
@pytest.mark.parametrize(
    ("name", "src", "expected"),
    [
        (
            "SpoofConst",
            "set_option genCtorIdx false in inductive Foo | a | b\n"
            "unsafe def Foo.ctorIdx._impl : Foo → Nat := fun _ => 42\n"
            "@[implemented_by Foo.ctorIdx._impl] def Foo.ctorIdx : Foo → Nat := fun _ => 0\n"
            "theorem bad : True := trivial\n",
            "forbidden_extension",
        ),
        (
            "SpoofSorry",
            "set_option genCtorIdx false in inductive Foo | a | b\n"
            "unsafe def Foo.ctorIdx._impl : Foo → Nat := fun _ => @sorryAx Nat false\n"
            "@[implemented_by Foo.ctorIdx._impl] def Foo.ctorIdx : Foo → Nat := fun _ => 0\n"
            "theorem bad : True := trivial\n",
            "forbidden_extension",
        ),
        (
            "SpoofUnsafeIO",
            "set_option genCtorIdx false in inductive Foo | a | b\n"
            "unsafe def Foo.ctorIdx._impl : Foo → Nat := fun _ =>\n"
            "  let _ := unsafeIO (pure ()); 0\n"
            "@[implemented_by Foo.ctorIdx._impl] def Foo.ctorIdx : Foo → Nat := fun _ => 0\n"
            "theorem bad : True := trivial\n",
            "forbidden_extension",
        ),
        (
            "SpoofNoAttr",
            "set_option genCtorIdx false in inductive Foo | a | b\n"
            "def Foo.ctorIdx : Foo → Nat := fun _ => 0\n"
            "unsafe def Foo.ctorIdx._impl : Foo → Nat := fun x => @getObjTagNat Foo x\n"
            "theorem bad : True := trivial\n",
            "unsafe_constant",
        ),
        (
            "SpoofProp",
            "inductive SpoofP : Prop | a | b\n"
            "unsafe def SpoofP.ctorIdx._impl : SpoofP → Nat := fun x => @getObjTagNat SpoofP x\n"
            "@[implemented_by SpoofP.ctorIdx._impl] def SpoofP.ctorIdx : SpoofP → Nat :=\n"
            "  fun _ => 0\n"
            "theorem bad : True := trivial\n",
            "forbidden_extension",
        ),
    ],
)
def test_live_ctor_idx_impl_body_and_prop_spoofs_rejected(
    live_checker: LeanArtifactChecker, name: str, src: str, expected: str
) -> None:
    assert live_checker.compile_and_check(_live_proof_req(name, src), budget=_budget()) == Rejected(
        expected
    )


@requires_lean_436
def test_live_module_claim_assumed_by_module_proof(live_checker: LeanArtifactChecker) -> None:
    mc_body = (
        "module\nprivate def secret : Nat := 2\npublic def pubOpaque : Nat := secret\n"
        "@[expose] public def pubExp : Nat := 2\n"
        "public theorem mc : pubOpaque = pubOpaque ∧ 1 + 1 = pubExp := by sorry\n"
    ).encode()
    mc_src = Source("ModC.lean", mc_body)
    mc_req = CheckRequest(
        Claim(
            ref=Ref("mc"),
            toolchain=_TOOLCHAIN,
            entrypoint="ModC.lean",
            sources=(mc_src,),
            declaration="mc",
        ),
        (mc_src,),
        (),
    )
    mc_res = live_checker.compile_and_check(mc_req, budget=_budget())
    assert isinstance(mc_res, CheckedBundle)
    assert live_checker.replay(mc_req, mc_res.bundle, budget=_budget()) == mc_res.checked
    mp_body = (
        "module\npublic import ModC\n"
        "public theorem mp : pubOpaque = pubOpaque ∧ 1 + 1 = pubExp := mc\n"
    ).encode()
    mp_src = Source("ModPC.lean", mp_body)
    mp_art = Proof(
        ref=Ref("mpc"),
        toolchain=_TOOLCHAIN,
        entrypoint="ModPC.lean",
        sources=(mp_src,),
        declaration="mp",
        assumptions=(Ref("mc"),),
    )
    mp_req = CheckRequest(
        mp_art, (mp_src,), (Binding(Ref("mc"), "assumption", mc_res.checked, mc_res.bundle),)
    )
    mp_res = live_checker.compile_and_check(mp_req, budget=_budget())
    assert isinstance(mp_res, CheckedBundle)
    assert live_checker.replay(mp_req, mp_res.bundle, budget=_budget()) == mp_res.checked


@requires_lean_436
def test_live_module_axiom_assumed_by_module_proof(live_checker: LeanArtifactChecker) -> None:
    ma_src = Source("ModA.lean", b"module\npublic axiom ma : 2 + 2 = 4\n")
    ma_art = Axiom(
        ref=Ref("ma"),
        toolchain=_TOOLCHAIN,
        entrypoint="ModA.lean",
        sources=(ma_src,),
        declaration="ma",
    )
    ma_req = CheckRequest(ma_art, (ma_src,), ())
    ma_res = live_checker.compile_and_check(ma_req, budget=_budget())
    assert isinstance(ma_res, CheckedBundle)
    assert live_checker.replay(ma_req, ma_res.bundle, budget=_budget()) == ma_res.checked
    mp_src = Source(
        "ModPA.lean", b"module\npublic import ModA\npublic theorem mpa : 2 + 2 = 4 := ma\n"
    )
    mp_art = Proof(
        ref=Ref("mpa"),
        toolchain=_TOOLCHAIN,
        entrypoint="ModPA.lean",
        sources=(mp_src,),
        declaration="mpa",
        assumptions=(Ref("ma"),),
    )
    mp_req = CheckRequest(
        mp_art, (mp_src,), (Binding(Ref("ma"), "assumption", ma_res.checked, ma_res.bundle),)
    )
    mp_res = live_checker.compile_and_check(mp_req, budget=_budget())
    assert isinstance(mp_res, CheckedBundle)
    assert live_checker.replay(mp_req, mp_res.bundle, budget=_budget()) == mp_res.checked


@requires_lean_436
def test_live_module_claim_forged_sealed_sidecar_rejected(
    live_checker: LeanArtifactChecker,
) -> None:
    mc_src = Source("ModForge.lean", b"module\npublic theorem mf : 1 + 1 = 2 := by sorry\n")
    mc_req = CheckRequest(
        Claim(
            ref=Ref("mf"),
            toolchain=_TOOLCHAIN,
            entrypoint="ModForge.lean",
            sources=(mc_src,),
            declaration="mf",
        ),
        (mc_src,),
        (),
    )
    mc_res = live_checker.compile_and_check(mc_req, budget=_budget())
    assert isinstance(mc_res, CheckedBundle)
    dec = decode_bundle(
        mc_res.bundle, max_bundle_bytes=1024 * 1024, max_olean_bytes=1024 * 1024, budget=_budget()
    )
    tampered_files = tuple(
        BundleFileInput(
            e.kind,
            e.module,
            (bytes(dec.payload_view(e)) + b"X")
            if e.kind == "sealed_server"
            else bytes(dec.payload_view(e)),
        )
        for e in dec.manifest.files
    )
    forged = encode_bundle(
        dec.manifest.meta,
        tampered_files,
        max_bundle_bytes=1024 * 1024,
        max_olean_bytes=1024 * 1024,
        budget=_budget(),
    )
    assert live_checker.replay(mc_req, forged, budget=_budget()) == Rejected("sealed_mismatch")


@requires_lean_436
def test_live_multifile_claim_post_entrypoint_helper(live_checker: LeanArtifactChecker) -> None:
    a_src = Source("A.lean", b"theorem claimA : 1 + 1 = 2 := by sorry\n")

    def _mk_req(ref_id: str, z_body: bytes) -> CheckRequest:
        z_src = Source("Z.lean", z_body)
        art = Claim(
            ref=Ref(ref_id),
            toolchain=_TOOLCHAIN,
            entrypoint="A.lean",
            sources=(a_src, z_src),
            declaration="claimA",
        )
        return CheckRequest(art, (a_src, z_src), ())

    req_ok = _mk_req("ca", b"import A\ntheorem zFollow : 1 + 1 = 2 := claimA\n")
    res_ok = live_checker.compile_and_check(req_ok, budget=_budget())
    assert isinstance(res_ok, CheckedBundle)
    assert live_checker.replay(req_ok, res_ok.bundle, budget=_budget()) == res_ok.checked
    assert live_checker.compile_and_check(
        _mk_req("cs", b"import A\ntheorem zBad : False := by sorry\n"), budget=_budget()
    ) == Rejected("sorry_detected")
    assert live_checker.compile_and_check(
        _mk_req("cx", b"import A\naxiom zEvil : False\n"), budget=_budget()
    ) == Rejected("unexpected_axiom_declaration")


@requires_lean_436
def test_live_review_7_copy_pasted_helpers_and_post_theorem_lemma(
    live_checker: LeanArtifactChecker,
) -> None:
    claim_src = (
        b"def localInc (n : Nat) : Nat := n + 1\ntheorem claim : localInc 2 = 3 := by sorry\n"
    )
    stmt = _compile_claim(live_checker, "r7s", "Review7/Claim.lean", claim_src, "claim")
    binding = (Binding(Ref("r7s"), "target", stmt.checked, stmt.bundle),)

    def _mk_req(ref_id: str, code: bytes) -> CheckRequest:
        src = Source("Review7/Claim.lean", code)
        art = Proof(
            ref=Ref(ref_id),
            toolchain=_TOOLCHAIN,
            entrypoint=src.path,
            sources=(src,),
            declaration="claim",
            target=Ref("r7s"),
        )
        return CheckRequest(art, (src,), binding)

    good_req = _mk_req(
        "r7p",
        b"def localInc (n : Nat) : Nat := n + 1\ntheorem claim : localInc 2 = 3 := rfl\n"
        b"theorem afterClaim : localInc 2 + 1 = 4 := by rw [claim]\n",
    )
    good_res = live_checker.compile_and_check(good_req, budget=_budget())
    assert isinstance(good_res, CheckedBundle)
    assert live_checker.replay(good_req, good_res.bundle, budget=_budget()) == good_res.checked
    bad_req = _mk_req(
        "r7b", b"def localInc (n : Nat) : Nat := 3\ntheorem claim : localInc 2 = 3 := rfl\n"
    )
    assert live_checker.compile_and_check(bad_req, budget=_budget()) == Rejected(
        "conflicting_module"
    )


@requires_lean_436
def test_live_review_9_defeq_unfolding_proofs_and_rejection(
    live_checker: LeanArtifactChecker,
) -> None:
    s5 = _compile_claim(
        live_checker, "r9_5", "Review9/S5.lean", b"theorem s5 : (5 : Nat) = 5 := by sorry\n", "s5"
    )
    p2p3 = _proof_against("P2p3", b"theorem p2p3 : 2 + 3 = 5 := rfl\n", "p2p3", Ref("r9_5"), s5)
    assert isinstance(live_checker.compile_and_check(p2p3, budget=_budget()), CheckedBundle)
    slen = _compile_claim(
        live_checker,
        "r9_len",
        "Review9/SLen.lean",
        b"theorem slen : ([1, 2] : List Nat).length = 2 := by sorry\n",
        "slen",
    )
    plen = _proof_against(
        "PLen", b"theorem plen : (2 : Nat) = 2 := rfl\n", "plen", Ref("r9_len"), slen
    )
    assert isinstance(live_checker.compile_and_check(plen, budget=_budget()), CheckedBundle)
    wrong = _proof_against(
        "PWrong", b"theorem pwrong : (6 : Nat) = 6 := rfl\n", "pwrong", Ref("r9_5"), s5
    )
    assert live_checker.compile_and_check(wrong, budget=_budget()) == Rejected("type_mismatch")


@requires_lean_436
def test_live_review_9_defeq_unfolding_refutation(live_checker: LeanArtifactChecker) -> None:
    sfalse = _compile_claim(
        live_checker,
        "r9_f",
        "Review9/SFalse.lean",
        b"theorem sfalse : (1 : Nat) = 2 := by sorry\n",
        "sfalse",
    )
    r_src = Source("Review9/RUnfold.lean", b"theorem runfold : (0 + 1 = 2) -> False := by decide\n")
    r_art = Refutation(
        ref=Ref("r9_r"),
        toolchain=_TOOLCHAIN,
        entrypoint=r_src.path,
        sources=(r_src,),
        declaration="runfold",
        target=Ref("r9_f"),
    )
    req = CheckRequest(
        r_art, (r_src,), (Binding(Ref("r9_f"), "target", sfalse.checked, sfalse.bundle),)
    )
    assert isinstance(live_checker.compile_and_check(req, budget=_budget()), CheckedBundle)


@requires_lean_436
def test_live_review_15_max_length_232_filename_plain_and_module(
    live_checker: LeanArtifactChecker,
) -> None:
    stem_len = MAX_LEAN_FILENAME_BYTES - len(".lean")
    plain_path = f"Review15/{'P' * stem_len}.lean"
    mod_path = f"Review15/{'M' * stem_len}.lean"
    over_path = f"Review15/{'X' * (stem_len + 1)}.lean"
    plain_req = _live_proof_req(
        "R15P", "theorem ok : True := trivial\n", decl="ok", path=plain_path
    )
    plain_res = live_checker.compile_and_check(plain_req, budget=_budget())
    assert isinstance(plain_res, CheckedBundle)
    assert live_checker.replay(plain_req, plain_res.bundle, budget=_budget()) == plain_res.checked
    mod_req = _live_proof_req(
        "R15M", "module\n\npublic theorem okMod : True := trivial\n", decl="okMod", path=mod_path
    )
    mod_res = live_checker.compile_and_check(mod_req, budget=_budget())
    assert isinstance(mod_res, CheckedBundle)
    assert live_checker.replay(mod_req, mod_res.bundle, budget=_budget()) == mod_res.checked
    over_req = _live_proof_req("R15X", "theorem ok : True := trivial\n", decl="ok", path=over_path)
    assert live_checker.compile_and_check(over_req, budget=_budget()) == Rejected(
        "invalid_artifact"
    )


@requires_lean_436
def test_live_review_1_attack2_eval_overwrite_ro_deps_blocked(
    live_checker: LeanArtifactChecker,
) -> None:
    dep = _compile_def(live_checker, "r1d", "Review1/Dep.lean", b"def keepVal : Nat := 1\n")
    tamper_src = Source(
        "Review1/Tamper.lean",
        (
            b"#eval do\n"
            b'  let p := System.FilePath.mk "../ro_deps/Review1/Dep.olean"\n'
            b"  IO.FS.writeBinFile p ByteArray.empty\n"
            b"theorem ok : True := trivial\n"
        ),
    )
    tamper_art = Proof(
        ref=Ref("r1t"),
        toolchain=_TOOLCHAIN,
        entrypoint=tamper_src.path,
        sources=(tamper_src,),
        declaration="ok",
        dependencies=(Ref("r1d"),),
    )
    req = CheckRequest(
        tamper_art, (tamper_src,), (Binding(Ref("r1d"), "dependency", dep.checked, dep.bundle),)
    )
    assert live_checker.compile_and_check(req, budget=_budget()) == Rejected("compile_failed")


@requires_lean_436
def test_live_statement_duplicate_constant_shadowing_rejected(
    live_checker: LeanArtifactChecker,
) -> None:
    shadow_src = Source(
        "ShadowNat.lean",
        b"prelude\nimport Init.Core\n"
        b"theorem Nat.add_comm : \xe2\x88\x80 (n m : Nat), n + m = m + n := sorry\n",
    )
    shadow_art = Claim(
        ref=Ref("sn"),
        toolchain=_TOOLCHAIN,
        entrypoint=shadow_src.path,
        sources=(shadow_src,),
        declaration="Nat.add_comm",
    )
    assert live_checker.compile_and_check(
        CheckRequest(shadow_art, (shadow_src,), ()), budget=_budget()
    ) == Rejected("duplicate_constant")
    dep = _compile_def(
        live_checker, "shd", "SharedDef.lean", b"theorem Shared.t : True := trivial\n"
    )
    redecl_src = Source("RedeclClaim.lean", b"theorem Shared.t : True := sorry\n")
    redecl_art = Claim(
        ref=Ref("shc"),
        toolchain=_TOOLCHAIN,
        entrypoint=redecl_src.path,
        sources=(redecl_src,),
        declaration="Shared.t",
        dependencies=(Ref("shd"),),
    )
    redecl_req = CheckRequest(
        redecl_art, (redecl_src,), (Binding(Ref("shd"), "dependency", dep.checked, dep.bundle),)
    )
    assert live_checker.compile_and_check(redecl_req, budget=_budget()) == Rejected(
        "duplicate_constant"
    )


_FORGE_TRIAD_TEMPLATE = """import Lean
open Lean
def main : IO Unit := do
  let mFile := System.FilePath.mk "{base_olean}"
  let parts ← readModuleDataParts #[
    mFile, OLeanLevel.server.adjustFileName mFile, OLeanLevel.private.adjustFileName mFile
  ]
  let mds := parts.map (·.1)
  let evilAx := ConstantInfo.axiomInfo {{
    name := `{mod_name}.evil, levelParams := [], type := mkConst ``False, isUnsafe := false
  }}
  let forged := {{
    mds[{part_idx}]! with
    constNames := mds[{part_idx}]!.constNames.push `{mod_name}.evil
    constants := mds[{part_idx}]!.constants.push evilAx
  }}
  let outFile := System.FilePath.mk "{out_base}"
  saveModuleDataParts `{mod_name} #[
    (OLeanLevel.exported.adjustFileName outFile, {exp_expr}),
    (OLeanLevel.server.adjustFileName outFile, {srv_expr}),
    (OLeanLevel.private.adjustFileName outFile, mds[2]!)
  ]
"""


def _forge_module_triad(
    lean_exe: str, work_dir: Path, base_olean: Path, mod_name: str, target_part: str
) -> tuple[bytes, bytes, bytes]:
    out_base = work_dir / f"forged_{target_part}.olean"
    forger = work_dir / f"forge_{target_part}.lean"
    forger.write_text(
        _FORGE_TRIAD_TEMPLATE.format(
            base_olean=base_olean,
            mod_name=mod_name,
            part_idx=0 if target_part == "exported" else 1,
            out_base=out_base,
            exp_expr="forged" if target_part == "exported" else "mds[0]!",
            srv_expr="forged" if target_part == "server" else "mds[1]!",
        ),
        encoding="utf-8",
    )
    res = subprocess.run([lean_exe, "--run", str(forger)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    return (
        out_base.read_bytes(),
        out_base.with_name(out_base.name + ".server").read_bytes(),
        out_base.with_name(out_base.name + ".private").read_bytes(),
    )


def _extract_module_triad(bundle: Bundle, mod_name: str, out_olean: Path) -> BundleMetadata:
    dec = decode_bundle(
        bundle, max_bundle_bytes=1024 * 1024, max_olean_bytes=1024 * 1024, budget=_budget()
    )
    specs: tuple[tuple[BundleFileKind, str], ...] = (
        ("self_olean", ""),
        ("self_server", ".server"),
        ("self_private", ".private"),
    )
    for kind, suffix in specs:
        entry = dec.entry_for(kind, mod_name)
        assert entry is not None
        out_olean.with_name(out_olean.name + suffix).write_bytes(bytes(dec.payload_view(entry)))
    return dec.manifest.meta


@requires_lean_436
def test_live_module_forged_exported_and_server_parts_rejected(
    live_checker: LeanArtifactChecker, tmp_path: Path
) -> None:
    assert _LEAN_436_BIN is not None
    req = _live_proof_req(
        "Clean",
        "module\n\npublic theorem ok : True := trivial\n",
        decl="ok",
        path="ModPart/Clean.lean",
    )
    res = live_checker.compile_and_check(req, budget=_budget())
    assert isinstance(res, CheckedBundle)
    base_olean = tmp_path / "Clean.olean"
    meta = _extract_module_triad(res.bundle, "ModPart.Clean", base_olean)
    for part in ("exported", "server"):
        exp_b, srv_b, prv_b = _forge_module_triad(
            _LEAN_436_BIN, tmp_path, base_olean, "ModPart.Clean", part
        )
        forged = encode_bundle(
            meta,
            (
                BundleFileInput("self_olean", "ModPart.Clean", exp_b),
                BundleFileInput("self_server", "ModPart.Clean", srv_b),
                BundleFileInput("self_private", "ModPart.Clean", prv_b),
            ),
            max_bundle_bytes=1024 * 1024,
            max_olean_bytes=1024 * 1024,
            budget=_budget(),
        )
        assert live_checker.replay(req, forged, budget=_budget()) == Rejected("invalid_module"), (
            part
        )


@requires_lean_436
def test_live_non_module_sidecar_smuggling_rejected(live_checker: LeanArtifactChecker) -> None:
    plain_req = _live_proof_req(
        "PlainMod", "theorem ok : True := trivial\n", decl="ok", path="PlainMod.lean"
    )
    plain_res = live_checker.compile_and_check(plain_req, budget=_budget())
    assert isinstance(plain_res, CheckedBundle)
    dec = decode_bundle(
        plain_res.bundle,
        max_bundle_bytes=1024 * 1024,
        max_olean_bytes=1024 * 1024,
        budget=_budget(),
    )
    main_entry = dec.entry_for("self_olean", "PlainMod")
    assert main_entry is not None
    smuggled = encode_bundle(
        dec.manifest.meta,
        (
            BundleFileInput("self_olean", "PlainMod", bytes(dec.payload_view(main_entry))),
            BundleFileInput("self_server", "PlainMod", _FAKE_SERVER),
            BundleFileInput("self_private", "PlainMod", _FAKE_PRIVATE),
        ),
        max_bundle_bytes=1024 * 1024,
        max_olean_bytes=1024 * 1024,
        budget=_budget(),
    )
    assert live_checker.replay(plain_req, smuggled, budget=_budget()) == Rejected("invalid_module")
    eval_smuggle = (
        "def plant : IO Unit := do\n"
        '  let payload := ("olean".toUTF8) ++ ByteArray.mk (Array.replicate 27 0)\n'
        '  IO.FS.writeBinFile "../out/SmuggleEval.olean.server" payload\n'
        '  IO.FS.writeBinFile "../out/SmuggleEval.olean.private" payload\n'
        "#eval plant\n"
        "theorem ok : True := trivial\n"
    )
    eval_req = _live_proof_req("SmuggleEval", eval_smuggle, decl="ok", path="SmuggleEval.lean")
    assert live_checker.compile_and_check(eval_req, budget=_budget()) == Rejected("invalid_module")


@requires_lean_436
def test_live_module_non_exposed_recursive_helper_claim_accepted(
    live_checker: LeanArtifactChecker,
) -> None:
    code = (
        b"module\n\n"
        b"public def recHelper : Nat -> Nat | 0 => 1 | n + 1 => (n + 1) * recHelper n\n"
        b"public theorem recClaim : recHelper 0 = recHelper 0 := by sorry\n"
    )
    src = Source("ModRec/Claim.lean", code)
    req = CheckRequest(
        Claim(
            ref=Ref("mrc"),
            toolchain=_TOOLCHAIN,
            entrypoint=src.path,
            sources=(src,),
            declaration="recClaim",
        ),
        (src,),
        (),
    )
    res = live_checker.compile_and_check(req, budget=_budget())
    assert isinstance(res, CheckedBundle)
    assert live_checker.replay(req, res.bundle, budget=_budget()) == res.checked


_FORGE_UNSAFE_REC_TEMPLATE = """import Lean
open Lean
def main : IO Unit := do
  let mFile := System.FilePath.mk "{base_olean}"
  let parts ← readModuleDataParts #[
    mFile, OLeanLevel.server.adjustFileName mFile, OLeanLevel.private.adjustFileName mFile
  ]
  let mds := parts.map (·.1)
  let recName := `foo._unsafe_rec
  let fakePriv := ConstantInfo.defnInfo {{
    name := recName, levelParams := [], type := mkConst ``False,
    value := mkApp2 (mkConst ``sorryAx [Level.zero]) (mkConst ``False) (mkConst ``Bool.false),
    hints := .opaque, safety := .partial, all := [recName]
  }}
  let fakePub := ConstantInfo.axiomInfo {{
    name := recName, levelParams := [], type := mkConst ``False, isUnsafe := {ax_unsafe}
  }}
  let addC (md : ModuleData) (c : ConstantInfo) : ModuleData :=
    {{ md with constNames := md.constNames.push c.name, constants := md.constants.push c }}
  let outFile := System.FilePath.mk "{out_base}"
  saveModuleDataParts `{mod_name} #[
    (OLeanLevel.exported.adjustFileName outFile, addC mds[0]! fakePub),
    (OLeanLevel.server.adjustFileName outFile, addC mds[1]! fakePub),
    (OLeanLevel.private.adjustFileName outFile, addC mds[2]! fakePriv)
  ]
"""


def _forge_unsafe_rec_triad(
    lean_exe: str, work_dir: Path, base_olean: Path, mod_name: str, *, ax_unsafe: bool
) -> tuple[bytes, bytes, bytes]:
    tag = "unsafe" if ax_unsafe else "safe"
    out_base = work_dir / f"forged_rec_{mod_name}_{tag}.olean"
    script = work_dir / f"forge_rec_{mod_name}_{tag}.lean"
    script.write_text(
        _FORGE_UNSAFE_REC_TEMPLATE.format(
            base_olean=base_olean,
            mod_name=mod_name,
            out_base=out_base,
            ax_unsafe="true" if ax_unsafe else "false",
        ),
        encoding="utf-8",
    )
    res = subprocess.run([lean_exe, "--run", str(script)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    return (
        out_base.read_bytes(),
        out_base.with_name(out_base.name + ".server").read_bytes(),
        out_base.with_name(out_base.name + ".private").read_bytes(),
    )


def _replace_bundle_triad(
    clean: Bundle, mod_name: str, triad: tuple[bytes, bytes, bytes]
) -> Bundle:
    dec = decode_bundle(
        clean, max_bundle_bytes=1024 * 1024, max_olean_bytes=1024 * 1024, budget=_budget()
    )
    sealed = tuple(
        BundleFileInput(e.kind, e.module, bytes(dec.payload_view(e)))
        for e in dec.manifest.files
        if e.kind.startswith("sealed_")
    )
    files = (
        BundleFileInput("self_olean", mod_name, triad[0]),
        BundleFileInput("self_server", mod_name, triad[1]),
        BundleFileInput("self_private", mod_name, triad[2]),
        *sealed,
    )
    return encode_bundle(
        dec.manifest.meta,
        files,
        max_bundle_bytes=1024 * 1024,
        max_olean_bytes=1024 * 1024,
        budget=_budget(),
    )


@pytest.fixture(scope="module")
def _forge_rec_compiled(
    live_checker: LeanArtifactChecker, tmp_path_factory: pytest.TempPathFactory
) -> tuple[tuple[str, CheckRequest, Bundle, Path], ...]:
    base_dir = tmp_path_factory.mktemp("forge_rec_base")
    d_src = Source("ForgeRecDef.lean", b"module\n\npublic def foo : Nat := 0\n")
    c_src = Source(
        "ForgeRecClm.lean",
        b"module\n\npublic def foo : Nat := 0\npublic theorem goal : True := by sorry\n",
    )
    d_art = Definition(
        ref=Ref("frd"), toolchain=_TOOLCHAIN, entrypoint=d_src.path, sources=(d_src,)
    )
    c_art = Claim(
        ref=Ref("frc"),
        toolchain=_TOOLCHAIN,
        entrypoint=c_src.path,
        sources=(c_src,),
        declaration="goal",
    )
    compiled: list[tuple[str, CheckRequest, Bundle, Path]] = []
    for mod_name, req in (
        ("ForgeRecDef", CheckRequest(d_art, (d_src,), ())),
        ("ForgeRecClm", CheckRequest(c_art, (c_src,), ())),
    ):
        clean = live_checker.compile_and_check(req, budget=_budget())
        assert isinstance(clean, CheckedBundle)
        base_olean = base_dir / f"{mod_name}.olean"
        _extract_module_triad(clean.bundle, mod_name, base_olean)
        compiled.append((mod_name, req, clean.bundle, base_olean))
    return tuple(compiled)


@requires_lean_436
@pytest.mark.parametrize("ax_unsafe", [False, True])
def test_live_forged_unsafe_rec_axiom_rejected_on_def_and_claim(
    live_checker: LeanArtifactChecker,
    _forge_rec_compiled: tuple[tuple[str, CheckRequest, Bundle, Path], ...],
    tmp_path: Path,
    ax_unsafe: bool,
) -> None:
    assert _LEAN_436_BIN is not None
    for mod_name, req, clean_bundle, base_olean in _forge_rec_compiled:
        triad = _forge_unsafe_rec_triad(
            _LEAN_436_BIN, tmp_path, base_olean, mod_name, ax_unsafe=ax_unsafe
        )
        forged = _replace_bundle_triad(clean_bundle, mod_name, triad)
        assert live_checker.replay(req, forged, budget=_budget()) == Rejected("invalid_module")


_MUTATE_INDUCT_TEMPLATE = """import Lean
open Lean
def mutateConst (mode : String) (c : ConstantInfo) : Option ConstantInfo :=
  match mode, c with
  | "omit_rec", .recInfo v => if v.name == `Box.rec then none else some c
  | "numIndices", .inductInfo v =>
    if v.name == `Box then some (.inductInfo {{ v with numIndices := 1 }}) else some c
  | "numNested", .inductInfo v =>
    if v.name == `Box then some (.inductInfo {{ v with numNested := 1 }}) else some c
  | "isRec", .inductInfo v =>
    if v.name == `Box then some (.inductInfo {{ v with isRec := true }}) else some c
  | "isReflexive", .inductInfo v =>
    if v.name == `Box then some (.inductInfo {{ v with isReflexive := true }}) else some c
  | "mutual_params", .inductInfo v =>
    if v.name == `MOdd then some (.inductInfo {{ v with numParams := 1 }}) else some c
  | "mutual_levels", .inductInfo v =>
    if v.name == `MOdd then some (.inductInfo {{ v with levelParams := [`u] }}) else some c
  | _, _ => some c
def main : IO Unit := do
  let (md, _) ← readModuleData (System.FilePath.mk "{base_olean}")
  let cs := md.constants.filterMap (mutateConst "{mode}")
  let mutated := {{ md with constNames := cs.map (·.name), constants := cs }}
  saveModuleData (System.FilePath.mk "{out_olean}") `IndMut mutated
"""


def _mutate_induct_olean(lean_exe: str, work_dir: Path, base_olean: Path, mode: str) -> bytes:
    out_olean, script = work_dir / f"mut_{mode}.olean", work_dir / f"mut_{mode}.lean"
    script.write_text(
        _MUTATE_INDUCT_TEMPLATE.format(base_olean=base_olean, out_olean=out_olean, mode=mode),
        encoding="utf-8",
    )
    proc = subprocess.run([lean_exe, "--run", str(script)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    return out_olean.read_bytes()


@pytest.fixture(scope="module")
def _ind_mut_compiled(
    live_checker: LeanArtifactChecker, tmp_path_factory: pytest.TempPathFactory
) -> tuple[CheckRequest, BundleMetadata, Path]:
    code = (
        b"inductive Box : Type | mk : Nat -> Box\n"
        b"mutual\n"
        b"  inductive MEven : Type | zero : MEven | succ : MOdd -> MEven\n"
        b"  inductive MOdd : Type | succ : MEven -> MOdd\n"
        b"end\n"
    )
    src = Source("IndMut.lean", code)
    art = Definition(ref=Ref("im"), toolchain=_TOOLCHAIN, entrypoint="IndMut.lean", sources=(src,))
    req = CheckRequest(art, (src,), ())
    clean = live_checker.compile_and_check(req, budget=_budget())
    assert isinstance(clean, CheckedBundle)
    dec = decode_bundle(
        clean.bundle, max_bundle_bytes=1024 * 1024, max_olean_bytes=1024 * 1024, budget=_budget()
    )
    entry = dec.entry_for("self_olean", "IndMut")
    assert entry is not None
    base_olean = tmp_path_factory.mktemp("ind_mut_base") / "base.olean"
    base_olean.write_bytes(bytes(dec.payload_view(entry)))
    return req, dec.manifest.meta, base_olean


@requires_lean_436
@pytest.mark.parametrize(
    "mode",
    [
        "numIndices",
        "numNested",
        "isRec",
        "isReflexive",
        "mutual_params",
        "mutual_levels",
        "omit_rec",
    ],
)
def test_live_forged_inductive_fields_and_omitted_rec_rejected(
    live_checker: LeanArtifactChecker,
    _ind_mut_compiled: tuple[CheckRequest, BundleMetadata, Path],
    tmp_path: Path,
    mode: str,
) -> None:
    assert _LEAN_436_BIN is not None
    req, meta, base_olean = _ind_mut_compiled
    mut_bytes = _mutate_induct_olean(_LEAN_436_BIN, tmp_path, base_olean, mode)
    forged = encode_bundle(
        meta,
        (BundleFileInput("self_olean", "IndMut", mut_bytes),),
        max_bundle_bytes=1024 * 1024,
        max_olean_bytes=1024 * 1024,
        budget=_budget(),
    )
    assert live_checker.replay(req, forged, budget=_budget()) == Rejected("invalid_module")
