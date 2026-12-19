"""Exercise the independent fixture reconstruction without loading any native object."""

import os
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

import pytest

from discovery_net.verification_v2.coverage_gate import (
    Bounds,
    IncompleteCoverage,
    Node,
    Region,
    Traversal,
)
from discovery_net.verification_v2.resources import Budget, BudgetExceeded, Limits
from tools.verification_v2_probe import coverage
from tools.verification_v2_probe.__main__ import _collect, _stage
from tools.verification_v2_probe.coverage import Part, compare, filenames, source
from tools.verification_v2_probe.specimens import MODULES, module_data
from tools.verification_v2_probe.terms import DECLARATIONS

# Length-framed digests of actual Lean 4.36 outputs from two clean builds.
# These are offline regression oracles. The comparator never reads them.
_DIGESTS = {
    False: "26adb90327eb60ce05b0e4c3edfc51c0b5fa72c95c5b6e5f2781624298574b6a",
    True: "24660a4c9168c50af16702411a25436eb59960d1af72fa78dade90b244dd721b",
}


def _meter(bounds: Bounds | None = None, limits: Limits | None = None) -> Traversal:
    return Traversal(Budget(limits or Limits(), stage="coverage"), bounds or Bounds())


def _fixture(module: str, multipart: bool, *, replace_full: Node | None = None) -> tuple[Part, ...]:
    meter = _meter()
    base, ir = coverage._BASES[module]
    region = Region(base, meter)
    parts = []
    for path in filenames(module, multipart=multipart):
        suffix = path.split(".", 1)[1]
        if suffix == "ir.sig":
            region = Region(ir, meter)
        root = module_data(module, suffix, multipart=multipart)
        if replace_full is not None and suffix == ("olean.private" if multipart else "olean"):
            root = replace_full
        parts.append(Part(path, region.part(root)))
    return tuple(parts)


def _check_layout(meter: Traversal, multipart: bool) -> None:
    digest = sha256()
    for module in MODULES:
        parts = _fixture(module, multipart)
        compare(module, parts, meter, multipart=multipart)
        for part in parts:
            digest.update(len(part.content).to_bytes(8, "little") + part.content)
    assert digest.hexdigest() == _DIGESTS[multipart]


def test_both_layouts_match_real_lean_golden_vectors() -> None:
    meter = _meter()
    _check_layout(meter, False)
    _check_layout(meter, True)
    assert (meter.size, meter.nodes, meter.edges, meter.depth) == (51840, 1834, 3267, 28)
    assert meter.budget.transient_bytes == 0


@pytest.mark.parametrize("multipart", [False, True])
@pytest.mark.parametrize("mutation", ["omit", "duplicate", "change"])
def test_required_parts_and_sidecars(multipart: bool, mutation: str) -> None:
    parts = _fixture("Witnesses", multipart)
    for i, part in enumerate(parts):
        changed = replace(part, content=part.content[:-1] + bytes([part.content[-1] ^ 1]))
        substitutes = {"omit": (), "duplicate": (part, part), "change": (changed,)}[mutation]
        candidate = parts[:i] + substitutes + parts[i + 1 :]
        with pytest.raises(IncompleteCoverage):
            compare("Witnesses", candidate, _meter(), multipart=multipart)
    with pytest.raises(IncompleteCoverage, match="owner"):
        compare("Sealed", parts, _meter(), multipart=multipart)


def _drop(root: Node, field: int, position: int) -> Node:
    seq = root.fields[field]
    assert isinstance(seq, Node)
    child = replace(seq, fields=seq.fields[:position] + seq.fields[position + 1 :])
    return replace(root, fields=(*root.fields[:field], child, *root.fields[field + 1 :]))


@pytest.mark.parametrize("multipart", [False, True])
def test_structurally_well_formed_omissions_fail(multipart: bool) -> None:
    suffix = "olean.private" if multipart else "olean"
    original = module_data("Witnesses", suffix, multipart=multipart)
    # Consistently drop private support from both constNames and constants.
    no_helper = _drop(_drop(original, 1, 1), 2, 1)
    no_summary = _drop(original, 4, 1 if multipart else 2)
    no_parent = _drop(original, 0, 2)
    for changed in (no_helper, no_summary, no_parent):
        candidate = _fixture("Witnesses", multipart, replace_full=changed)
        with pytest.raises(IncompleteCoverage, match="reconstruction mismatch"):
            compare("Witnesses", candidate, _meter(), multipart=multipart)


@pytest.mark.parametrize("multipart", [False, True])
def test_sealed_specimen_must_replace_proof_and_preserve_helper(multipart: bool) -> None:
    suffix = "olean.private" if multipart else "olean"
    root = module_data("Sealed", suffix, multipart=multipart)
    constants = root.fields[2]
    assert isinstance(constants, Node)
    retained = replace(constants, fields=(constants.fields[0], DECLARATIONS["succ_nonzero"]))
    retained_proof = replace(root, fields=(*root.fields[:2], retained, *root.fields[3:]))
    for changed in (retained_proof, _drop(_drop(root, 1, 0), 2, 0)):
        candidate = _fixture("Sealed", multipart, replace_full=changed)
        with pytest.raises(IncompleteCoverage, match="reconstruction mismatch"):
            compare("Sealed", candidate, _meter(), multipart=multipart)


def test_changed_extension_payload_with_all_groups_present() -> None:
    root = module_data("Claims", "olean", multipart=False)
    groups = root.fields[4]
    assert isinstance(groups, Node)
    summary = groups.fields[1]
    assert isinstance(summary, Node)
    # Name, group count and declarations stay intact. Omit only a single summary.
    changed = _drop(summary, 1, 2)
    changed_groups = replace(groups, fields=(groups.fields[0], changed, *groups.fields[2:]))
    forged = replace(root, fields=(*root.fields[:4], changed_groups))
    candidate = _fixture("Claims", False, replace_full=forged)
    with pytest.raises(IncompleteCoverage, match="reconstruction mismatch"):
        compare("Claims", candidate, _meter(), multipart=False)


def test_unknown_owner_and_noncanonical_bytes_are_unsupported() -> None:
    class UntrustedBytes(bytes):
        pass

    parts = _fixture("Claims", False)
    with pytest.raises(IncompleteCoverage, match="unsupported"):
        compare("claims", parts, _meter(), multipart=False)
    (part,) = parts
    with pytest.raises(IncompleteCoverage, match="immutable"):
        compare(
            "Claims",
            (replace(part, content=UntrustedBytes(part.content)),),
            _meter(),
            multipart=False,
        )


def test_inter_part_sharing_and_exact_reference_validation() -> None:
    parts = _fixture("Witnesses", True)
    main, server, private, _, _ = parts
    main_base, main_root = unpack_from("<QQ", main.content, 80)
    server_base, server_root = unpack_from("<QQ", server.content, 80)
    private_base, private_root = unpack_from("<QQ", private.content, 80)
    assert main_base < main_root < server_base < server_root < private_base < private_root
    offset = private_root - private_base + 8
    (imports,) = unpack_from("<Q", private.content, offset)
    assert main_base < imports < main_root
    for invalid in (imports + 8, private_root, server_root, 0):
        data = private.content
        changed = data[:offset] + invalid.to_bytes(8, "little") + data[offset + 8 :]
        candidate = (*parts[:2], replace(private, content=changed), *parts[3:])
        with pytest.raises(IncompleteCoverage, match="reconstruction mismatch"):
            compare("Witnesses", candidate, _meter(), multipart=True)


def test_shared_references_still_count_towards_depth() -> None:
    region = Region(65536, _meter(Bounds(depth=3)))
    child = Node(0, (Node(0),))
    region.part(child)
    with pytest.raises(IncompleteCoverage, match="depth"):
        region.part(Node(0, (Node(0, (child,)),)))


@pytest.mark.parametrize("bounds", [Bounds(size=51839), Bounds(nodes=1833), Bounds(edges=3266)])
def test_bounds_span_all_modules_and_both_layouts(bounds: Bounds) -> None:
    meter = _meter(bounds)
    with pytest.raises(IncompleteCoverage):
        _check_layout(meter, False)
        _check_layout(meter, True)
    assert meter.size >= 50000
    assert meter.budget.transient_bytes == 0


@pytest.mark.parametrize("limits", [Limits(work=1000), Limits(transient_bytes=1)])
def test_shared_operation_limits(limits: Limits) -> None:
    meter = _meter(limits=limits)
    with pytest.raises(BudgetExceeded):
        compare("Claims", _fixture("Claims", True), meter, multipart=True)
    assert meter.budget.transient_bytes == 0


def test_header_and_source_changes_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (part,) = _fixture("Sealed", False)
    for offset in (0, 5, 6, 7, 40, 80, 88):
        data = part.content
        changed = data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1 :]
        with pytest.raises(IncompleteCoverage):
            compare("Sealed", (replace(part, content=changed),), _meter(), multipart=False)
    (tmp_path / "Sealed.lean").write_bytes(source("Sealed", multipart=False) + b"\n")
    monkeypatch.setattr(coverage, "__file__", str(tmp_path / "coverage.py"))
    with pytest.raises(IncompleteCoverage, match="source"):
        source("Sealed", multipart=False)


def test_bad_sidecar_prevents_any_seal_staging(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    imports = tmp_path / "imports"
    imports.mkdir()
    for part in _fixture("Sealed", True):
        (out / part.filename).write_bytes(part.content)
    (out / "Sealed.ir").write_bytes(b"")
    with pytest.raises(IncompleteCoverage):
        _stage(out, "Sealed", _meter(), multipart=True)
    assert not list(imports.iterdir())
    assert not list(tmp_path.glob("*.olean*"))


@pytest.mark.parametrize("kind", ["fifo", "hardlink", "symlink", "oversize"])
def test_collection_rejects_unsafe_outputs(tmp_path: Path, kind: str) -> None:
    source_file = tmp_path / "other"
    source_file.write_bytes(b"x")
    path = tmp_path / "Claims.olean"
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "hardlink":
        path.hardlink_to(source_file)
    elif kind == "symlink":
        path.symlink_to(source_file)
    else:
        path.write_bytes(b"x" * 17)
    with pytest.raises(IncompleteCoverage, match="unsafe or oversized"):
        _collect(path, 16, _meter().budget)
