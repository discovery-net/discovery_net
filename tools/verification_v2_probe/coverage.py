"""Compare immutable bytes to independently reconstructed fixed modules only."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from discovery_net.verification_v2.coverage_gate import IncompleteCoverage, Region, Traversal

from .specimens import module_data

# Lean derives separate logical bases from the module name and <module>.ir.
# No base, offset or sharing information comes from the candidate.
_BASES = {
    "Claims": (0x6659BB790000, 0x0D4FF1190000),
    "Sealed": (0x143E1FF30000, 0x2E93B1B20000),
    "Witnesses": (0x5AF4403D0000, 0x3863C32F0000),
}
_SOURCES = {
    "Claims": "5b949db193debdc3102f590a9d582fdc964b287f77b9d0a27cbd24df38391772",
    "Sealed": "129e61920d8163c9cac78c565032f1d93f06a839d61b3a4ad12827eaf57fdd9e",
    "Witnesses": "81c249e3ae44cc42fee07e07e67fac8ec26b4f373faf6dab752bdf8c5ebc3014",
}
_PARTS = ("olean", "olean.server", "olean.private", "ir.sig", "ir")
WORKSPACE_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class Part:
    """File identity bound to an exact fixed module and layout."""

    filename: str
    content: bytes


def source(module: str, *, multipart: bool) -> bytes:
    """Pin the ordinary source before adding the deterministic module header."""
    if module not in _SOURCES:
        raise IncompleteCoverage("unknown source")
    with Path(__file__).with_name(f"{module}.lean").open("rb") as stream:
        raw = stream.read(1025)
    if len(raw) > 1024 or sha256(raw).hexdigest() != _SOURCES[module]:
        raise IncompleteCoverage("changed fixture source")
    if not multipart:
        return raw
    header = b"public import Sealed\n" if module == "Witnesses" else b""
    return (
        b"module\n" + header + b"@[expose] public section\n" + raw.removeprefix(b"import Sealed\n")
    )


def filenames(module: str, *, multipart: bool) -> tuple[str, ...]:
    if type(module) is not str or module not in _BASES or type(multipart) is not bool:
        raise IncompleteCoverage("unsupported module or layout")
    return tuple(f"{module}.{part}" for part in (_PARTS if multipart else _PARTS[:1]))


def compare(
    module: str, candidates: tuple[Part, ...], traversal: Traversal, *, multipart: bool
) -> None:
    """Check every byte, in fixed part order, under one traversal and workspace lease.

    Inputs are never interpreted as native objects. No output grants authority
    to import, seal or authorize evidence.
    """
    with traversal.budget.reserve(WORKSPACE_BYTES):
        _compare(module, candidates, traversal, multipart=multipart)


def _compare(
    module: str, candidates: tuple[Part, ...], traversal: Traversal, *, multipart: bool
) -> None:
    expected = filenames(module, multipart=multipart)
    if type(candidates) is not tuple or len(candidates) != len(expected):
        raise IncompleteCoverage("wrong part count")
    base, ir_base = _BASES[module]
    region = Region(base, traversal)
    for path, part in zip(expected, candidates, strict=True):
        traversal.budget.charge()
        if type(part) is not Part or type(part.filename) is not str or part.filename != path:
            raise IncompleteCoverage("wrong part or owner")
        if (
            type(part.content) is not bytes
            or len(part.content) > traversal.bounds.size - traversal.size
        ):
            raise IncompleteCoverage("expected bounded immutable bytes")
        suffix = path.removeprefix(f"{module}.")
        if suffix == "ir.sig":
            region = Region(ir_base, traversal)
        traversal.budget.charge(len(part.content))
        root = module_data(module, suffix, multipart=multipart)
        if region.part(root) != part.content:
            raise IncompleteCoverage(f"reconstruction mismatch for {path}")
    traversal.budget.check()
