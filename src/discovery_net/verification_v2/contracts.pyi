"""Immutable mathematical inputs and local observations shared across the core."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal, NewType

Ref = NewType("Ref", str)
"""A label within one context. A label alone cannot identify reusable evidence."""

class Kind(StrEnum):
    DEFINITION = "definition"
    CLAIM = "claim"
    AXIOM = "axiom"
    PROOF = "proof"
    REFUTATION = "refutation"

@dataclass(frozen=True, slots=True)
class Source:
    path: str
    content: bytes

@dataclass(frozen=True, slots=True, kw_only=True)
class Artifact:
    ref: Ref
    kind: Kind
    toolchain: str
    entrypoint: str
    sources: tuple[Source, ...]
    declaration: str | None = ...
    dependencies: tuple[Ref, ...] = ...
    assumptions: tuple[Ref, ...] = ...
    target: Ref | None = ...

@dataclass(frozen=True, slots=True)
class VerificationContext:
    artifacts: tuple[Artifact, ...]

@dataclass(frozen=True, slots=True, kw_only=True)
class VerificationRequest:
    context: VerificationContext
    root: Ref

@dataclass(frozen=True, slots=True)
class Discharge:
    consumer: Ref
    premise: Ref
    witness: Ref

@dataclass(frozen=True, slots=True)
class Derivation:
    """A selected root witness and the witnesses chosen to discharge its premises."""

    root_witness: Ref
    discharges: tuple[Discharge, ...] = ...

@dataclass(frozen=True, slots=True)
class Checked:
    """An exact local binding. Its premises can still be open or defeated."""

    instance: bytes
    checked_type: bytes

@dataclass(frozen=True, slots=True)
class Rejected:
    """Definitive failure of the proposed binding."""

    cause: str

@dataclass(frozen=True, slots=True)
class Incomplete:
    """Operational uncertainty supplies no support for either sign."""

    cause: str
    blocker: Ref | None = ...

type LocalOutcome = Checked | Rejected | Incomplete
type Mode = Literal["reuse", "replay", "rebuild", "rebuild_closure"]

@dataclass(frozen=True, slots=True)
class Observation:
    ref: Ref
    result: LocalOutcome
    premises: tuple[Ref, ...]
