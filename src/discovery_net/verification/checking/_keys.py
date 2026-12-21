"""Canonical check-key hashing for bound local artifact checks.

Computes a versioned, length-prefixed SHA-256 ``CheckKey`` from the checker
policy fingerprint, artifact role and metadata, ordered source files, and
sorted direct prerequisite verdicts. Context-local ``Ref`` names, serialized
``Bundle`` payloads, and ``CheckPolicy`` are excluded.
"""

import hashlib
import struct
from typing import Final, assert_never

from ..budget import Budget
from ..models import Artifact, Axiom, Claim, Definition, Proof, Refutation, Source
from .backends import Binding, CheckKey, InputRole

_KEY_DOMAIN: Final[bytes] = b"dn-check-key-v1\x00"
_U64: Final[struct.Struct] = struct.Struct("!Q")
_HASH_CHUNK_BYTES: Final[int] = 65_536
_UTF8_CHAR_CHUNK: Final[int] = 16_384
_INPUT_ENTRY_BYTES: Final[int] = 96
_ITEM_OVERHEAD_BYTES: Final[int] = 64
_ROLE_BYTES: Final[dict[InputRole, bytes]] = {
    "dependency": b"dependency",
    "assumption": b"assumption",
    "target": b"target",
}


class _KeyHasher:
    __slots__ = ("_budget", "_hasher", "_unbilled")

    def __init__(self, budget: Budget) -> None:
        self._budget = budget
        self._hasher = hashlib.sha256(_KEY_DOMAIN)
        self._unbilled = 0

    def _bill(self, byte_count: int) -> None:
        units, self._unbilled = divmod(self._unbilled + byte_count, _HASH_CHUNK_BYTES)
        if units:
            self._budget.charge(units)

    def add_raw(self, data: bytes) -> None:
        self._bill(len(data))
        self._hasher.update(data)

    def add_count(self, count: int) -> None:
        self._bill(8)
        self._hasher.update(_U64.pack(count))

    def add_bytes(self, data: bytes) -> None:
        size = len(data)
        self._hasher.update(_U64.pack(size))
        if size <= _HASH_CHUNK_BYTES:
            self._bill(size + 8)
            self._hasher.update(data)
            return
        self._bill(8)
        view = memoryview(data)
        for offset in range(0, size, _HASH_CHUNK_BYTES):
            chunk = view[offset : offset + _HASH_CHUNK_BYTES]
            self._bill(len(chunk))
            self._hasher.update(chunk)

    def add_str(self, text: str) -> None:
        if len(text) <= _UTF8_CHAR_CHUNK:
            upper = len(text) if text.isascii() else 4 * len(text)
            with self._budget.reserve(upper):
                self.add_bytes(text.encode("utf-8"))
            return
        with self._budget.reserve(_HASH_CHUNK_BYTES):
            total = self._utf8_pass(text, feed=False)
            self.add_count(total)
            self._utf8_pass(text, feed=True)

    def _utf8_pass(self, text: str, *, feed: bool) -> int:
        total = 0
        for offset in range(0, len(text), _UTF8_CHAR_CHUNK):
            encoded = text[offset : offset + _UTF8_CHAR_CHUNK].encode("utf-8")
            self._bill(len(encoded))
            if feed:
                self._hasher.update(encoded)
            total += len(encoded)
        return total

    def bill_item(self) -> None:
        self._bill(_ITEM_OVERHEAD_BYTES)

    def digest(self) -> CheckKey:
        return CheckKey(self._hasher.digest())


def _artifact_shape(artifact: Artifact) -> tuple[bytes, str | None, bool]:
    match artifact:
        case Definition():
            return b"definition", None, False
        case Claim(declaration=declaration):
            return b"claim", declaration, False
        case Axiom(declaration=declaration):
            return b"axiom", declaration, False
        case Proof(declaration=declaration, target=target):
            return b"proof", declaration, target is not None
        case Refutation(declaration=declaration):
            return b"refutation", declaration, True
        case _:
            assert_never(artifact)


def _hash_inputs(hasher: _KeyHasher, inputs: tuple[Binding, ...], budget: Budget) -> None:
    with budget.reserve(len(inputs) * _INPUT_ENTRY_BYTES):
        entries = sorted(
            (
                _ROLE_BYTES[binding.role],
                binding.checked.instance,
                binding.checked.checked_type,
            )
            for binding in inputs
        )
        hasher.add_count(len(entries))
        for role_bytes, instance, checked_type in entries:
            hasher.bill_item()
            hasher.add_bytes(role_bytes)
            hasher.add_bytes(instance)
            hasher.add_bytes(checked_type)


def compute_check_key(
    *,
    policy_fingerprint: bytes,
    artifact: Artifact,
    compilation_order: tuple[Source, ...],
    inputs: tuple[Binding, ...],
    budget: Budget,
) -> CheckKey:
    """Computes the canonical ``CheckKey`` digest for one bound artifact check."""
    budget.charge(1)
    hasher = _KeyHasher(budget)
    role_tag, declaration, has_target = _artifact_shape(artifact)
    hasher.add_bytes(policy_fingerprint)
    hasher.add_bytes(role_tag)
    hasher.add_str(artifact.toolchain)
    hasher.add_str(artifact.entrypoint)
    if declaration is None:
        hasher.add_raw(b"\x00")
    else:
        hasher.add_raw(b"\x01")
        hasher.add_str(declaration)
    hasher.add_raw(b"\x01" if has_target else b"\x00")
    hasher.add_count(len(compilation_order))
    for source in compilation_order:
        hasher.bill_item()
        hasher.add_str(source.path)
        hasher.add_bytes(source.content)
    _hash_inputs(hasher, inputs, budget)
    return hasher.digest()
