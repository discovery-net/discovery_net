"""Bounded check stores implementing ``checking.backends.CheckStore``.

Provides ``MemoryCheckStore``, a bounded, thread-safe in-memory vault retaining
conclusive ``Record`` values and terminal, non-evictable ``Dispute`` markers
keyed by ``CheckKey``.

Store implementations are pure key-value vaults keyed by ``CheckKey``; they
depend only on the standard library and ``verification_v2`` contracts.
"""

from ._memory import MemoryCheckStore

__all__ = ["MemoryCheckStore"]
