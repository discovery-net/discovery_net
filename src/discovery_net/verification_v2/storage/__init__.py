"""Bounded check stores implementing ``checking.backends.CheckStore``.

Provides ``MemoryCheckStore`` (in-memory vault) and ``DiskCheckStore``
(POSIX-hardened persistent vault backed by SQLite WAL and content-addressed
replay blobs), both retaining conclusive ``Record`` values and terminal,
non-evictable ``Dispute`` markers keyed by ``CheckKey``.

Store implementations are pure key-value vaults keyed by ``CheckKey``; they
depend only on the standard library and ``verification_v2`` contracts.
"""

from ._disk import DiskCheckStore
from ._memory import MemoryCheckStore

__all__ = ["DiskCheckStore", "MemoryCheckStore"]
