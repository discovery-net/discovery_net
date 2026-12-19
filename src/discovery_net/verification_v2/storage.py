"""Private, process-local storage for bounded test results. No durable bindings."""

from collections import OrderedDict
from collections.abc import Iterator
from contextlib import contextmanager

from .evidence import Discrepancy


class MemoryStore[T]:
    """Bounded by slots. The resolver supplies only fixed-size keys and bounded values.

    Preserve both sides of a disagreement for this store's lifetime. If all slots
    are disputed, further unique results can still be returned without retention.
    """

    def __init__(self, capacity: int) -> None:
        if type(capacity) is not int or not 0 <= capacity <= 4096:
            raise ValueError("expected between 0 and 4096 memory slots")
        self._capacity = capacity
        self._records: OrderedDict[bytes, T] = OrderedDict()
        self._disputes: dict[bytes, Discrepancy[T]] = {}
        self._pins = 0

    @contextmanager
    def pin_baseline(self) -> Iterator[None]:
        """Allow commits to free slots and defer eviction while a baseline is pinned."""
        self._pins += 1
        try:
            yield
        finally:
            self._pins -= 1

    def lookup(self, key: bytes) -> T | Discrepancy[T] | None:
        if key in self._records:
            self._records.move_to_end(key)
            return self._records[key]
        return self._disputes.get(key)

    def quarantine(self, key: bytes, result: T) -> Discrepancy[T]:
        """Replace an existing record with both sides of a confirmed disagreement."""
        conflict = Discrepancy(self._records.pop(key), result)
        self._disputes[key] = conflict
        return conflict

    def insert(self, key: bytes, result: T) -> None:
        """Publish a new observation under exclusive admission."""
        if key in self._records or key in self._disputes:
            raise ValueError("cannot overwrite retained evidence")
        available = self._capacity - len(self._disputes)
        if not available:
            return
        if len(self._records) == available:
            if self._pins:
                return
            self._records.popitem(last=False)
        self._records[key] = result

    def clear(self) -> None:
        self._records.clear()
        self._disputes.clear()
