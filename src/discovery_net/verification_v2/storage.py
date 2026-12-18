"""Private, process-local storage for bounded test results. No durable bindings."""

from collections import OrderedDict
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Discrepancy[T]:
    first: T
    second: T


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

    def lookup(self, key: bytes) -> T | Discrepancy[T] | None:
        if key in self._records:
            self._records.move_to_end(key)
            return self._records[key]
        return self._disputes.get(key)

    def retain(self, key: bytes, result: T) -> T | Discrepancy[T]:
        """Check even a forced recheck against previous conclusive observations."""
        if key in self._disputes:
            return self._disputes[key]
        if key in self._records and self._records[key] != result:
            conflict = Discrepancy(self._records.pop(key), result)
            self._disputes[key] = conflict
            return conflict
        available = self._capacity - len(self._disputes)
        if available:
            if key not in self._records and len(self._records) == available:
                self._records.popitem(last=False)
            self._records[key] = result
        return result

    def clear(self) -> None:
        self._records.clear()
        self._disputes.clear()
