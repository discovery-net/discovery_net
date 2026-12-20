"""Eviction policy tracking unpinned check records in LRU order."""

from collections import OrderedDict
from typing import Protocol

from ..checking.backends import CheckKey


class _EvictionPolicy(Protocol):
    @property
    def evictable_count(self) -> int: ...

    def add_unpinned(self, key: CheckKey) -> None: ...

    def touch_if_unpinned(self, key: CheckKey) -> None: ...

    def mark_pinned(self, key: CheckKey) -> None: ...

    def mark_unpinned(self, key: CheckKey) -> None: ...

    def remove(self, key: CheckKey) -> None: ...

    def pop_oldest(self) -> CheckKey: ...


class _UnpinnedLruPolicy:
    """LRU eviction tracker containing only currently unpinned record keys."""

    __slots__ = ("_order",)

    def __init__(self) -> None:
        self._order: OrderedDict[CheckKey, None] = OrderedDict()

    @property
    def evictable_count(self) -> int:
        return len(self._order)

    def add_unpinned(self, key: CheckKey) -> None:
        self._order[key] = None
        self._order.move_to_end(key)

    def touch_if_unpinned(self, key: CheckKey) -> None:
        if key in self._order:
            self._order.move_to_end(key)

    def mark_pinned(self, key: CheckKey) -> None:
        self._order.pop(key, None)

    def mark_unpinned(self, key: CheckKey) -> None:
        self._order[key] = None
        self._order.move_to_end(key)

    def remove(self, key: CheckKey) -> None:
        self._order.pop(key, None)

    def pop_oldest(self) -> CheckKey:
        key, _ = self._order.popitem(last=False)
        return key
