"""Logical byte-size estimation for stored check records and disputes."""

from typing import Final, Protocol, assert_never

from ..checking.backends import CheckedBundle, CheckKey, Dispute, Record, Verdict
from ..models import Checked, Rejected

_MAX_SQLITE_INT: Final[int] = (1 << 63) - 1


def validate_positive_int(name: str, value: int) -> int:
    """Validates that ``value`` is a positive 64-bit signed integer (excluding ``bool``)."""
    if isinstance(value, bool) or value <= 0 or value > _MAX_SQLITE_INT:
        raise ValueError(f"{name} must be a positive int <= {_MAX_SQLITE_INT}")
    return value


class _SizeEstimator(Protocol):
    def record_bytes_within(self, key: CheckKey, record: Record, limit: int) -> int | None: ...

    def dispute_bytes(self, key: CheckKey, dispute: Dispute) -> int: ...


def _utf8_len(text: str) -> int:
    return len(text) if text.isascii() else len(text.encode("utf-8"))


def _utf8_len_within(text: str, limit: int) -> int | None:
    if len(text) > limit:
        return None
    size = _utf8_len(text)
    return size if size <= limit else None


def _verdict_bytes(verdict: Verdict) -> int:
    match verdict:
        case Checked(instance=instance, checked_type=checked_type):
            return len(instance) + len(checked_type)
        case Rejected(cause=cause):
            return _utf8_len(cause)
        case _:
            assert_never(verdict)


class _LogicalByteEstimator:
    """Byte-size estimator counting raw bytes and UTF-8 cause lengths."""

    __slots__ = ()

    def record_bytes_within(self, key: CheckKey, record: Record, limit: int) -> int | None:
        key_len = len(key)
        if key_len > limit:
            return None
        remaining = limit - key_len
        match record:
            case CheckedBundle(checked=checked, bundle=bundle):
                size = _verdict_bytes(checked) + len(bundle)
                return key_len + size if size <= remaining else None
            case Rejected(cause=cause):
                cause_len = _utf8_len_within(cause, remaining)
                return key_len + cause_len if cause_len is not None else None
            case _:
                assert_never(record)

    def dispute_bytes(self, key: CheckKey, dispute: Dispute) -> int:
        return len(key) + _verdict_bytes(dispute.first) + _verdict_bytes(dispute.second)
