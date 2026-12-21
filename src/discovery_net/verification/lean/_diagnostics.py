"""Pure stdlib diagnostic log sanitization for ``verification.lean``."""


def sanitize_log_detail(detail: str, *, max_len: int = 256) -> str:
    """Strips control/non-printable chars, collapses whitespace, and truncates."""
    cleaned = [
        " " if ch.isspace() else ch
        for ch in detail
        if ch.isspace() or (ch.isprintable() and not (0x7F <= ord(ch) <= 0x9F))
    ]
    collapsed = " ".join("".join(cleaned).split())
    if len(collapsed) <= max_len:
        return collapsed
    if max_len <= 3:
        return collapsed[: max(0, max_len)]
    return collapsed[: max_len - 3] + "..."
