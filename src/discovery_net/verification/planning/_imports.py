"""Re-export of the shared Lean 4.36 module header import scanner."""

from .._lean_syntax import (
    HeaderCause as HeaderCause,
)
from .._lean_syntax import (
    HeaderError as HeaderError,
)
from .._lean_syntax import (
    extract_imports as extract_imports,
)

__all__ = ["HeaderCause", "HeaderError", "extract_imports"]
