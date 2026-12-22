"""Domain validation error types carrying safe public reasons."""


class ValidationFailure(ValueError):
    """Deterministic domain-validation failure carrying a safe public reason."""

    def __init__(self, message: str, *, public_reason: str | None = None) -> None:
        super().__init__(message)
        self.public_reason: str = message if public_reason is None else public_reason
