"""Trusted configuration for the experimental verifier."""

from dataclasses import dataclass, replace
from typing import Final, Literal

from .identity import digest_record
from .resources import Limits

MAX_CANDIDATES = 256
_INFERENCE: Final = "wfs-citation-v3"
_TEST_INSTALLATION = digest_record("installation", {"implementation": "synthetic"})
_DEFAULT_LIMITS = Limits()


@dataclass(frozen=True, slots=True, kw_only=True)
class Installation:
    """Identify a test installation and the artifact pin it supports."""

    toolchain: str = "leanprover/lean4:v4.36.0"
    fingerprint: bytes = _TEST_INSTALLATION

    def __post_init__(self) -> None:
        if (
            type(self.toolchain) is not str
            or len(self.toolchain) > 512
            or not self.toolchain.strip()
            or len(self.toolchain.encode()) > 512
        ):
            raise ValueError("toolchain must be a nonempty UTF-8 pin of at most 512 bytes")
        if type(self.fingerprint) is not bytes or len(self.fingerprint) != 32:
            raise ValueError("installation fingerprint must be a 32-byte digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class Policy:
    """Experimental assurance with one installed inference version and finite limits."""

    installation: Installation = Installation()
    inference: Literal["wfs-citation-v3"] = _INFERENCE
    assurance: Literal["experimental"] = "experimental"
    limits: Limits = _DEFAULT_LIMITS
    max_candidates: int = MAX_CANDIDATES

    def __post_init__(self) -> None:
        if type(self.assurance) is not str or self.assurance != "experimental":
            raise ValueError("only experimental assurance is available")
        if type(self.inference) is not str or self.inference != _INFERENCE:
            raise ValueError("unknown inference version")
        if type(self.installation) is not Installation or type(self.limits) is not Limits:
            raise ValueError("expected an installation and limits")
        if type(self.max_candidates) is not int or not 0 <= self.max_candidates <= MAX_CANDIDATES:
            raise ValueError("candidate limit must be an integer between 0 and 256")
        if self.limits.seconds is None:
            object.__setattr__(
                self, "limits", replace(self.limits, seconds=_DEFAULT_LIMITS.seconds)
            )

    def restrict(self, limits: Limits | None, max_candidates: int) -> "Policy":
        """Combine ceilings with stricter operation or call options."""
        current = self.limits
        if limits is not None:
            seconds = current.seconds
            if limits.seconds is not None and seconds is not None:
                seconds = min(seconds, limits.seconds)
            current = Limits(
                work=min(current.work, limits.work),
                transient_bytes=min(current.transient_bytes, limits.transient_bytes),
                seconds=seconds,
            )
        return replace(
            self, limits=current, max_candidates=min(self.max_candidates, max_candidates)
        )

    @property
    def digest(self) -> bytes:
        """Bind reports to their configuration without using clocks or cache state."""
        limits = self.limits
        assert limits.seconds is not None
        return digest_record(
            "policy",
            {
                "inference": self.inference,
                "assurance": self.assurance,
                "installation": (self.installation.toolchain, self.installation.fingerprint.hex()),
                "limits": (limits.work, limits.transient_bytes, float(limits.seconds).hex()),
                "max_candidates": self.max_candidates,
            },
        )
