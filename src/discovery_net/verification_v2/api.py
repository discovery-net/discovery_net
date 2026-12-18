"""SDK compatibility and conversion of terminal failures to public results."""

from __future__ import annotations

import time
from pathlib import Path
from typing import final

from discovery_net.knowledge_graph import ArtifactRef

from .coordinator import Coordinator
from .evidence import Resolver, Store
from .execution import Run
from .model import (
    ContributionSource,
    Counts,
    FailureKind,
    Incomplete,
    Rejected,
    VerificationResult,
    VerificationStatus,
)
from .plan import Planner, Snapshot
from .process import (
    DEFAULT_CHECKER_MAX_HEARTBEATS,
    DEFAULT_MAX_ARTIFACT_OLEAN_BYTES,
    DEFAULT_MAX_OLEAN_BYTES,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_PIDS,
    DEFAULT_MAX_TMPFS_BYTES,
    DEFAULT_MEMORY_MAX_BYTES,
    Limits,
    resolve_default_cgroup_root,
)
from .toolchain import Toolchain


@final
class LeanVerifier:
    """Bind an operator-selected Lean environment to a bounded local evidence store."""

    def __init__(
        self,
        *,
        lean_binary: str = "lean",
        mathlib_root: Path | None = None,
        timeout_seconds: float = 60.0,
        total_timeout_seconds: float = 300.0,
        allow_unsandboxed: bool = False,
        memory_max_bytes: int = DEFAULT_MEMORY_MAX_BYTES,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        max_olean_bytes: int = DEFAULT_MAX_OLEAN_BYTES,
        max_artifact_olean_bytes: int = DEFAULT_MAX_ARTIFACT_OLEAN_BYTES,
        max_tmpfs_bytes: int = DEFAULT_MAX_TMPFS_BYTES,
        max_pids: int = DEFAULT_MAX_PIDS,
        checker_max_heartbeats: int = DEFAULT_CHECKER_MAX_HEARTBEATS,
        cgroup_root: Path | None = None,
    ) -> None:
        if not isinstance(lean_binary, str) or not lean_binary.strip():
            raise ValueError("lean_binary must not be blank")
        self._limits = Limits(
            timeout_seconds=timeout_seconds,
            total_timeout_seconds=total_timeout_seconds,
            allow_unsandboxed=allow_unsandboxed,
            memory_max_bytes=memory_max_bytes,
            max_output_bytes=max_output_bytes,
            max_olean_bytes=max_olean_bytes,
            max_artifact_olean_bytes=max_artifact_olean_bytes,
            max_tmpfs_bytes=max_tmpfs_bytes,
            max_pids=max_pids,
            checker_max_heartbeats=checker_max_heartbeats,
            cgroup_root=cgroup_root or resolve_default_cgroup_root(),
        )
        self._toolchain = Toolchain(lean_binary, mathlib_root)
        self._store = Store(max_artifact_olean_bytes)
        self.counts = Counts()

    def close(self) -> None:
        tools = self._toolchain
        tools.close()
        self._toolchain = Toolchain(tools.binary, tools.mathlib)
        self._store = Store(self._limits.max_artifact_olean_bytes)

    def __enter__(self) -> LeanVerifier:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def local_lean_version(self) -> str:
        return self._toolchain.version

    def verify(
        self, reference: ArtifactRef, contributions: ContributionSource
    ) -> VerificationResult:
        run = Run(self._limits, time.monotonic() + self._limits.total_timeout_seconds, self.counts)
        spec = None
        kind: FailureKind | None = None
        try:
            snapshot = Snapshot.read(contributions)
            spec = snapshot.spec(reference)
            self._toolchain.check_pin(spec.toolchain)
            _, environment = self._toolchain.pinned
            planner = Planner(snapshot, environment, self.counts)
            resolver = Resolver(self._toolchain, run, self._store)
            return Coordinator(planner, resolver).verify(reference)
        except Rejected as error:
            reason = str(error)
        except Incomplete as error:
            reason, kind = str(error), error.kind
        except (OSError, ValueError) as error:
            reason, kind = str(error), FailureKind.OPERATIONAL_ERROR
        return VerificationResult(
            artifact_ref=reference,
            role=spec.role if spec else None,
            declaration=spec.declaration if spec else None,
            target=spec.target if spec else None,
            status=VerificationStatus.UNVERIFIABLE if kind else VerificationStatus.FAILED,
            reason=reason,
            failure_kind=kind,
        )
