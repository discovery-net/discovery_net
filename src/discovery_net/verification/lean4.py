"""Lean verifier facade and session orchestration."""

from __future__ import annotations

import math
import tempfile
import time
import weakref
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import final

from discovery_net.knowledge_graph import (
    ArtifactRef,
)

from . import candidates
from .artifacts import (
    _set_tree_writable,
)
from .artifacts import _VerifiedNode as _VerifiedNode
from .candidates import Search, SearchBudget
from .certificates import FailureKind, _VerificationFailure
from .certificates import VerificationResult as VerificationResult
from .certificates import VerificationStatus as VerificationStatus
from .certificates import _UnverifiableError as _UnverifiableError
from .closure import plan
from .compiler import Runtime
from .evaluation import evaluate
from .local import Session, build, gather
from .lookup import ContributionLookup as ContributionLookup
from .lookup import ContributionSource as ContributionSource
from .lookup import _as_lookup
from .process_limits import Limits
from .sandbox import _wrap_with_os_sandbox as _wrap_with_os_sandbox
from .toolchain import _require_matching_toolchain, _ToolchainInfo, discover


@final
class LeanVerifier:
    """Verifies Lean 4 contributions via isolated compilation and kernel replay."""

    __slots__ = (
        "__weakref__",
        "_allow_unsandboxed",
        "_budget",
        "_checker_finalizer",
        "_lean_binary",
        "_limits",
        "_mathlib_root",
        "_search",
        "_timeout_seconds",
        "_toolchain_info",
        "_total_timeout_seconds",
    )

    def __init__(
        self,
        *,
        lean_binary: str = "lean",
        mathlib_root: Path | None = None,
        timeout_seconds: float = 60.0,
        total_timeout_seconds: float = 300.0,
        allow_unsandboxed: bool = False,
        memory_max_bytes: int = 2 << 30,
        max_output_bytes: int = 4 << 20,
        max_olean_bytes: int = 64 << 20,
        max_artifact_olean_bytes: int = 128 << 20,
        max_tmpfs_bytes: int = 128 << 20,
        max_pids: int = 64,
        checker_max_heartbeats: int = 200_000_000,
        cgroup_root: Path | None = None,
        limits: Limits | None = None,
        search_budget: SearchBudget | None = None,
    ) -> None:
        if not isinstance(lean_binary, str) or not lean_binary.strip():
            raise ValueError("lean_binary must not be blank")
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be a finite positive number")
        if (
            not isinstance(total_timeout_seconds, (int, float))
            or isinstance(total_timeout_seconds, bool)
            or not math.isfinite(total_timeout_seconds)
            or total_timeout_seconds <= 0
        ):
            raise ValueError("total_timeout_seconds must be a finite positive number")
        if not isinstance(allow_unsandboxed, bool):
            raise TypeError("allow_unsandboxed must be a bool")
        self._limits = limits or Limits(
            memory_max_bytes,
            max_output_bytes,
            max_olean_bytes,
            max_artifact_olean_bytes,
            max_tmpfs_bytes,
            max_pids,
            checker_max_heartbeats,
            cgroup_root,
        )
        self._budget = search_budget or SearchBudget()
        self._search: dict[ArtifactRef, Search] = {}
        self._lean_binary = lean_binary
        self._mathlib_root = mathlib_root
        self._timeout_seconds = float(timeout_seconds)
        self._total_timeout_seconds = float(total_timeout_seconds)
        self._allow_unsandboxed = allow_unsandboxed
        self._toolchain_info: _ToolchainInfo | None = None
        self._checker_finalizer: (
            weakref.finalize[[tempfile.TemporaryDirectory[str]], LeanVerifier] | None
        ) = None

    def close(self) -> None:
        """Release any temporary files created for the compiled kernel checker."""
        finalizer = self._checker_finalizer
        self._checker_finalizer = None
        self._toolchain_info = None
        if finalizer is not None:
            finalizer()

    def __enter__(self) -> LeanVerifier:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def local_lean_version(self) -> str:
        """Return the version string of the configured local `lean` binary."""
        return self._ensure_toolchain().version

    def verify(
        self,
        reference: ArtifactRef,
        contributions: ContributionSource,
        *,
        proof_hints: Mapping[ArtifactRef, ArtifactRef] | None = None,
    ) -> VerificationResult:
        """Evaluate local evidence plus reachable witnesses. Hints must match exact targets."""
        return self._verify(reference, contributions, proof_hints or {})

    def verify_local(
        self, reference: ArtifactRef, contributions: ContributionSource
    ) -> VerificationResult:
        """Check only the requested artifact and its signed, pinned inputs."""
        return self._verify(reference, contributions, None)

    def _verify(
        self,
        ref: ArtifactRef,
        source: ContributionSource,
        hints: Mapping[ArtifactRef, ArtifactRef] | None,
    ) -> VerificationResult:
        end = time.monotonic() + self._total_timeout_seconds
        lookup = _as_lookup(source)
        item = lookup.get(ref)
        if not item or not item.lean:
            return VerificationResult(
                artifact_ref=ref,
                status=VerificationStatus.FAILED,
                reason="artifact was not found or does not declare a LeanSpec",
            )
        base = VerificationResult(
            artifact_ref=ref,
            role=item.lean.role,
            target=item.lean.target,
            declaration=item.lean.declaration,
            status=VerificationStatus.UNVERIFIABLE,
        )
        try:
            with tempfile.TemporaryDirectory() as tmp:
                session = Session(lookup, Path(tmp).resolve(), end)
                (session.root / "trusted_oleans").mkdir()
                node = self._compile_and_verify_node(reference=ref, session=session)
                session.record(ref, node)
                if hints is None:
                    return replace(evaluate(ref, [session.evidence[ref]]), search_complete=False)
                return self._resolve(ref, session, hints)
        except _VerificationFailure as error:
            return replace(base, status=VerificationStatus.FAILED, reason=str(error))
        except _UnverifiableError as error:
            return replace(
                base, reason=str(error), failure_kind=error.failure_kind, search_complete=False
            )
        except OSError as error:
            return replace(
                base,
                reason=f"verification I/O error ({error.errno})",
                failure_kind=FailureKind.OPERATIONAL_ERROR,
                search_complete=False,
            )

    def _resolve(
        self, ref: ArtifactRef, session: Session, hints: Mapping[ArtifactRef, ArtifactRef]
    ) -> VerificationResult:
        pending: dict[ArtifactRef, str] = {}
        end = session.deadline

        def attempt(witness: ArtifactRef, until: float) -> bool:
            session.deadline = until
            try:
                node = self._compile_and_verify_node(reference=witness, session=session)
                session.record(witness, node)
            except _VerificationFailure:
                pending.pop(witness, None)
                return True
            except (_UnverifiableError, OSError) as error:
                pending[witness] = (
                    str(error) if isinstance(error, _UnverifiableError) else "I/O failure"
                )
                return False
            finally:
                session.deadline = end
            pending.pop(witness, None)
            return True

        try:
            refs = candidates.discover(session.lookup, ref, hints, session.guard)
            outcome = candidates.probe(
                refs,
                tuple(hints.values()),
                self._search.setdefault(ref, Search()),
                attempt,
                end,
                budget=self._budget,
            )
            complete = outcome.complete
        except _UnverifiableError as error:
            pending[ref] = str(error)
            complete = False
        return replace(
            evaluate(ref, session.evidence.values()),
            advisories=tuple(sorted(pending.items())),
            search_complete=complete,
        )

    def _compile_and_verify_node(
        self, *, reference: ArtifactRef, session: Session
    ) -> _VerifiedNode:
        if reference in session.nodes:
            return session.nodes[reference]
        tool = self._ensure_toolchain(deadline=session.deadline)
        item = session.lookup.get(reference)
        assert item and item.lean
        version = item.lean.toolchain
        _require_matching_toolchain(version, tool.version)
        reserved = tool.mathlib.reserved_roots if tool.mathlib else frozenset()
        runtime = self._runtime(tool, session.deadline)
        for node in plan(session.lookup, reference, version, reserved, self._limits, session.guard):
            if node.ref not in session.nodes:
                session.record(node.ref, build(node, gather(node, session), session, runtime))
        return session.nodes[reference]

    def _ensure_toolchain(self, *, deadline: float | None = None) -> _ToolchainInfo:
        if self._toolchain_info is None:
            temp = tempfile.TemporaryDirectory()
            try:
                self._toolchain_info = discover(
                    self._lean_binary,
                    self._mathlib_root,
                    Path(temp.name).resolve(),
                    deadline or time.monotonic() + self._total_timeout_seconds,
                )
                self._checker_finalizer = weakref.finalize(self, _cleanup_tempdir_obj, temp)
            except BaseException:
                _cleanup_tempdir_obj(temp)
                raise
        return self._toolchain_info

    def _runtime(self, tool: _ToolchainInfo, end: float) -> Runtime:
        return Runtime(tool, self._limits, end, self._timeout_seconds, self._allow_unsandboxed)


def _cleanup_tempdir_obj(tempdir: tempfile.TemporaryDirectory[str]) -> None:
    _set_tree_writable(Path(tempdir.name))
    tempdir.cleanup()
