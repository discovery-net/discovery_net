# Deterministic, anti-spoofing Lean 4 verifier ("Lean in, Lean out").

from __future__ import annotations

import json
import math
import os
import re
import resource
import shutil
import subprocess
import tempfile
import weakref
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final, Protocol, final

from discovery_net.indexing import KnowledgeGraphIndex
from discovery_net.knowledge_graph import (
    ArtifactRef,
    Contribution,
    ContributionKind,
    LeanRole,
    validate_lean_module_path,
)
from discovery_net.node.store.artifact_ledger_store import ArtifactLedgerSnapshot
from discovery_net.verification._checker_source import (
    CHECKER_MODULE_PATH,
    CHECKER_RUNNER_SOURCE,
    load_checker_lean_source,
)
from discovery_net.wire import artifact_ref as envelope_artifact_ref
from discovery_net.wire import decode_payload

_LEAN_VERSION_RE: Final = re.compile(r"version\s+(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)")
_IMPORT_LINE_RE: Final = re.compile(r"^\s*(?:(?:public|private)\s+)?import\s+([A-Za-z0-9_.]+)")
_ALLOWED_DEPENDENCY_ROLES: Final = frozenset({LeanRole.CONTEXT, LeanRole.PROOF})


class VerificationStatus(StrEnum):
    """The deterministic verification outcome for one Lean contribution."""

    VERIFIED = "verified"
    CONDITIONAL = "conditional"
    FAILED = "failed"


@dataclass(frozen=True, slots=True, kw_only=True)
class VerificationResult:
    """Structured result of verifying a Lean contribution against a ledger."""

    artifact_ref: ArtifactRef
    status: VerificationStatus
    role: LeanRole | None = None
    declaration: str | None = None
    target: ArtifactRef | None = None
    axioms: tuple[str, ...] = ()
    undischarged_assumptions: tuple[ArtifactRef, ...] = ()
    discharged_assumptions: tuple[ArtifactRef, ...] = ()
    refuted_assumptions: tuple[ArtifactRef, ...] = ()
    reason: str | None = None


class ContributionLookup(Protocol):
    """Read-only view over committed contributions for verification."""

    def get(self, reference: ArtifactRef) -> Contribution | None:
        """Return the contribution identified by reference, if present."""

    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]:
        """Return all known contributions in deterministic order."""


type ContributionSource = (
    ContributionLookup
    | Mapping[ArtifactRef, Contribution]
    | KnowledgeGraphIndex
    | ArtifactLedgerSnapshot
)


@dataclass(frozen=True, slots=True)
class _MappingLookup:
    contributions: Mapping[ArtifactRef, Contribution]

    def get(self, reference: ArtifactRef) -> Contribution | None:
        return self.contributions.get(reference)

    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]:
        return tuple(self.contributions.items())


@dataclass(frozen=True, slots=True)
class _IndexLookup:
    index: KnowledgeGraphIndex

    def get(self, reference: ArtifactRef) -> Contribution | None:
        indexed = self.index.get(reference)
        if indexed is None or not isinstance(indexed.artifact, Contribution):
            return None
        return indexed.artifact

    def all_contributions(self) -> tuple[tuple[ArtifactRef, Contribution], ...]:
        items: list[tuple[ArtifactRef, Contribution]] = []
        for indexed in self.index.contributions():
            if isinstance(indexed.artifact, Contribution):
                items.append((indexed.artifact_ref, indexed.artifact))
        return tuple(items)


def _as_lookup(source: ContributionSource) -> ContributionLookup:
    if isinstance(source, KnowledgeGraphIndex):
        return _IndexLookup(index=source)
    if isinstance(source, ArtifactLedgerSnapshot):
        index = KnowledgeGraphIndex()
        index.refresh(source)
        return _IndexLookup(index=index)
    if isinstance(source, Mapping):
        return _MappingLookup(contributions=source)
    return source


def snapshot_contributions(snapshot: ArtifactLedgerSnapshot) -> dict[ArtifactRef, Contribution]:
    """Decode all contributions from a ledger snapshot into a lookup map."""
    result: dict[ArtifactRef, Contribution] = {}
    for entry in snapshot.entries:
        for envelope in entry.transaction.envelopes:
            artifact = decode_payload(envelope.payload_type, envelope.payload)
            if isinstance(artifact, Contribution):
                result[envelope_artifact_ref(envelope)] = artifact
    return result


@dataclass(frozen=True, slots=True)
class _OleanEntry:
    module: str
    path: Path

    def to_json(self) -> dict[str, str]:
        return {"module": self.module, "path": str(self.path)}


@dataclass(frozen=True, slots=True)
class _VerifiedNode:
    ref: ArtifactRef
    role: LeanRole
    declaration: str | None
    self_oleans: tuple[_OleanEntry, ...]
    dep_oleans: tuple[_OleanEntry, ...]
    sealed_entrypoint_olean: _OleanEntry | None
    axioms: tuple[str, ...]
    transitive_assumptions: tuple[ArtifactRef, ...]
    assumption_decl_names: frozenset[str]


class _VerificationError(RuntimeError):
    """Internal fail-closed verification error converted into VerificationResult.FAILED."""


@dataclass(frozen=True, slots=True)
class _ToolchainInfo:
    version: str
    sysroot: Path
    libdir: Path
    lean_exe: str
    checker_dir: Path
    checker_runner: Path
    checker_executable: Path | None


@final
class LeanVerifier:
    """Verifies Lean 4 contributions via isolated compilation and kernel replay."""

    __slots__ = (
        "__weakref__",
        "_checker_tempdir",
        "_lean_binary",
        "_timeout_seconds",
        "_toolchain_info",
    )

    def __init__(
        self,
        *,
        lean_binary: str = "lean",
        timeout_seconds: float = 60.0,
    ) -> None:
        if not isinstance(lean_binary, str) or not lean_binary.strip():
            raise ValueError("lean_binary must not be blank")
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be positive")
        self._lean_binary = lean_binary
        self._timeout_seconds = float(timeout_seconds)
        self._toolchain_info: _ToolchainInfo | None = None
        self._checker_tempdir: tempfile.TemporaryDirectory[str] | None = None
        weakref.finalize(self, _cleanup_tempdir, self)

    def close(self) -> None:
        """Release any temporary files created for the compiled kernel checker."""
        if self._checker_tempdir is not None:
            _set_tree_writable(Path(self._checker_tempdir.name))
            self._checker_tempdir.cleanup()
            self._checker_tempdir = None
            self._toolchain_info = None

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
    ) -> VerificationResult:
        """Verify one Lean contribution and resolve any assumption discharges."""
        lookup = _as_lookup(contributions)
        with tempfile.TemporaryDirectory(prefix="discovery_net_verify_") as session_root:
            session_dir = Path(session_root)
            verified_cache: dict[ArtifactRef, _VerifiedNode] = {}
            result_cache: dict[ArtifactRef, VerificationResult] = {}
            return self._verify_with_discharge(
                reference=reference,
                lookup=lookup,
                session_dir=session_dir,
                verified_cache=verified_cache,
                result_cache=result_cache,
                discharge_stack=frozenset(),
            )

    def _verify_with_discharge(
        self,
        *,
        reference: ArtifactRef,
        lookup: ContributionLookup,
        session_dir: Path,
        verified_cache: dict[ArtifactRef, _VerifiedNode],
        result_cache: dict[ArtifactRef, VerificationResult],
        discharge_stack: frozenset[ArtifactRef],
    ) -> VerificationResult:
        cached_result = result_cache.get(reference)
        if cached_result is not None:
            return cached_result

        contribution = lookup.get(reference)
        if contribution is None:
            return VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.FAILED,
                reason=f"artifact '{reference}' was not found",
            )
        if contribution.lean is None:
            return VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.FAILED,
                reason=f"artifact '{reference}' does not declare a LeanSpec",
            )
        spec = contribution.lean

        try:
            node = self._compile_and_verify_node(
                reference=reference,
                lookup=lookup,
                session_dir=session_dir,
                verified_cache=verified_cache,
                stack=frozenset(),
            )
        except _VerificationError as error:
            failed = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.FAILED,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                reason=str(error),
            )
            result_cache[reference] = failed
            return failed

        if not node.transitive_assumptions:
            verified = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.VERIFIED,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                axioms=node.axioms,
            )
            result_cache[reference] = verified
            return verified

        next_stack = discharge_stack | {reference}
        discharged: list[ArtifactRef] = []
        undischarged: list[ArtifactRef] = []
        refuted: list[ArtifactRef] = []

        all_items = lookup.all_contributions()
        for assumed_ref in node.transitive_assumptions:
            assumed_contrib = lookup.get(assumed_ref)
            if assumed_contrib is None:
                undischarged.append(assumed_ref)
                continue

            if self._is_assumption_refuted(
                assumed_ref=assumed_ref,
                all_items=all_items,
                lookup=lookup,
                session_dir=session_dir,
                verified_cache=verified_cache,
                result_cache=result_cache,
                discharge_stack=next_stack,
            ):
                refuted.append(assumed_ref)
                continue

            if assumed_contrib.kind is ContributionKind.AXIOM:
                undischarged.append(assumed_ref)
                continue

            if self._is_assumption_discharged(
                assumed_ref=assumed_ref,
                all_items=all_items,
                lookup=lookup,
                session_dir=session_dir,
                verified_cache=verified_cache,
                result_cache=result_cache,
                discharge_stack=next_stack,
            ):
                discharged.append(assumed_ref)
            else:
                undischarged.append(assumed_ref)

        if refuted:
            outcome = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.FAILED,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                axioms=node.axioms,
                undischarged_assumptions=tuple(undischarged),
                discharged_assumptions=tuple(discharged),
                refuted_assumptions=tuple(refuted),
                reason=f"assumed statement refuted: {', '.join(refuted)}",
            )
        elif undischarged:
            outcome = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.CONDITIONAL,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                axioms=node.axioms,
                undischarged_assumptions=tuple(undischarged),
                discharged_assumptions=tuple(discharged),
            )
        else:
            outcome = VerificationResult(
                artifact_ref=reference,
                status=VerificationStatus.VERIFIED,
                role=spec.role,
                declaration=spec.declaration,
                target=spec.target,
                axioms=node.axioms,
                discharged_assumptions=tuple(discharged),
            )

        if outcome.status is VerificationStatus.VERIFIED or not discharge_stack:
            result_cache[reference] = outcome
        return outcome

    def _is_assumption_refuted(
        self,
        *,
        assumed_ref: ArtifactRef,
        all_items: tuple[tuple[ArtifactRef, Contribution], ...],
        lookup: ContributionLookup,
        session_dir: Path,
        verified_cache: dict[ArtifactRef, _VerifiedNode],
        result_cache: dict[ArtifactRef, VerificationResult],
        discharge_stack: frozenset[ArtifactRef],
    ) -> bool:
        for candidate_ref, candidate in all_items:
            if candidate_ref in discharge_stack:
                continue
            if (
                candidate.lean is None
                or candidate.lean.role is not LeanRole.REFUTATION
                or candidate.lean.target != assumed_ref
            ):
                continue
            candidate_result = self._verify_with_discharge(
                reference=candidate_ref,
                lookup=lookup,
                session_dir=session_dir,
                verified_cache=verified_cache,
                result_cache=result_cache,
                discharge_stack=discharge_stack | {assumed_ref},
            )
            if candidate_result.status is VerificationStatus.VERIFIED:
                return True
        return False

    def _is_assumption_discharged(
        self,
        *,
        assumed_ref: ArtifactRef,
        all_items: tuple[tuple[ArtifactRef, Contribution], ...],
        lookup: ContributionLookup,
        session_dir: Path,
        verified_cache: dict[ArtifactRef, _VerifiedNode],
        result_cache: dict[ArtifactRef, VerificationResult],
        discharge_stack: frozenset[ArtifactRef],
    ) -> bool:
        for candidate_ref, candidate in all_items:
            if candidate_ref in discharge_stack:
                continue
            if (
                candidate.lean is None
                or candidate.lean.role is not LeanRole.PROOF
                or candidate.lean.target != assumed_ref
            ):
                continue
            candidate_result = self._verify_with_discharge(
                reference=candidate_ref,
                lookup=lookup,
                session_dir=session_dir,
                verified_cache=verified_cache,
                result_cache=result_cache,
                discharge_stack=discharge_stack | {assumed_ref},
            )
            if candidate_result.status is VerificationStatus.VERIFIED:
                return True
        return False

    def _compile_and_verify_node(
        self,
        *,
        reference: ArtifactRef,
        lookup: ContributionLookup,
        session_dir: Path,
        verified_cache: dict[ArtifactRef, _VerifiedNode],
        stack: frozenset[ArtifactRef],
    ) -> _VerifiedNode:
        cached = verified_cache.get(reference)
        if cached is not None:
            return cached

        if reference in stack:
            raise _VerificationError(f"cyclic Lean reference involving '{reference}'")

        contribution = lookup.get(reference)
        if contribution is None:
            raise _VerificationError(f"missing referenced artifact '{reference}'")
        if contribution.lean is None:
            raise _VerificationError(f"referenced artifact '{reference}' is not a Lean artifact")
        spec = contribution.lean

        toolchain = self._ensure_toolchain()
        _require_matching_toolchain(spec.toolchain, toolchain.version)

        # Enforce unique `.lean` module paths and toolchain consistency across closure
        self._check_closure_invariants(reference, lookup, expected_toolchain=spec.toolchain)

        next_stack = stack | {reference}

        # Verify transitive dependencies (CONTEXT or PROOF)
        dep_nodes: list[_VerifiedNode] = []
        for dep_ref in spec.dependencies:
            dep_contrib = lookup.get(dep_ref)
            if dep_contrib is None:
                raise _VerificationError(f"missing dependency '{dep_ref}'")
            if dep_contrib.lean is None or dep_contrib.lean.role not in _ALLOWED_DEPENDENCY_ROLES:
                raise _VerificationError(
                    f"dependency '{dep_ref}' must be a Lean context or proof artifact"
                )
            dep_nodes.append(
                self._compile_and_verify_node(
                    reference=dep_ref,
                    lookup=lookup,
                    session_dir=session_dir,
                    verified_cache=verified_cache,
                    stack=next_stack,
                )
            )

        # Verify & seal assumptions (STATEMENT)
        assumption_nodes: list[_VerifiedNode] = []
        for assumed_ref in spec.assumptions:
            assumed_contrib = lookup.get(assumed_ref)
            if assumed_contrib is None:
                raise _VerificationError(f"missing assumption '{assumed_ref}'")
            if assumed_contrib.lean is None or assumed_contrib.lean.role is not LeanRole.STATEMENT:
                raise _VerificationError(
                    f"assumption '{assumed_ref}' must be a Lean statement artifact"
                )
            assumption_nodes.append(
                self._compile_and_verify_node(
                    reference=assumed_ref,
                    lookup=lookup,
                    session_dir=session_dir,
                    verified_cache=verified_cache,
                    stack=next_stack,
                )
            )

        # Verify target statement independently (if present)
        target_node: _VerifiedNode | None = None
        if spec.target is not None:
            target_contrib = lookup.get(spec.target)
            if target_contrib is None:
                raise _VerificationError(f"missing target '{spec.target}'")
            if target_contrib.lean is None or target_contrib.lean.role is not LeanRole.STATEMENT:
                raise _VerificationError(
                    f"target '{spec.target}' must be a Lean statement artifact"
                )
            if target_contrib.lean.toolchain != spec.toolchain:
                raise _VerificationError(
                    f"toolchain mismatch between '{reference}' and target '{spec.target}'"
                )
            target_node = self._compile_and_verify_node(
                reference=spec.target,
                lookup=lookup,
                session_dir=session_dir,
                verified_cache=verified_cache,
                stack=next_stack,
            )

        # Collect ordered upstream .olean files (deps first, then sealed assumptions)
        dep_oleans = _collect_upstream_oleans(dep_nodes, assumption_nodes)

        # Track transitive assumptions & allowed assumption declaration names
        transitive_assumptions_set: set[ArtifactRef] = set(spec.assumptions)
        assumption_decl_names: set[str] = set()
        for dep_node in dep_nodes:
            transitive_assumptions_set.update(dep_node.transitive_assumptions)
            assumption_decl_names.update(dep_node.assumption_decl_names)
        for assumption_node in assumption_nodes:
            transitive_assumptions_set.update(assumption_node.transitive_assumptions)
            assumption_decl_names.update(assumption_node.assumption_decl_names)
            if assumption_node.declaration is not None:
                assumption_decl_names.add(assumption_node.declaration)

        # Compile this artifact in an isolated directory
        artifact_dir = session_dir / f"artifact_{len(verified_cache)}_{_safe_dir_label(reference)}"
        self_oleans = self._compile_artifact_files(
            contribution=contribution,
            dep_oleans=dep_oleans,
            artifact_dir=artifact_dir,
            toolchain=toolchain,
        )

        # Run trusted kernel checker (never imports untrusted .oleans)
        if spec.role is LeanRole.CONTEXT:
            response = self._run_checker(
                toolchain=toolchain,
                work_dir=artifact_dir,
                payload={
                    "command": "verify_context",
                    "sysroot": str(toolchain.sysroot),
                    "dep_oleans": [entry.to_json() for entry in dep_oleans],
                    "self_oleans": [entry.to_json() for entry in self_oleans],
                    "allowed_assumptions": sorted(assumption_decl_names),
                },
            )
            node = _VerifiedNode(
                ref=reference,
                role=spec.role,
                declaration=None,
                self_oleans=self_oleans,
                dep_oleans=dep_oleans,
                sealed_entrypoint_olean=None,
                axioms=_extract_axioms(response),
                transitive_assumptions=tuple(sorted(transitive_assumptions_set)),
                assumption_decl_names=frozenset(assumption_decl_names),
            )
        elif spec.role is LeanRole.STATEMENT:
            assert spec.declaration is not None
            helper_oleans = self_oleans[:-1]
            entrypoint_olean = self_oleans[-1]
            sealed_root = artifact_dir / "sealed"
            sealed_out = sealed_root / Path(spec.entrypoint).with_suffix(".olean")
            sealed_out.parent.mkdir(parents=True, exist_ok=True)
            verified_deps_dir = artifact_dir / "verified_deps_for_seal"
            _materialize_oleans(verified_deps_dir, (*dep_oleans, *helper_oleans))
            response = self._run_checker(
                toolchain=toolchain,
                work_dir=artifact_dir,
                payload={
                    "command": "verify_and_seal_statement",
                    "sysroot": str(toolchain.sysroot),
                    "dep_oleans": [entry.to_json() for entry in dep_oleans],
                    "helper_oleans": [entry.to_json() for entry in helper_oleans],
                    "entrypoint_olean": entrypoint_olean.to_json(),
                    "declaration": spec.declaration,
                    "sealed_out_path": str(sealed_out),
                    "verified_olean_dirs": [str(verified_deps_dir)],
                    "allowed_assumptions": sorted(assumption_decl_names),
                },
            )
            node = _VerifiedNode(
                ref=reference,
                role=spec.role,
                declaration=spec.declaration,
                self_oleans=self_oleans,
                dep_oleans=dep_oleans,
                sealed_entrypoint_olean=_OleanEntry(
                    module=entrypoint_olean.module,
                    path=sealed_out,
                ),
                axioms=_extract_axioms(response),
                transitive_assumptions=tuple(sorted(transitive_assumptions_set)),
                assumption_decl_names=frozenset(assumption_decl_names),
            )
        else:
            assert spec.declaration is not None
            if spec.role is LeanRole.REFUTATION:
                mode = "refutes"
            elif spec.target is not None:
                mode = "proves"
            else:
                mode = "standalone"
            request: dict[str, object] = {
                "command": "verify_proof",
                "sysroot": str(toolchain.sysroot),
                "dep_oleans": [entry.to_json() for entry in dep_oleans],
                "self_oleans": [entry.to_json() for entry in self_oleans],
                "declaration": spec.declaration,
                "mode": mode,
                "allowed_assumptions": sorted(assumption_decl_names),
            }
            if target_node is not None:
                assert target_node.declaration is not None
                request["target"] = {
                    "dep_oleans": [entry.to_json() for entry in target_node.dep_oleans],
                    "self_oleans": [entry.to_json() for entry in target_node.self_oleans],
                    "declaration": target_node.declaration,
                }
            response = self._run_checker(
                toolchain=toolchain,
                work_dir=artifact_dir,
                payload=request,
            )
            node = _VerifiedNode(
                ref=reference,
                role=spec.role,
                declaration=spec.declaration,
                self_oleans=self_oleans,
                dep_oleans=dep_oleans,
                sealed_entrypoint_olean=None,
                axioms=_extract_axioms(response),
                transitive_assumptions=tuple(sorted(transitive_assumptions_set)),
                assumption_decl_names=frozenset(assumption_decl_names),
            )

        verified_cache[reference] = node
        return node

    def _check_closure_invariants(
        self,
        root_ref: ArtifactRef,
        lookup: ContributionLookup,
        *,
        expected_toolchain: str,
    ) -> None:
        visited: set[ArtifactRef] = set()
        seen_paths: dict[str, tuple[ArtifactRef, str]] = {}

        def walk(ref: ArtifactRef, path_stack: frozenset[ArtifactRef]) -> None:
            if ref in path_stack:
                raise _VerificationError(f"cyclic Lean dependency involving '{ref}'")
            if ref in visited:
                return
            visited.add(ref)
            contribution = lookup.get(ref)
            if contribution is None:
                raise _VerificationError(f"missing referenced artifact '{ref}'")
            if contribution.lean is None:
                raise _VerificationError(f"referenced artifact '{ref}' has no LeanSpec")
            if contribution.lean.toolchain != expected_toolchain:
                raise _VerificationError(
                    f"toolchain mismatch: '{ref}' pins '{contribution.lean.toolchain}', "
                    f"expected '{expected_toolchain}'"
                )
            for source_file in contribution.files:
                if not source_file.path.endswith(".lean"):
                    continue
                try:
                    validate_lean_module_path(source_file.path)
                except ValueError as error:
                    raise _VerificationError(str(error)) from error
                folded = source_file.path.casefold()
                previous = seen_paths.get(folded)
                if previous is not None and previous[0] != ref:
                    raise _VerificationError(
                        f"Lean module path collision on '{source_file.path}' "
                        f"between '{previous[0]}' and '{ref}'"
                    )
                seen_paths[folded] = (ref, source_file.path)

            next_stack = path_stack | {ref}
            for upstream_ref in (*contribution.lean.dependencies, *contribution.lean.assumptions):
                walk(upstream_ref, next_stack)

        walk(root_ref, frozenset())

    def _compile_artifact_files(
        self,
        *,
        contribution: Contribution,
        dep_oleans: tuple[_OleanEntry, ...],
        artifact_dir: Path,
        toolchain: _ToolchainInfo,
    ) -> tuple[_OleanEntry, ...]:
        assert contribution.lean is not None
        src_dir = artifact_dir / "src"
        out_dir = artifact_dir / "out"
        dep_dir = artifact_dir / "deps"
        home_dir = artifact_dir / "home"
        src_dir.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        home_dir.mkdir(parents=True, exist_ok=True)

        lean_files = tuple(f for f in contribution.files if f.path.endswith(".lean"))
        for source_file in lean_files:
            destination = src_dir / source_file.path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(source_file.content, encoding="utf-8")

        ordered_paths = _order_artifact_lean_files(
            lean_files=lean_files,
            entrypoint=contribution.lean.entrypoint,
        )

        _materialize_oleans(dep_dir, dep_oleans)
        _set_tree_readonly(dep_dir)
        try:
            compiled: list[_OleanEntry] = []
            lean_path = os.pathsep.join((str(toolchain.libdir), str(dep_dir), str(out_dir)))
            clean_env = _clean_subprocess_env(lean_path=lean_path, home_dir=home_dir)
            for rel_path in ordered_paths:
                src_file = src_dir / rel_path
                out_olean = out_dir / Path(rel_path).with_suffix(".olean")
                out_olean.parent.mkdir(parents=True, exist_ok=True)
                self._run_lean_process(
                    args=(
                        toolchain.lean_exe,
                        f"--root={src_dir}",
                        "-D",
                        "autoImplicit=false",
                        "-D",
                        "relaxedAutoImplicit=false",
                        "-o",
                        str(out_olean),
                        str(src_file),
                    ),
                    cwd=src_dir,
                    env=clean_env,
                    label=f"compiling '{rel_path}'",
                )
                compiled.append(_OleanEntry(module=_path_to_module(rel_path), path=out_olean))
            return tuple(compiled)
        finally:
            _set_tree_writable(dep_dir)

    def _run_checker(
        self,
        *,
        toolchain: _ToolchainInfo,
        work_dir: Path,
        payload: dict[str, object],
    ) -> dict[str, object]:
        request_path = work_dir / "checker_request.json"
        request_path.write_text(json.dumps(payload), encoding="utf-8")
        home_dir = work_dir / "checker_home"
        home_dir.mkdir(parents=True, exist_ok=True)
        lean_path = os.pathsep.join((str(toolchain.libdir), str(toolchain.checker_dir)))
        clean_env = _clean_subprocess_env(
            lean_path=lean_path,
            home_dir=home_dir,
            shared_lib_dir=toolchain.libdir,
        )
        if toolchain.checker_executable is not None:
            checker_args: tuple[str, ...] = (str(toolchain.checker_executable), str(request_path))
        else:
            checker_args = (
                toolchain.lean_exe,
                "--run",
                str(toolchain.checker_runner),
                str(request_path),
            )
        stdout = self._run_lean_process(
            args=checker_args,
            cwd=toolchain.checker_dir,
            env=clean_env,
            label="running kernel checker",
        )
        lines = [line for line in stdout.splitlines() if line.strip()]
        if not lines:
            raise _VerificationError("kernel checker produced empty output")
        try:
            decoded: object = json.loads(lines[-1])
        except json.JSONDecodeError as error:
            raise _VerificationError(
                f"kernel checker returned malformed output: {lines[-1]}"
            ) from error
        if not isinstance(decoded, dict):
            raise _VerificationError("kernel checker returned non-object JSON")
        if decoded.get("ok") is not True:
            reason = decoded.get("reason")
            raise _VerificationError(
                str(reason) if isinstance(reason, str) and reason else "kernel check failed"
            )
        return decoded

    def _ensure_toolchain(self) -> _ToolchainInfo:
        if self._toolchain_info is not None:
            return self._toolchain_info

        version_out = self._run_simple_lean_query(("--version",))
        match = _LEAN_VERSION_RE.search(version_out)
        if match is None:
            raise _VerificationError(f"could not parse Lean version from: {version_out.strip()}")
        version = match.group(1)
        sysroot = Path(self._run_simple_lean_query(("--print-prefix",)).strip())
        libdir = Path(self._run_simple_lean_query(("--print-libdir",)).strip())
        direct_lean = sysroot / "bin" / "lean"
        lean_exe = str(direct_lean) if direct_lean.is_file() else self._lean_binary

        tempdir = tempfile.TemporaryDirectory(prefix="discovery_net_checker_")
        checker_dir = Path(tempdir.name)
        checker_src = checker_dir / CHECKER_MODULE_PATH
        checker_src.parent.mkdir(parents=True, exist_ok=True)
        checker_source = load_checker_lean_source()
        checker_src.write_text(checker_source, encoding="utf-8")
        checker_olean = checker_src.with_suffix(".olean")
        checker_runner = checker_dir / "RunChecker.lean"
        checker_runner.write_text(CHECKER_RUNNER_SOURCE, encoding="utf-8")

        home_dir = checker_dir / "home"
        home_dir.mkdir(parents=True, exist_ok=True)
        clean_env = _clean_subprocess_env(lean_path=str(libdir), home_dir=home_dir)
        checker_executable: Path | None = None
        leanc_path = sysroot / "bin" / "leanc"
        try:
            if leanc_path.is_file():
                native_src = checker_dir / "DiscoveryVerify" / "NativeMain.lean"
                native_src.write_text(
                    f"{checker_source}\n"
                    "def main (args : List String) : IO Unit := DiscoveryVerify.runChecker args\n",
                    encoding="utf-8",
                )
                c_file = checker_dir / "Checker.c"
                exe_path = checker_dir / "discovery_verify_checker"
                try:
                    self._run_lean_process(
                        args=(
                            lean_exe,
                            f"--root={checker_dir}",
                            "-c",
                            str(c_file),
                            str(native_src),
                        ),
                        cwd=checker_dir,
                        env=clean_env,
                        label="emitting trusted kernel checker C code",
                    )
                    self._run_lean_process(
                        args=(
                            str(leanc_path),
                            "-O2",
                            "-o",
                            str(exe_path),
                            str(c_file),
                            "-lleanshared",
                        ),
                        cwd=checker_dir,
                        env=clean_env,
                        label="compiling trusted kernel checker binary",
                    )
                    checker_executable = exe_path
                except _VerificationError:
                    checker_executable = None

            if checker_executable is None:
                self._run_lean_process(
                    args=(
                        lean_exe,
                        f"--root={checker_dir}",
                        "-o",
                        str(checker_olean),
                        str(checker_src),
                    ),
                    cwd=checker_dir,
                    env=clean_env,
                    label="building trusted kernel checker",
                )
        except Exception:
            tempdir.cleanup()
            raise

        _set_tree_readonly(checker_dir, preserve_executable=True)
        self._checker_tempdir = tempdir
        self._toolchain_info = _ToolchainInfo(
            version=version,
            sysroot=sysroot,
            libdir=libdir,
            lean_exe=lean_exe,
            checker_dir=checker_dir,
            checker_runner=checker_runner,
            checker_executable=checker_executable,
        )
        return self._toolchain_info

    def _run_simple_lean_query(self, flags: tuple[str, ...]) -> str:
        try:
            completed = subprocess.run(
                (self._lean_binary, *flags),
                capture_output=True,
                check=False,
                text=True,
                timeout=15.0,
            )
        except OSError as error:
            raise _VerificationError(
                f"Lean binary '{self._lean_binary}' is not executable: {error}"
            ) from error
        except subprocess.TimeoutExpired as error:
            raise _VerificationError("timed out querying Lean toolchain") from error
        if completed.returncode != 0:
            raise _VerificationError(
                f"Lean toolchain query failed: {(completed.stderr or completed.stdout).strip()}"
            )
        return completed.stdout

    def _run_lean_process(
        self,
        *,
        args: tuple[str, ...],
        cwd: Path,
        env: dict[str, str],
        label: str,
    ) -> str:
        cpu_limit = max(1, math.ceil(self._timeout_seconds))

        def _apply_limits() -> None:
            soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
            target = cpu_limit if hard == resource.RLIM_INFINITY else min(cpu_limit, hard)
            if soft == resource.RLIM_INFINITY or target < soft:
                resource.setrlimit(resource.RLIMIT_CPU, (target, hard))

        try:
            completed = subprocess.run(
                args,
                cwd=cwd,
                env=env,
                capture_output=True,
                check=False,
                text=True,
                timeout=self._timeout_seconds,
                preexec_fn=_apply_limits,
            )
        except OSError as error:
            raise _VerificationError(f"failed {label}: {error}") from error
        except subprocess.TimeoutExpired as error:
            raise _VerificationError(
                f"Lean process timed out after {self._timeout_seconds:g}s while {label}"
            ) from error

        if completed.returncode != 0:
            details = (completed.stderr or completed.stdout).strip()
            snippet = details[:600] if details else f"exit code {completed.returncode}"
            raise _VerificationError(f"Lean failed while {label}: {snippet}")
        return completed.stdout


def _cleanup_tempdir(verifier: LeanVerifier) -> None:
    tempdir = verifier._checker_tempdir
    if tempdir is not None:
        _set_tree_writable(Path(tempdir.name))
        tempdir.cleanup()


def _normalize_toolchain_version(toolchain: str) -> str:
    value = toolchain
    if ":" in value:
        _, _, value = value.rpartition(":")
    if value.startswith("v"):
        value = value[1:]
    return value


def _require_matching_toolchain(pinned: str, local_version: str) -> None:
    normalized = _normalize_toolchain_version(pinned)
    if normalized != local_version:
        raise _VerificationError(
            f"toolchain mismatch: artifact pins '{pinned}' (version {normalized}), "
            f"local Lean is {local_version}"
        )


def _path_to_module(path: str) -> str:
    return path[: -len(".lean")].replace("/", ".")


def _extract_imports(content: str) -> tuple[str, ...]:
    imports: list[str] = []
    for line in content.splitlines():
        match = _IMPORT_LINE_RE.match(line)
        if match is not None:
            imports.append(match.group(1))
    return tuple(imports)


def _order_artifact_lean_files(
    *,
    lean_files: tuple[object, ...],
    entrypoint: str,
) -> tuple[str, ...]:
    from discovery_net.knowledge_graph import SourceFile

    typed_files = tuple(f for f in lean_files if isinstance(f, SourceFile))
    mod_to_path = {_path_to_module(f.path): f.path for f in typed_files}
    deps: dict[str, tuple[str, ...]] = {}
    for source_file in typed_files:
        local_deps = tuple(
            mod_to_path[mod] for mod in _extract_imports(source_file.content) if mod in mod_to_path
        )
        if source_file.path != entrypoint and entrypoint in local_deps:
            raise _VerificationError(
                f"helper file '{source_file.path}' must not import entrypoint '{entrypoint}'"
            )
        deps[source_file.path] = local_deps

    # Topological sort with deterministic lexical tie-breaking, placing entrypoint last
    state: dict[str, int] = {}
    order: list[str] = []

    def visit(path: str) -> None:
        current_state = state.get(path, 0)
        if current_state == 1:
            raise _VerificationError(f"cyclic intra-artifact Lean import involving '{path}'")
        if current_state == 2:
            return
        state[path] = 1
        for dep_path in deps[path]:
            visit(dep_path)
        state[path] = 2
        order.append(path)

    for source_file in typed_files:
        if source_file.path != entrypoint:
            visit(source_file.path)
    visit(entrypoint)
    return tuple(order)


def _collect_upstream_oleans(
    dep_nodes: list[_VerifiedNode],
    assumption_nodes: list[_VerifiedNode],
) -> tuple[_OleanEntry, ...]:
    ordered: list[_OleanEntry] = []
    seen: dict[str, Path] = {}

    def push(entry: _OleanEntry) -> None:
        existing = seen.get(entry.module)
        if existing is not None:
            if existing != entry.path:
                raise _VerificationError(
                    f"conflicting compiled modules for '{entry.module}' in dependency closure"
                )
            return
        seen[entry.module] = entry.path
        ordered.append(entry)

    for dep_node in dep_nodes:
        for entry in dep_node.dep_oleans:
            push(entry)
        for entry in dep_node.self_oleans:
            push(entry)

    for assumption_node in assumption_nodes:
        for entry in assumption_node.dep_oleans:
            push(entry)
        for entry in assumption_node.self_oleans[:-1]:
            push(entry)
        assert assumption_node.sealed_entrypoint_olean is not None
        push(assumption_node.sealed_entrypoint_olean)

    return tuple(ordered)


def _materialize_oleans(target_dir: Path, entries: tuple[_OleanEntry, ...]) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    for entry in entries:
        rel_path = Path(*entry.module.split(".")).with_suffix(".olean")
        destination = target_dir / rel_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(entry.path, destination)


def _set_tree_readonly(root: Path, *, preserve_executable: bool = False) -> None:
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            file_path = Path(dirpath) / filename
            mode = 0o555 if preserve_executable and os.access(file_path, os.X_OK) else 0o444
            os.chmod(file_path, mode)
    for dirpath, _dirnames, _filenames in os.walk(root, topdown=False):
        os.chmod(Path(dirpath), 0o555)


def _set_tree_writable(root: Path) -> None:
    if not root.exists():
        return
    for dirpath, _dirnames, _filenames in os.walk(root):
        os.chmod(Path(dirpath), 0o755)
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            os.chmod(Path(dirpath) / filename, 0o644)


def _clean_subprocess_env(
    *,
    lean_path: str,
    home_dir: Path,
    shared_lib_dir: Path | None = None,
) -> dict[str, str]:
    env: dict[str, str] = {
        "LEAN_PATH": lean_path,
        "HOME": str(home_dir),
    }
    if shared_lib_dir is not None:
        env["DYLD_LIBRARY_PATH"] = str(shared_lib_dir)
        env["LD_LIBRARY_PATH"] = str(shared_lib_dir)
    system_path = os.environ.get("PATH")
    if system_path is not None:
        env["PATH"] = system_path
    return env


def _safe_dir_label(reference: ArtifactRef) -> str:
    return "".join(ch for ch in reference[-12:] if ch.isalnum()) or "ref"


def _extract_axioms(response: dict[str, object]) -> tuple[str, ...]:
    raw = response.get("axioms")
    if not isinstance(raw, list):
        return ()
    return tuple(str(item) for item in raw if isinstance(item, str))
