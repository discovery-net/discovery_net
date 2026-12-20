"""Upstream dependency, assumption, and target closure staging for Lean checks.

Validates every direct prerequisite ``Binding`` and transitive ancestor bundle
against checker policy, verifies cryptographic instance digests, checks role
legality and case-folded module collisions, and materializes read-only
``ro_deps``, ``target_deps``, and ``target_self`` directories in topological
postorder (reusing shared ``ro_deps`` paths for target dependencies).
"""

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Final, assert_never

from ..budget import Budget
from ..checking.backends import Bundle, CheckRequest
from ..models import (
    Artifact,
    Axiom,
    Checked,
    Claim,
    Definition,
    Incomplete,
    Proof,
    Ref,
    Refutation,
    Rejected,
)
from ._bundle import (
    ArtifactRole,
    BundleError,
    BundleFileKind,
    DecodedBundle,
    compute_instance_digest,
    decode_bundle,
    folded_module_name,
    module_to_rel_path,
)
from ._workspace import (
    _StagedClosure,
    _TargetClosure,
    _Workspace,
    set_tree_readonly,
    write_new_file,
)

_SIDECAR_SPECS: Final[tuple[tuple[BundleFileKind, str], ...]] = (
    ("self_server", ".olean.server"),
    ("self_private", ".olean.private"),
)


class _Visit(StrEnum):
    VISITING = "visiting"
    DONE = "done"


class _ClosureError(Exception):
    """Internal carrier for definitive or incomplete closure staging outcomes."""

    __slots__ = ("outcome",)

    def __init__(self, outcome: Rejected | Incomplete) -> None:
        self.outcome = outcome
        super().__init__(outcome.cause)


@dataclass(frozen=True, slots=True)
class _ClosurePolicy:
    """Immutable validation policy passed into ``_ClosureBuilder``."""

    policy_fingerprint: bytes
    expected_toolchain: str
    max_bundle_bytes: int
    max_olean_bytes: int


@dataclass(slots=True)
class _DepAccumulator:
    staged: dict[str, tuple[str, str, Path]] = field(default_factory=dict)
    oleans: list[tuple[str, Path]] = field(default_factory=list)
    assumptions: set[str] = field(default_factory=set)


def _declared_edges(artifact: Artifact) -> list[tuple[str, Ref]]:
    edges: list[tuple[str, Ref]] = [("dependency", ref) for ref in artifact.dependencies]
    match artifact:
        case Definition() | Claim() | Axiom():
            return edges
        case Proof(assumptions=assumps, target=target):
            edges.extend(("assumption", ref) for ref in assumps)
            if target is not None:
                edges.append(("target", target))
            return edges
        case Refutation(assumptions=assumps, target=target):
            edges.extend(("assumption", ref) for ref in assumps)
            edges.append(("target", target))
            return edges
        case _:
            assert_never(artifact)


def _direct_role_allowed(artifact: Artifact, binding_role: str, bundle_role: ArtifactRole) -> bool:
    is_witness = isinstance(artifact, Proof | Refutation)
    if binding_role == "dependency":
        return bundle_role in ({"definition", "proof"} if is_witness else {"definition"})
    if binding_role == "assumption":
        return is_witness and bundle_role in {"claim", "axiom"}
    if isinstance(artifact, Proof):
        return bundle_role == "claim"
    return isinstance(artifact, Refutation) and bundle_role in {"claim", "axiom"}


def stage_bundle_module(
    decoded: DecodedBundle, module: str, dest_dir: Path, *, use_sealed: bool
) -> Path:
    """Writes one module's ``.olean`` (and paired sidecars, if unsealed) into ``dest_dir``."""
    olean_path = dest_dir / module_to_rel_path(module, ".olean")
    if use_sealed:
        sealed = decoded.sealed_entry()
        if sealed is None:
            raise _ClosureError(Rejected("input_binding_mismatch"))
        write_new_file(olean_path, decoded.payload_view(sealed))
        return olean_path
    main = decoded.entry_for("self_olean", module)
    if main is None:
        raise _ClosureError(Rejected("input_binding_mismatch"))
    write_new_file(olean_path, decoded.payload_view(main))
    for kind, suffix in _SIDECAR_SPECS:
        sidecar = decoded.entry_for(kind, module)
        if sidecar is not None:
            write_new_file(
                dest_dir / module_to_rel_path(module, suffix), decoded.payload_view(sidecar)
            )
    return olean_path


class _ClosureBuilder:
    """Validates direct/ancestor bindings and stages upstream closures into ``_Workspace``."""

    __slots__ = ("_budget", "_bundles", "_decoded", "_policy", "_policy_fp_hex", "_ws")

    def __init__(self, policy: _ClosurePolicy, ws: _Workspace, budget: Budget) -> None:
        self._policy = policy
        self._policy_fp_hex = policy.policy_fingerprint.hex()
        self._ws = ws
        self._budget = budget
        self._bundles: dict[str, tuple[Checked, Bundle]] = {}
        self._decoded: dict[str, DecodedBundle] = {}

    def build(self, request: CheckRequest, self_order: tuple[str, ...]) -> _StagedClosure:
        """Validates bindings/ancestors and materializes read-only dependency/target trees."""
        self._index_bundles(request)
        dep_hexes, assump_hexes, target_hex = self._validate_direct_inputs(request)
        acc = _DepAccumulator()
        seeds = [(h, False, True) for h in dep_hexes] + [(h, True, False) for h in assump_hexes]
        self._walk_deps(seeds, acc)
        for mod in self_order:
            if folded_module_name(mod) in acc.staged:
                raise _ClosureError(Rejected("module_collision"))
        target = self._stage_target(target_hex, acc.staged) if target_hex is not None else None
        set_tree_readonly(self._ws.ro_deps)
        set_tree_readonly(self._ws.target_deps)
        set_tree_readonly(self._ws.target_self)
        return _StagedClosure(
            dep_oleans=tuple(acc.oleans),
            allowed_assumptions=tuple(sorted(acc.assumptions)),
            dep_instances=dep_hexes,
            assumption_instances=assump_hexes,
            target=target,
        )

    def _register_bundle(self, checked: Checked, bundle: Bundle) -> None:
        if not checked.instance or not checked.checked_type:
            raise _ClosureError(Rejected("input_binding_mismatch"))
        inst_hex = checked.instance.hex()
        existing = self._bundles.get(inst_hex)
        if existing is not None and (
            existing[0].checked_type != checked.checked_type or existing[1] != bundle
        ):
            raise _ClosureError(Rejected("input_binding_mismatch"))
        self._bundles[inst_hex] = (checked, bundle)

    def _index_bundles(self, request: CheckRequest) -> None:
        for item in request.ancestors:
            self._register_bundle(item.checked, item.bundle)
        for binding in request.inputs:
            self._register_bundle(binding.checked, binding.bundle)

    def _load_verified(self, inst_hex: str) -> DecodedBundle:
        cached = self._decoded.get(inst_hex)
        if cached is not None:
            return cached
        pair = self._bundles.get(inst_hex)
        if pair is None:
            raise _ClosureError(Incomplete("missing_ancestor_bundle"))
        checked, bundle = pair
        try:
            decoded = decode_bundle(
                bundle,
                max_bundle_bytes=self._policy.max_bundle_bytes,
                max_olean_bytes=self._policy.max_olean_bytes,
                budget=self._budget,
            )
        except BundleError as err:
            if err.cause in {"bundle_size_limit", "olean_size_limit"}:
                raise _ClosureError(Incomplete(err.cause)) from err
            raise _ClosureError(Rejected("input_binding_mismatch")) from err
        digest = compute_instance_digest(
            self._policy.policy_fingerprint, bundle, budget=self._budget
        )
        if (
            decoded.manifest.policy_fingerprint_hex != self._policy_fp_hex
            or digest != checked.instance
        ):
            raise _ClosureError(Rejected("input_binding_mismatch"))
        if decoded.manifest.toolchain != self._policy.expected_toolchain:
            raise _ClosureError(Rejected("toolchain_mismatch"))
        self._decoded[inst_hex] = decoded
        return decoded

    def _validate_direct_inputs(
        self, request: CheckRequest
    ) -> tuple[tuple[str, ...], tuple[str, ...], str | None]:
        if sorted((b.role, b.ref) for b in request.inputs) != sorted(
            _declared_edges(request.artifact)
        ):
            raise _ClosureError(Rejected("input_binding_mismatch"))
        deps: list[str] = []
        assumps: list[str] = []
        target_hex: str | None = None
        for binding in request.inputs:
            inst_hex = binding.checked.instance.hex()
            decoded = self._load_verified(inst_hex)
            if not _direct_role_allowed(request.artifact, binding.role, decoded.manifest.role):
                raise _ClosureError(Rejected("input_binding_mismatch"))
            if binding.role == "dependency":
                deps.append(inst_hex)
            elif binding.role == "assumption":
                assumps.append(inst_hex)
            else:
                target_hex = inst_hex
        return tuple(sorted(set(deps))), tuple(sorted(set(assumps))), target_hex

    def _emit_dep_node(self, inst_hex: str, *, is_assumption: bool, acc: _DepAccumulator) -> None:
        decoded = self._decoded[inst_hex]
        manifest = decoded.manifest
        for mod in manifest.self_order:
            folded = folded_module_name(mod)
            prev = acc.staged.get(folded)
            if prev is not None and (prev[0] != inst_hex or prev[1] != mod):
                raise _ClosureError(Rejected("module_collision"))
            if prev is not None:
                continue
            use_sealed = is_assumption and mod == manifest.entrypoint_module
            path = stage_bundle_module(decoded, mod, self._ws.ro_deps, use_sealed=use_sealed)
            acc.staged[folded] = (inst_hex, mod, path)
            acc.oleans.append((mod, path))
        if is_assumption and manifest.declaration is not None:
            acc.assumptions.add(manifest.declaration)

    def _expand_dep(
        self,
        frame: tuple[str, bool, bool],
        visit_state: dict[str, _Visit],
        stack: list[tuple[str, bool, bool, bool]],
    ) -> None:
        inst_hex, is_assump, allow_proof = frame
        expected = (
            {"claim", "axiom"}
            if is_assump
            else ({"definition", "proof"} if allow_proof else {"definition"})
        )
        state = visit_state.get(inst_hex)
        if state is _Visit.DONE:
            if self._decoded[inst_hex].manifest.role not in expected:
                raise _ClosureError(Rejected("input_binding_mismatch"))
            return
        if state is _Visit.VISITING:
            raise _ClosureError(Rejected("input_binding_mismatch"))
        visit_state[inst_hex] = _Visit.VISITING
        decoded = self._load_verified(inst_hex)
        role = decoded.manifest.role
        if role not in expected:
            raise _ClosureError(Rejected("input_binding_mismatch"))
        stack.append((inst_hex, is_assump, allow_proof, True))
        child_allow = role == "proof"
        for a_hex in reversed(decoded.manifest.assumption_instances):
            stack.append((a_hex, True, False, False))
        for d_hex in reversed(decoded.manifest.dep_instances):
            stack.append((d_hex, False, child_allow, False))

    def _walk_deps(self, seeds: list[tuple[str, bool, bool]], acc: _DepAccumulator) -> None:
        visit_state: dict[str, _Visit] = {}
        stack: list[tuple[str, bool, bool, bool]] = [
            (h, is_a, allow_p, False) for h, is_a, allow_p in reversed(seeds)
        ]
        while stack:
            inst_hex, is_assump, allow_proof, expanded = stack.pop()
            if expanded:
                visit_state[inst_hex] = _Visit.DONE
                self._emit_dep_node(inst_hex, is_assumption=is_assump, acc=acc)
            else:
                self._expand_dep((inst_hex, is_assump, allow_proof), visit_state, stack)

    def _emit_target_dep(
        self,
        inst_hex: str,
        ro_deps_staged: dict[str, tuple[str, str, Path]],
        acc: _DepAccumulator,
    ) -> None:
        decoded = self._decoded[inst_hex]
        for mod in decoded.manifest.self_order:
            folded = folded_module_name(mod)
            prev = acc.staged.get(folded)
            if prev is not None and (prev[0] != inst_hex or prev[1] != mod):
                raise _ClosureError(Rejected("module_collision"))
            if prev is not None:
                continue
            shared = ro_deps_staged.get(folded)
            if shared is not None and shared[0] == inst_hex and shared[1] == mod:
                acc.staged[folded] = shared
                acc.oleans.append((mod, shared[2]))
                continue
            path = stage_bundle_module(decoded, mod, self._ws.target_deps, use_sealed=False)
            acc.staged[folded] = (inst_hex, mod, path)
            acc.oleans.append((mod, path))

    def _walk_target_deps(
        self,
        dep_instances: tuple[str, ...],
        ro_deps_staged: dict[str, tuple[str, str, Path]],
    ) -> _DepAccumulator:
        acc = _DepAccumulator()
        visit_state: dict[str, _Visit] = {}
        stack: list[tuple[str, bool]] = [(h, False) for h in reversed(dep_instances)]
        while stack:
            inst_hex, expanded = stack.pop()
            if expanded:
                visit_state[inst_hex] = _Visit.DONE
                self._emit_target_dep(inst_hex, ro_deps_staged, acc)
                continue
            state = visit_state.get(inst_hex)
            if state is _Visit.DONE:
                continue
            if state is _Visit.VISITING:
                raise _ClosureError(Rejected("input_binding_mismatch"))
            visit_state[inst_hex] = _Visit.VISITING
            decoded = self._load_verified(inst_hex)
            if decoded.manifest.role != "definition":
                raise _ClosureError(Rejected("input_binding_mismatch"))
            stack.append((inst_hex, True))
            stack.extend((d_hex, False) for d_hex in reversed(decoded.manifest.dep_instances))
        return acc

    def _stage_target(
        self, target_hex: str, ro_deps_staged: dict[str, tuple[str, str, Path]]
    ) -> _TargetClosure:
        target_decoded = self._load_verified(target_hex)
        if target_decoded.manifest.declaration is None:
            raise _ClosureError(Rejected("input_binding_mismatch"))
        acc = self._walk_target_deps(target_decoded.manifest.dep_instances, ro_deps_staged)
        target_self: list[tuple[str, Path]] = []
        for mod in target_decoded.manifest.self_order:
            if folded_module_name(mod) in acc.staged:
                raise _ClosureError(Rejected("module_collision"))
            path = stage_bundle_module(target_decoded, mod, self._ws.target_self, use_sealed=False)
            target_self.append((mod, path))
        return _TargetClosure(
            dep_oleans=tuple(acc.oleans),
            self_oleans=tuple(target_self),
            declaration=target_decoded.manifest.declaration,
        )
