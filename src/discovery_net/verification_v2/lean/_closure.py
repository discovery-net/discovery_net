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
from typing import Final, Literal, assert_never

from ..budget import Budget
from ..checking.backends import Bundle, CheckRequest, InputRole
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
from ._bundle import DecodedBundle, decode_bundle
from ._paths import (
    SEALED_SIDECAR_SPECS,
    SELF_SIDECAR_SPECS,
    ArtifactRole,
    BundleError,
    BundleFileKind,
    compute_instance_digest,
    folded_module_name,
    module_to_rel_path,
)
from ._workspace import _WorkspaceDirs, set_tree_readonly, write_new_file

type _DepRole = Literal["def_only", "def_or_proof", "assumption"]

_ALLOWED_ROLES: Final[dict[_DepRole, frozenset[ArtifactRole]]] = {
    "def_only": frozenset({"definition"}),
    "def_or_proof": frozenset({"definition", "proof"}),
    "assumption": frozenset({"claim", "axiom"}),
}


class _Visit(StrEnum):
    VISITING = "visiting"
    DONE = "done"


class _ClosureError(Exception):
    """Raised when closure validation or staging yields a definitive or incomplete outcome."""

    __slots__ = ("outcome",)

    def __init__(self, outcome: Rejected | Incomplete) -> None:
        self.outcome = outcome
        super().__init__(outcome.cause)


@dataclass(frozen=True, slots=True)
class _TargetClosure:
    """Staged dependency and self ``.olean`` entries for a proof/refutation target."""

    dep_oleans: tuple[tuple[str, Path], ...]
    self_oleans: tuple[tuple[str, Path], ...]
    declaration: str


@dataclass(frozen=True, slots=True)
class _StagedClosure:
    """Validated and staged upstream closure for one artifact check."""

    dep_oleans: tuple[tuple[str, Path], ...]
    allowed_assumptions: tuple[str, ...]
    dep_instances: tuple[str, ...]
    assumption_instances: tuple[str, ...]
    target: _TargetClosure | None


@dataclass(frozen=True, slots=True)
class _ClosurePolicy:
    """Immutable validation policy passed into ``_ClosureBuilder``."""

    policy_fingerprint: bytes
    expected_toolchain: str
    max_bundle_bytes: int
    max_olean_bytes: int
    reserved_roots: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class _DepFrame:
    """Iterative postorder DFS frame for staging dependencies and assumptions."""

    inst_hex: str
    role: _DepRole
    expanded: bool = False


@dataclass(slots=True)
class _DepAccumulator:
    dest_dir: Path
    reuse_from: dict[str, tuple[str, str, Path]] | None = None
    staged: dict[str, tuple[str, str, Path]] = field(default_factory=dict)
    oleans: list[tuple[str, Path]] = field(default_factory=list)
    assumptions: set[str] = field(default_factory=set)


def _declared_edges(artifact: Artifact) -> list[tuple[InputRole, Ref]]:
    edges: list[tuple[InputRole, Ref]] = [("dependency", ref) for ref in artifact.dependencies]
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


def _direct_role_allowed(
    artifact: Artifact, binding_role: InputRole, bundle_role: ArtifactRole
) -> bool:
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
    """Writes one module's ``.olean`` (and paired sidecars, if present) into ``dest_dir``."""
    olean_path = dest_dir / module_to_rel_path(module, ".olean")
    main_kind: BundleFileKind = "sealed_olean" if use_sealed else "self_olean"
    sidecar_specs = SEALED_SIDECAR_SPECS if use_sealed else SELF_SIDECAR_SPECS
    main = decoded.entry_for(main_kind, module)
    if main is None:
        raise _ClosureError(Rejected("input_binding_mismatch"))
    write_new_file(olean_path, decoded.payload_view(main))
    for kind, suffix in sidecar_specs:
        sidecar = decoded.entry_for(kind, module)
        if sidecar is not None:
            write_new_file(
                dest_dir / module_to_rel_path(module, suffix), decoded.payload_view(sidecar)
            )
    return olean_path


def _stage_modules(
    decoded: DecodedBundle,
    inst_hex: str,
    acc: _DepAccumulator,
    *,
    reserved_roots: frozenset[str] = frozenset(),
    is_assumption: bool = False,
) -> None:
    meta = decoded.manifest.meta
    for mod in meta.self_order:
        if folded_module_name(mod.partition(".")[0]) in reserved_roots:
            raise _ClosureError(Rejected("reserved_module_shadow"))
        folded = folded_module_name(mod)
        prev = acc.staged.get(folded)
        if prev is not None and (prev[0] != inst_hex or prev[1] != mod):
            raise _ClosureError(Rejected("module_collision"))
        if prev is not None:
            continue
        shared = acc.reuse_from.get(folded) if acc.reuse_from is not None else None
        if shared is not None and shared[0] == inst_hex and shared[1] == mod:
            acc.staged[folded] = shared
            acc.oleans.append((mod, shared[2]))
            continue
        use_sealed = is_assumption and mod == meta.entrypoint_module
        path = stage_bundle_module(decoded, mod, acc.dest_dir, use_sealed=use_sealed)
        acc.staged[folded] = (inst_hex, mod, path)
        acc.oleans.append((mod, path))
    if is_assumption and meta.declaration is not None:
        acc.assumptions.add(meta.declaration)


class _ClosureBuilder:
    """Validates direct/ancestor bindings and stages upstream closures into ``_WorkspaceDirs``."""

    __slots__ = ("_budget", "_bundles", "_decoded", "_policy", "_policy_fp_hex", "_ws")

    def __init__(self, policy: _ClosurePolicy, ws: _WorkspaceDirs, budget: Budget) -> None:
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
        acc = _DepAccumulator(dest_dir=self._ws.ro_deps)
        dep_role: _DepRole = (
            "def_or_proof" if isinstance(request.artifact, Proof | Refutation) else "def_only"
        )
        seeds = [_DepFrame(h, dep_role) for h in dep_hexes] + [
            _DepFrame(h, "assumption") for h in assump_hexes
        ]
        self._walk_deps(seeds, acc)
        for mod in self_order:
            if folded_module_name(mod.partition(".")[0]) in self._policy.reserved_roots:
                raise _ClosureError(Rejected("reserved_module_shadow"))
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
        meta = decoded.manifest.meta
        if meta.policy_fingerprint_hex != self._policy_fp_hex or digest != checked.instance:
            raise _ClosureError(Rejected("input_binding_mismatch"))
        if meta.toolchain != self._policy.expected_toolchain:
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
            if not _direct_role_allowed(request.artifact, binding.role, decoded.manifest.meta.role):
                raise _ClosureError(Rejected("input_binding_mismatch"))
            if binding.role == "dependency":
                deps.append(inst_hex)
            elif binding.role == "assumption":
                assumps.append(inst_hex)
            else:
                target_hex = inst_hex
        return tuple(sorted(set(deps))), tuple(sorted(set(assumps))), target_hex

    def _expand_dep(
        self, frame: _DepFrame, visit_state: dict[str, _Visit], stack: list[_DepFrame]
    ) -> None:
        expected = _ALLOWED_ROLES[frame.role]
        state = visit_state.get(frame.inst_hex)
        if state is _Visit.DONE:
            if self._decoded[frame.inst_hex].manifest.meta.role not in expected:
                raise _ClosureError(Rejected("input_binding_mismatch"))
            return
        if state is _Visit.VISITING:
            raise _ClosureError(Rejected("input_binding_mismatch"))
        visit_state[frame.inst_hex] = _Visit.VISITING
        meta = self._load_verified(frame.inst_hex).manifest.meta
        if meta.role not in expected:
            raise _ClosureError(Rejected("input_binding_mismatch"))
        stack.append(_DepFrame(frame.inst_hex, frame.role, expanded=True))
        child_role: _DepRole = "def_or_proof" if meta.role == "proof" else "def_only"
        for a_hex in reversed(meta.assumption_instances):
            stack.append(_DepFrame(a_hex, "assumption"))
        for d_hex in reversed(meta.dep_instances):
            stack.append(_DepFrame(d_hex, child_role))

    def _walk_deps(self, seeds: list[_DepFrame], acc: _DepAccumulator) -> None:
        visit_state: dict[str, _Visit] = {}
        stack: list[_DepFrame] = list(reversed(seeds))
        while stack:
            frame = stack.pop()
            if frame.expanded:
                visit_state[frame.inst_hex] = _Visit.DONE
                _stage_modules(
                    self._decoded[frame.inst_hex],
                    frame.inst_hex,
                    acc,
                    reserved_roots=self._policy.reserved_roots,
                    is_assumption=(frame.role == "assumption"),
                )
            else:
                self._expand_dep(frame, visit_state, stack)

    def _walk_target_deps(
        self,
        dep_instances: tuple[str, ...],
        ro_deps_staged: dict[str, tuple[str, str, Path]],
    ) -> _DepAccumulator:
        acc = _DepAccumulator(dest_dir=self._ws.target_deps, reuse_from=ro_deps_staged)
        visit_state: dict[str, _Visit] = {}
        stack: list[_DepFrame] = [_DepFrame(h, "def_only") for h in reversed(dep_instances)]
        while stack:
            frame = stack.pop()
            if frame.expanded:
                visit_state[frame.inst_hex] = _Visit.DONE
                _stage_modules(
                    self._decoded[frame.inst_hex],
                    frame.inst_hex,
                    acc,
                    reserved_roots=self._policy.reserved_roots,
                )
            else:
                self._expand_dep(frame, visit_state, stack)
        return acc

    def _stage_target(
        self, target_hex: str, ro_deps_staged: dict[str, tuple[str, str, Path]]
    ) -> _TargetClosure:
        target_decoded = self._load_verified(target_hex)
        meta = target_decoded.manifest.meta
        if meta.declaration is None:
            raise _ClosureError(Rejected("input_binding_mismatch"))
        acc = self._walk_target_deps(meta.dep_instances, ro_deps_staged)
        target_self: list[tuple[str, Path]] = []
        for mod in meta.self_order:
            if folded_module_name(mod.partition(".")[0]) in self._policy.reserved_roots:
                raise _ClosureError(Rejected("reserved_module_shadow"))
            if folded_module_name(mod) in acc.staged:
                raise _ClosureError(Rejected("module_collision"))
            path = stage_bundle_module(target_decoded, mod, self._ws.target_self, use_sealed=False)
            target_self.append((mod, path))
        return _TargetClosure(
            dep_oleans=tuple(acc.oleans),
            self_oleans=tuple(target_self),
            declaration=meta.declaration,
        )
