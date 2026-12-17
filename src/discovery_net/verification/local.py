"""Translate a validated plan into one isolated build and replay per artifact."""

import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from discovery_net.knowledge_graph import ArtifactRef as Ref
from discovery_net.knowledge_graph import ContributionKind, LeanRole

from .artifacts import (
    _collect_upstream_oleans,
    _file_sha256,
    _materialize_oleans,
    _OleanEntry,
    _VerifiedNode,
    _verify_olean_digests,
)
from .certificates import Certificate, FailureKind, _UnverifiableError
from .checker import check
from .closure import Input
from .compiler import Runtime
from .lookup import ContributionLookup


@dataclass
class Session:
    lookup: ContributionLookup
    root: Path
    deadline: float
    nodes: dict[Ref, _VerifiedNode] = field(default_factory=dict)
    evidence: dict[Ref, Certificate] = field(default_factory=dict)
    environment: str = "session"
    keys: dict[Ref, str] = field(default_factory=dict)

    def guard(self) -> None:
        if time.monotonic() >= self.deadline:
            raise _UnverifiableError(
                "overall verification time budget exhausted", FailureKind.BUDGET_EXHAUSTED
            )

    def record(self, ref: Ref, node: _VerifiedNode) -> None:
        item = self.lookup.get(ref)
        assert item and item.lean
        self.nodes[ref] = node
        self.evidence[ref] = Certificate(
            ref,
            node.role,
            node.declaration,
            item.lean.target,
            node.axioms,
            node.transitive_assumptions,
            item.kind is ContributionKind.AXIOM,
            self.environment,
        )


@dataclass(frozen=True)
class Inputs:
    deps: tuple[_OleanEntry, ...]
    assumptions: tuple[Ref, ...]
    names: frozenset[str]
    target: _VerifiedNode | None


def gather(node: Input, session: Session) -> Inputs:
    spec = node.spec
    deps = [session.nodes[r] for r in spec.dependencies]
    assumed = [session.nodes[r] for r in spec.assumptions]
    names = {s.declaration for s in assumed if s.declaration}
    premises = set(spec.assumptions)
    target = session.nodes[spec.target] if spec.target else None
    for parent in (*deps, *assumed):
        premises.update(parent.transitive_assumptions)
        names.update(parent.assumption_decl_names)
    if target:
        premises.update(target.transitive_assumptions)
    return Inputs(
        _collect_upstream_oleans(deps, assumed), tuple(sorted(premises)), frozenset(names), target
    )


def _request(
    node: Input, inputs: Inputs, own: tuple[_OleanEntry, ...], work: Path, seal: Path
) -> dict[str, object]:
    spec = node.spec
    payload: dict[str, object] = {
        "dep_oleans": [e.to_json() for e in inputs.deps],
        "self_oleans": [e.to_json() for e in own],
        "allowed_assumptions": sorted(inputs.names),
    }
    if spec.role is LeanRole.CONTEXT:
        return dict(payload, command="verify_context")
    payload["declaration"] = spec.declaration
    if spec.role is LeanRole.STATEMENT:
        staging = work / "staging"
        _materialize_oleans(staging, (*inputs.deps, *own[:-1]))
        return dict(
            payload,
            command="verify_and_seal_statement",
            sealed_out_path=str(seal),
            helper_oleans=[e.to_json() for e in own[:-1]],
            entrypoint_olean=own[-1].to_json(),
            verified_olean_dirs=[str(staging)],
        )
    mode = "standalone"
    if target := inputs.target:
        payload["target"] = {
            "declaration": target.declaration,
            "dep_oleans": [e.to_json() for e in target.dep_oleans],
            "self_oleans": [e.to_json() for e in target.self_oleans],
        }
        mode = "refutes" if spec.role is LeanRole.REFUTATION else "proves"
    return dict(payload, command="verify_proof", mode=mode)


def build(node: Input, inputs: Inputs, session: Session, runtime: Runtime) -> _VerifiedNode:
    root = Path(tempfile.mkdtemp(dir=session.root / "trusted_oleans"))
    own = runtime.compile(node.item, inputs.deps, root / "compiled")
    files = [*inputs.deps, *own]
    if target := inputs.target:
        files.extend((*target.dep_oleans, *target.self_oleans))
    _verify_olean_digests(files)
    work = session.root / root.name
    work.mkdir()
    seal = root / "sealed.olean"
    payload = _request(node, inputs, own, work, seal)
    payload["sysroot"] = str(runtime.tool.sysroot)
    response = check(runtime, work, payload)
    sealed = None
    if node.spec.role is LeanRole.STATEMENT:
        sealed = _OleanEntry(own[-1].module, seal, _file_sha256(seal))
    axioms = response["axioms"]
    assert isinstance(axioms, list)
    return _VerifiedNode(
        node.spec.role,
        node.spec.declaration,
        own,
        inputs.deps,
        sealed,
        tuple(axioms),
        inputs.assumptions,
        inputs.names,
    )
