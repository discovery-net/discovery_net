"""Replay explicit verified inputs. This layer never imports the source compiler."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from discovery_net.knowledge_graph import ArtifactRef, LeanRole

from .artifacts import Bundle, Checked, Module, collect, output_path
from .execution import ExecutionPlan, Run, Workspace, workspace
from .files import OleanSizeLimitError, read_bounded_text
from .model import Certificate, FailureKind, Incomplete, Rejected
from .plan import Job
from .toolchain import Toolchain


@dataclass(frozen=True, slots=True)
class Target:
    reference: ArtifactRef
    declaration: str
    imports: tuple[Module, ...]
    modules: tuple[Module, ...]


@dataclass(frozen=True, slots=True)
class Inputs:
    imports: tuple[Module, ...]
    assumptions: tuple[tuple[ArtifactRef, str], ...]
    target: Target | None


@dataclass(frozen=True, slots=True)
class Accepted:
    certificate: Certificate
    bundle: Bundle
    sealed: Module | None

    @property
    def size(self) -> int:
        return self.bundle.size + (self.sealed.size if self.sealed else 0)

    @property
    def exports(self) -> tuple[Module, ...]:
        raw = self.bundle.modules
        return raw if self.sealed is None else (*raw[:-1], self.sealed)


type Bindings = Mapping[ArtifactRef, Accepted]


def _require(job: Job, bindings: Bindings) -> Accepted:
    item = bindings.get(job.ref)
    if item is None or item.certificate.identity != job.identity:
        raise Rejected(f"missing or mismatched evidence for '{job.ref}'")
    return item


def imports_for(job: Job, bindings: Bindings) -> tuple[Module, ...]:
    return tuple(
        module for parent in job.import_order() for module in _require(parent, bindings).exports
    )


def _bind(job: Job, bindings: Bindings) -> Inputs:
    target = None
    if statement := job.target:
        accepted = _require(statement, bindings)
        declaration = statement.spec.declaration
        assert declaration
        target = Target(
            statement.ref,
            declaration,
            imports_for(statement, bindings),
            accepted.bundle.modules,
        )
    parents = job.import_order()
    assumptions = tuple(
        sorted(
            (p.ref, p.spec.declaration)
            for p in parents
            if p.spec.role is LeanRole.STATEMENT and p.spec.declaration
        )
    )
    modules = tuple(m for p in parents for m in _require(p, bindings).exports)
    return Inputs(modules, assumptions, target)


def _payload(checked: Checked, inputs: Inputs, layout: Workspace) -> dict[str, object]:
    spec = checked.job.spec
    if spec.target != (inputs.target.reference if inputs.target else None):
        raise Rejected("unexpected target")
    deps = {m.source: m for m in inputs.imports}
    payload: dict[str, object] = {
        "dep_oleans": [m.stage(layout.modules) for m in inputs.imports],
        "allowed_assumptions": sorted({name for _, name in inputs.assumptions}),
        "declaration": spec.declaration,
    }
    modules = checked.bundle.modules
    if spec.role is LeanRole.STATEMENT:
        payload.update(
            command="verify_and_seal_statement",
            helper_oleans=[m.stage(layout.modules) for m in modules[:-1]],
            entrypoint_olean=modules[-1].stage(layout.source),
            sealed_out_path=str(output_path(layout.output, spec.entrypoint)),
            verified_olean_dirs=[str(layout.modules)],
        )
        return payload
    payload["self_oleans"] = [m.stage(layout.source / "self") for m in modules]
    if spec.role is LeanRole.CONTEXT:
        payload["command"] = "verify_context"
        return payload
    payload.update(command="verify_proof", mode="standalone")
    if target := inputs.target:
        if any(m.source in deps and deps[m.source] is not m for m in target.imports):
            raise Rejected("conflicting dependency module between target and proof")
        payload.update(
            mode="refutes" if spec.role is LeanRole.REFUTATION else "proves",
            target={
                "declaration": target.declaration,
                "dep_oleans": [m.stage(layout.modules) for m in target.imports],
                "self_oleans": [m.stage(layout.source / "target") for m in target.modules],
            },
        )
    return payload


def _response(path: Path, checked: Checked) -> tuple[str, ...]:
    if path.is_symlink() or not path.is_file():
        raise Incomplete("missing kernel checker response")
    try:
        response = json.loads(read_bounded_text(path))
    except OleanSizeLimitError as error:
        raise Incomplete(str(error), FailureKind.OUTPUT_LIMIT) from error
    except json.JSONDecodeError as error:
        raise Incomplete("malformed kernel checker response") from error
    if not isinstance(response, dict) or type(response.get("ok")) is not bool:
        raise Incomplete("malformed kernel checker result")
    if not response["ok"]:
        reason = response.get("reason")
        if not isinstance(reason, str) or not reason:
            raise Incomplete("missing reason for kernel rejection")
        raise Rejected(reason)
    spec = checked.job.spec
    if spec.role is LeanRole.STATEMENT and response.get("declaration") != spec.declaration:
        raise Incomplete("checker returned a different declaration")
    axioms = response.get("axioms")
    if not isinstance(axioms, list) or not all(isinstance(a, str) for a in axioms):
        raise Incomplete("invalid checker axiom list")
    return tuple(sorted(set(axioms)))


def replay(checked: Checked, bindings: Bindings, toolchain: Toolchain, run: Run) -> Accepted:
    """Issue a local certificate only after the checker accepts this particular job."""
    lean, environment = toolchain.pinned
    job = checked.job
    if job.environment != environment or checked.bundle.build != job.build:
        raise Rejected("checker or build identity mismatch")
    inputs = _bind(job, bindings)
    checker = toolchain.checker(run)
    with workspace(run.counts) as layout:
        payload = _payload(checked, inputs, layout)
        request = layout.source / "request.json"
        response = layout.work / "response.json"
        payload.update(
            sysroot=str(lean.prefix),
            mathlib=bool(lean.libraries),
            max_heartbeats=run.limits.checker_max_heartbeats,
            response_path=str(response),
        )
        request.write_text(json.dumps(payload), encoding="utf-8")
        plan = ExecutionPlan.checker(layout, lean, checker.root)
        run.counts.replays += 1
        run.execute(plan, (*checker.command, str(request)), "running kernel checker")
        axioms = _response(response, checked)
        sealed = None
        if job.spec.role is LeanRole.STATEMENT:
            sealed = collect(layout, job.spec.entrypoint, run.limits)
    cert = Certificate(job.identity, axioms, tuple(ref for ref, _ in inputs.assumptions))
    return Accepted(cert, checked.bundle, sealed)
