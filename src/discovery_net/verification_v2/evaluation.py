"""Compose the assessment policy with the finite well-founded solver."""

from collections import defaultdict
from collections.abc import Iterable, Mapping
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field
from types import MappingProxyType

from .assessment import compiler, evidence, report
from .assessment.model import (
    Assessment,
    Completeness,
    Conflict,
    Evaluation,
    Fact,
    Obligation,
    RouteAssessment,
    RouteBlocker,
    Snapshot,
    Support,
)
from .contracts import Artifact, Kind, Ref, Route
from .identity import selection_digest
from .inference import bounds
from .inference.model import Meter, Work

__all__ = [
    "Assessment",
    "Completeness",
    "Conflict",
    "Evaluation",
    "EvaluationOptions",
    "Fact",
    "Obligation",
    "RouteAssessment",
    "RouteBlocker",
    "Support",
    "evaluate",
    "interrupted",
]


class _Unmetered:
    """Used by direct mathematical tests outside an admitted operation."""

    def charge(self, _work: int, /) -> None:
        pass

    def reserve(self, _size: int, /) -> AbstractContextManager[object]:
        return nullcontext()


@dataclass(frozen=True, slots=True)
class EvaluationOptions:
    """The coordinator supplies the shared meter and admitted reverse index."""

    local: bool = False
    witnesses_by_target: Mapping[Ref, tuple[Ref, ...]] | None = None
    route_digest: bytes | None = None
    meter: Meter = field(default_factory=_Unmetered)
    consumers_by_input: Mapping[Ref, tuple[Ref, ...]] | None = None
    direct_edge_count: int | None = None
    canonical: bool = True


_DEFAULTS = EvaluationOptions()


def _index(artifacts: Mapping[Ref, Artifact], meter: Meter) -> Mapping[Ref, tuple[Ref, ...]]:
    work = Work(meter)
    work.spend(len(artifacts) * (1 + len(artifacts).bit_length()))
    grouped: dict[Ref, list[Ref]] = defaultdict(list)
    for ref in sorted(artifacts):
        item = artifacts[ref]
        if item.target is not None and item.kind in (Kind.PROOF, Kind.REFUTATION):
            grouped[item.target].append(ref)
    return {ref: tuple(group) for ref, group in grouped.items()}


def _canonical(route: Route) -> Route:
    edges = sorted(route.discharges, key=lambda edge: (edge.consumer, edge.premise))
    return Route(route.root_witness, tuple(edges))


def _scratch(
    artifacts: Mapping[Ref, Artifact],
    facts: Mapping[Ref, Fact],
    route: Route | None,
    options: EvaluationOptions,
) -> int:
    """Reserve the compiler, shared analysis, traversal indices and report builders."""
    edges = len(route.discharges) if route else 0
    work = Work(options.meter)
    work.spend(len(facts) + edges * (1 + edges.bit_length()))
    direct = _direct_scratch(artifacts, facts, options, work)
    inherited = sum(len(fact.premises) for fact in facts.values())
    return 4096 + 2048 * len(artifacts) + 256 * (edges + direct + inherited)


def _required_count(artifacts: Iterable[Artifact]) -> int:
    return sum(
        len(item.assumptions) + len(item.dependencies) + int(item.target is not None)
        for item in artifacts
    )


def _direct_scratch(
    artifacts: Mapping[Ref, Artifact],
    facts: Mapping[Ref, Fact],
    options: EvaluationOptions,
    work: Work,
) -> int:
    if options.consumers_by_input is None:
        # A direct evaluator call may need to build the rejection index.
        work.spend(len(artifacts))
        return _required_count(artifacts.values())
    if options.direct_edge_count is not None and len(facts) == len(artifacts):
        return options.direct_edge_count
    # The compiler reserves pending rules as it finds them. Only observed
    # direct edges need room here for premise and explanation builders.
    work.spend(len(facts))
    return _required_count(artifacts[ref] for ref in facts)


def evaluate(
    root: Ref,
    artifacts: Mapping[Ref, Artifact],
    facts: Mapping[Ref, Fact],
    *,
    route: Route | None = None,
    options: EvaluationOptions = _DEFAULTS,
) -> Evaluation:
    """Evaluate a compatible, admitted snapshot without acquiring more evidence."""
    meter = options.meter
    with meter.reserve(_scratch(artifacts, facts, route, options)):
        index = options.witnesses_by_target
        if index is None:
            index = _index(artifacts, meter)
        effective = evidence.resolve(artifacts, facts, meter, consumers=options.consumers_by_input)
        snapshot = Snapshot(
            root=artifacts[root],
            artifacts=MappingProxyType(artifacts),
            facts=effective,
            by_target=MappingProxyType(index),
            bodies=compiler.normalize(artifacts, effective, meter),
            local=options.local,
            route=_canonical(route) if route else None,
            route_digest=(options.route_digest or selection_digest(route)) if route else None,
            meter=meter,
            canonical=options.canonical,
        )
        return report.assess(snapshot, solve=bounds.solve)


def interrupted(
    root: Ref,
    artifacts: Mapping[Ref, Artifact],
    facts: Mapping[Ref, Fact],
    *,
    route: Route | None = None,
    cause: str,
    route_digest: bytes | None = None,
) -> Evaluation:
    """Discard interrupted solver state and report only definitive local rejection."""
    selected = None
    if route is not None:
        selected = report.interrupted_route(
            _canonical(route),
            artifacts[route.root_witness],
            route_digest or selection_digest(route),
        )
    return report.interrupted(artifacts[root], facts, cause, selected)
