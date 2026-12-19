"""Compose the assessment policy with the finite well-founded solver."""

from collections import defaultdict
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from types import MappingProxyType

from .assessment import compiler, report
from .assessment.model import (
    Assessment,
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


def _unlimited(_work: int) -> None:
    pass


@dataclass(frozen=True, slots=True)
class EvaluationOptions:
    """A production call supplies the shared meter and admitted reverse index."""

    local: bool = False
    charge: Callable[[int], None] = _unlimited
    witnesses_by_target: Mapping[Ref, tuple[Ref, ...]] | None = None
    route_digest: bytes | None = None
    meter: Meter | None = None

    def reserve(self, _size: int, /) -> AbstractContextManager[object]:
        """Direct calls without an operation meter have no scratch limit."""
        return nullcontext()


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
    artifacts: Mapping[Ref, Artifact], facts: Mapping[Ref, Fact], route: Route | None, meter: Meter
) -> int:
    """Reserve the compiler, shared analysis, traversal indices and report builders."""
    edges = len(route.discharges) if route else 0
    work = Work(meter)
    work.spend(len(artifacts) + len(facts) + edges * (1 + edges.bit_length()))
    direct = sum(len(item.assumptions) for item in artifacts.values())
    inherited = sum(len(fact.premises) for fact in facts.values())
    return 4096 + 2048 * len(artifacts) + 256 * (edges + direct + inherited)


def evaluate(
    root: Ref,
    artifacts: Mapping[Ref, Artifact],
    facts: Mapping[Ref, Fact],
    *,
    route: Route | None = None,
    options: EvaluationOptions = _DEFAULTS,
) -> Evaluation:
    """Evaluate a compatible, admitted snapshot without acquiring more evidence."""
    meter: Meter = options if options.meter is None else options.meter
    with meter.reserve(_scratch(artifacts, facts, route, meter)):
        index = options.witnesses_by_target
        if index is None:
            index = _index(artifacts, meter)
        snapshot = Snapshot(
            root=artifacts[root],
            artifacts=MappingProxyType(artifacts),
            facts=MappingProxyType(facts),
            by_target=MappingProxyType(index),
            bodies=compiler.normalize(artifacts, facts, meter),
            local=options.local,
            route=_canonical(route) if route else None,
            route_digest=(options.route_digest or selection_digest(route)) if route else None,
            meter=meter,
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
