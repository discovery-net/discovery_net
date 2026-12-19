"""Derive eligibility from a snapshot without changing checker observations."""

from collections import defaultdict
from collections.abc import Iterator, Mapping, Sequence
from types import MappingProxyType

from ..contracts import Artifact, Ref
from ..inference.model import Meter, Work
from .model import Fact


def _bind_failures(
    artifacts: Mapping[Ref, Artifact], facts: Mapping[Ref, Fact], work: Work
) -> dict[Ref, Fact]:
    """Bind a planner's structural rejection to the offending artifact.

    The planner reports against the requested root even for a malformed
    import. A checker rejection never names another artifact. An explicit
    rejected_input already refers to a separately observed failure.
    """
    work.spend(2 * len(facts))
    resolved = dict(facts)
    for ref, fact in facts.items():
        culprit = fact.culprit
        if fact.outcome != "rejected" or fact.cause == "rejected_input":
            continue
        if culprit is None or culprit == ref:
            continue
        if culprit not in artifacts:
            raise ValueError("unbound rejected artifact")
        prior = facts.get(culprit)
        if prior is not None and prior.outcome == "accepted":
            raise ValueError("accepted artifact has a structural rejection")
        resolved[culprit] = Fact("rejected", cause=fact.cause, culprit=culprit)
        resolved[ref] = Fact("rejected", cause="rejected_input", culprit=culprit)
    return resolved


def _reject(
    consumers: Sequence[Ref], culprit: Ref, resolved: dict[Ref, Fact]
) -> Iterator[tuple[Ref, Ref]]:
    """Preserve direct failures. An earlier derived diagnostic may be superseded."""
    for ref in consumers:
        prior = resolved.get(ref)
        if prior is not None and prior.outcome == "accepted":
            raise ValueError("accepted artifact has a rejected input")
        if (
            prior is not None
            and prior.outcome == "rejected"
            and (
                prior.cause != "rejected_input" or prior.culprit is None or prior.culprit <= culprit
            )
        ):
            continue
        resolved[ref] = Fact("rejected", cause="rejected_input", culprit=culprit)
        yield culprit, ref


def _consumers(artifacts: Mapping[Ref, Artifact], work: Work) -> Mapping[Ref, Sequence[Ref]]:
    consumers: dict[Ref, list[Ref]] = defaultdict(list)
    for ref, item in artifacts.items():
        work.spend(2 + len(item.dependencies) + len(item.assumptions))
        for parent in item.required:
            consumers[parent].append(ref)
    return consumers


def resolve(
    artifacts: Mapping[Ref, Artifact],
    facts: Mapping[Ref, Fact],
    meter: Meter,
    *,
    consumers: Mapping[Ref, Sequence[Ref]] | None = None,
) -> Mapping[Ref, Fact]:
    """Close rejection under mandatory use, including through unchecked inputs.

    A failed artifact cannot supply an input to a checker. Its statement can
    still have other witnesses. Visiting origins in label order gives a stable
    diagnostic even when several independent failures reach the same consumer.
    """
    work = Work(meter)
    resolved = _bind_failures(artifacts, facts, work)
    work.spend(len(resolved))
    origins = [
        (fact.culprit or ref, ref) for ref, fact in resolved.items() if fact.outcome == "rejected"
    ]
    if not origins:
        return MappingProxyType(resolved)

    if consumers is None:
        consumers = _consumers(artifacts, work)

    work.spend(len(origins) * (1 + len(origins).bit_length()))
    pending = sorted(origins, reverse=True)
    visited: set[Ref] = set()
    while pending:
        culprit, origin = pending.pop()
        work.spend()
        if origin in visited:
            continue
        visited.add(origin)
        children = consumers.get(origin, ())
        work.spend(len(children))
        pending.extend(_reject(children, culprit, resolved))
    return MappingProxyType(resolved)
