"""Per-artifact check policy: cache lookups, replay/rebuild rules, and disputes.

Abstracts how a single structurally validated artifact is resolved into a
``LocalOutcome`` by coordinating an ``ArtifactChecker`` and a ``CheckStore``
under a call-scoped ``CheckSession``. Enforces per-artifact ``CheckPolicy``
semantics (reuse, independent replay without compilation, or forced rebuild),
binds exact prerequisite instances and bundles from earlier checks in the same
session, never stores ``Incomplete`` or ``Blocked`` results, and records
contradictions as ``Dispute``s.

Knows nothing about graph-wide mathematical inference, dependency planning,
Lean subprocesses, or storage layouts; all backend I/O stays behind
``checking.backends``.

Typical usage example:
    with open_session(checker=checker, store=store, budget=call_budget) as session:
        outcome = session.resolve(
            artifact,
            compilation_order,
            policy="reuse",
            budget=attempt_budget,
        )
"""

from ._session import CheckPolicy, CheckSession, open_session

__all__ = ["CheckPolicy", "CheckSession", "open_session"]
