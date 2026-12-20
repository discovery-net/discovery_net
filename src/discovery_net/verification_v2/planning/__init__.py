"""Dependency planning and structural validation for verification graphs.

Abstracts graph-level preflight for a single ``VerificationContext``: checks
edge roles, toolchain compatibility, cycles, module collisions, intra-artifact
source compilation order, and inherited premises, emitting ordered
``PlannedJob`` records or a ``PlanningFailure``.

Planning inspects only the immutable context and prior observations. It never
runs compilers, touches caches, or computes mathematical truth values.

Typical usage example:
    budget = Budget(Limits(work=10_000, transient_bytes=4_000_000, seconds=5.0))
    plan = Plan(context, budget=budget)
    outcome = plan.extend(root_ref, observed, budget=budget)
"""

from ._plan import Plan, PlannedJob, PlanningFailure

__all__ = ["Plan", "PlannedJob", "PlanningFailure"]
