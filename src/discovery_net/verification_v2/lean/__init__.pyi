"""Namespace reserved for the Lean 4 artifact checker backend.

Abstracts all Lean toolchain execution behind ``checking.backends.ArtifactChecker``:
source compilation, OS/cgroup process confinement, binary artifact validation,
and independent kernel replay.

Callers and core packages must not import Lean internals directly; only trusted
runtime wiring constructs and injects this backend. A compiler exit code alone
never establishes a ``Checked`` result without independent kernel validation.
"""
