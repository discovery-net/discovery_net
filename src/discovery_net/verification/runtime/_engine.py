"""Runtime protocols and sequential in-process engine implementation.

Defines ``Verifier``, ``Engine``, and ``LocalEngine`` with deadline-bounded
exclusive slot admission, strict lock-order isolation, same-thread re-entry
guards, and idempotent non-blocking ``close()``.
"""

from contextlib import AbstractContextManager
from dataclasses import dataclass
from threading import Condition, Lock, get_ident
from time import monotonic
from types import TracebackType
from typing import Protocol, Self

from ..budget import Budget, BudgetExceeded, Limits
from ..checking.backends import ArtifactChecker, CheckStore
from ..models import Derivation, Mode, VerificationRequest
from ..storage import MemoryCheckStore
from ._orchestrator import CallEnv, run_verify, run_verify_derivation
from ._validation import (
    DerivationOutcome,
    InvalidRequest,
    LimitExceeded,
    VerificationObserver,
    VerificationOutcome,
    limit_from_budget,
    validate_derivation,
    validate_mode,
    validate_request,
)


@dataclass(frozen=True, slots=True)
class _EngineDeps:
    checker: ArtifactChecker
    store: CheckStore
    attempt_limits: Limits | None
    observer: VerificationObserver | None


def _tighten_limits(base: Limits, override: Limits | None) -> Limits:
    if override is None:
        return base
    return Limits(
        work=min(base.work, override.work),
        transient_bytes=min(base.transient_bytes, override.transient_bytes),
        seconds=min(base.seconds, override.seconds),
    )


class Verifier(Protocol):
    """Scoped interface for verifying mathematical claims and derivations.

    Obtained from ``Engine.operation()``. All calls on a ``Verifier`` share one
    exclusive execution slot and one cumulative resource budget for the lifetime
    of the enclosing ``with`` block. Callers supply all relevant artifacts in
    each request; the verifier performs no external discovery.
    """

    def verify(
        self,
        request: VerificationRequest,
        *,
        mode: Mode = ...,
        limits: Limits | None = ...,
    ) -> VerificationOutcome:
        """Assesses the root artifact using relevant proofs and refutations in context.

        Under ``mode="replay"``, previously ``Rejected`` witnesses stored without a
        bundle surface as unreplayable ``Incomplete`` outcomes; a stored ``Rejected``
        refutation therefore yields ``UNVERIFIABLE`` rather than trusting the rejection.

        Args:
            request: Pointed verification graph naming the root artifact.
            mode: Cache and reproduction policy for this call.
            limits: Optional tighter ceilings than the enclosing operation.
        """
        ...

    def verify_derivation(
        self,
        request: VerificationRequest,
        derivation: Derivation,
        *,
        mode: Mode = ...,
        limits: Limits | None = ...,
    ) -> DerivationOutcome:
        """Checks whether a specific named derivation holds without substituting other proofs.

        Under ``mode="replay"``, previously ``Rejected`` witnesses stored without a
        bundle surface as unreplayable ``Incomplete`` outcomes; a stored ``Rejected``
        refutation therefore yields ``INCOMPLETE`` rather than trusting the rejection.

        Args:
            request: Pointed verification graph containing the derivation's artifacts.
            derivation: Root witness and premise discharges to check.
            mode: Cache and reproduction policy for this call.
            limits: Optional tighter ceilings than the enclosing operation.
        """
        ...


class Engine(Protocol):
    """Long-lived verification runtime managing exclusive execution and cleanup.

    Use as a context manager (``with engine:``) or call ``close()`` when
    finished to release held resources. Enter ``operation()`` to obtain a
    scoped ``Verifier`` backed by an exclusive execution slot and a shared
    resource budget.
    """

    def __enter__(self) -> Self:
        """Returns this open engine for scoped ``with`` management."""
        ...

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_value: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        """Closes the engine on context exit."""
        ...

    def operation(self, *, limits: Limits | None = ...) -> AbstractContextManager[Verifier]:
        """Opens an exclusive verification scope yielding a ``Verifier``.

        If waiting for the exclusive execution slot exceeds the operation
        deadline, entry does not raise; it yields a scoped verifier whose
        ``verify()`` and ``verify_derivation()`` calls return
        ``LimitExceeded(stage='admission', scope='operation', cause='deadline')``
        until scope exit.

        Args:
            limits: Optional tighter ceilings than the engine's defaults.
        """
        ...

    def close(self) -> None:
        """Releases resources held by the engine and rejects subsequent operations."""
        ...


class _AdmissionDeniedVerifier:
    """Scoped verifier yielded when waiting for the engine slot exceeds deadline."""

    __slots__ = ("_active", "_lock")

    def __init__(self) -> None:
        self._lock = Lock()
        self._active = True

    def _check_and_validate(self, mode: Mode) -> None:
        with self._lock:
            if not self._active:
                raise RuntimeError("verifier is closed")
        validate_mode(mode)

    def _close(self) -> None:
        with self._lock:
            self._active = False

    def verify(
        self,
        request: VerificationRequest,  # noqa: ARG002
        *,
        mode: Mode = "reuse",
        limits: Limits | None = None,  # noqa: ARG002
    ) -> VerificationOutcome:
        """Returns the admission deadline failure while the scope remains open."""
        self._check_and_validate(mode)
        return LimitExceeded(stage="admission", scope="operation", cause="deadline")

    def verify_derivation(
        self,
        request: VerificationRequest,  # noqa: ARG002
        derivation: Derivation,  # noqa: ARG002
        *,
        mode: Mode = "reuse",
        limits: Limits | None = None,  # noqa: ARG002
    ) -> DerivationOutcome:
        """Returns the admission deadline failure while the scope remains open."""
        self._check_and_validate(mode)
        return LimitExceeded(stage="admission", scope="operation", cause="deadline")


class _ActiveVerifier:
    """Serialized verifier backed by an acquired operation slot and budget."""

    __slots__ = ("_active", "_call_cond", "_caller_tid", "_deps", "_op_budget")

    def __init__(self, *, deps: _EngineDeps, op_budget: Budget) -> None:
        self._deps = deps
        self._op_budget = op_budget
        self._call_cond = Condition(Lock())
        self._active = True
        self._caller_tid: int | None = None

    def _begin_call(self, mode: Mode) -> int:
        tid = get_ident()
        with self._call_cond:
            if not self._active:
                raise RuntimeError("verifier is closed")
            if self._caller_tid == tid:
                raise RuntimeError("re-entrant call on active verifier is not allowed")
            while self._caller_tid is not None and self._active:
                self._call_cond.wait()
            if not self._active:
                raise RuntimeError("verifier is closed")
            validate_mode(mode)
            self._caller_tid = tid
        return tid

    def _end_call(self, tid: int) -> None:
        with self._call_cond:
            if self._caller_tid == tid:
                self._caller_tid = None
                self._call_cond.notify_all()

    def _close(self) -> None:
        tid = get_ident()
        with self._call_cond:
            self._active = False
            self._call_cond.notify_all()
            while self._caller_tid is not None and self._caller_tid != tid:
                self._call_cond.wait()

    def _call_budget(self, limits: Limits | None) -> Budget:
        if limits is None:
            return self._op_budget
        return self._op_budget.restrict(limits, scope="call")

    def verify(
        self,
        request: VerificationRequest,
        *,
        mode: Mode = "reuse",
        limits: Limits | None = None,
    ) -> VerificationOutcome:
        """Assesses the root artifact using relevant proofs and refutations in context."""
        tid = self._begin_call(mode)
        try:
            call_budget = self._call_budget(limits)
            try:
                validated = validate_request(request, budget=call_budget)
            except BudgetExceeded as exc:
                return limit_from_budget("validation", exc)
            if isinstance(validated, InvalidRequest):
                return validated
            env = CallEnv(
                request=request,
                validated=validated,
                checker=self._deps.checker,
                store=self._deps.store,
                budget=call_budget,
                mode=mode,
                attempt_limits=self._deps.attempt_limits,
                observer=self._deps.observer,
            )
            return run_verify(env)
        finally:
            self._end_call(tid)

    def _verify_derivation_body(
        self,
        request: VerificationRequest,
        derivation: Derivation,
        mode: Mode,
        limits: Limits | None,
    ) -> DerivationOutcome:
        call_budget = self._call_budget(limits)
        try:
            req_val = validate_request(request, budget=call_budget)
            if isinstance(req_val, InvalidRequest):
                return req_val
            der_val = validate_derivation(derivation, req_val.by_ref, budget=call_budget)
        except BudgetExceeded as exc:
            return limit_from_budget("validation", exc)
        if isinstance(der_val, InvalidRequest):
            return der_val
        env = CallEnv(
            request=request,
            validated=req_val,
            checker=self._deps.checker,
            store=self._deps.store,
            budget=call_budget,
            mode=mode,
            attempt_limits=self._deps.attempt_limits,
            observer=self._deps.observer,
        )
        return run_verify_derivation(env, derivation, der_val)

    def verify_derivation(
        self,
        request: VerificationRequest,
        derivation: Derivation,
        *,
        mode: Mode = "reuse",
        limits: Limits | None = None,
    ) -> DerivationOutcome:
        """Checks whether a specific named derivation holds without substituting other proofs."""
        tid = self._begin_call(mode)
        try:
            return self._verify_derivation_body(request, derivation, mode, limits)
        finally:
            self._end_call(tid)


class _OperationScope:
    """Single-use context manager binding slot acquisition and release."""

    __slots__ = ("_engine", "_entered", "_limits", "_lock", "_owner_tid", "_verifier")

    def __init__(self, engine: "LocalEngine", limits: Limits | None) -> None:
        self._engine = engine
        self._limits = limits
        self._lock = Lock()
        self._entered = False
        self._owner_tid: int | None = None
        self._verifier: _ActiveVerifier | _AdmissionDeniedVerifier | None = None

    def __enter__(self) -> Verifier:
        with self._lock:
            if self._entered:
                raise RuntimeError("operation context manager cannot be re-entered")
            self._entered = True
        verifier, owner_tid = self._engine._acquire(self._limits)
        self._verifier = verifier
        self._owner_tid = owner_tid
        return verifier

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_value: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        verifier = self._verifier
        owner_tid = self._owner_tid
        self._verifier = None
        self._owner_tid = None
        try:
            if verifier is not None:
                verifier._close()
        finally:
            if owner_tid is not None:
                self._engine._release(owner_tid)


class LocalEngine:
    """In-process sequential ``Engine`` wiring planning, checking, evaluation, and storage.

    Manages an exclusive execution slot with deadline-bounded admission wait,
    cumulative per-operation budgets, optional per-attempt probe ceilings, an
    optional ``VerificationObserver``, and a shared ``CheckStore``. Use as a
    context manager (``with LocalEngine(...) as engine:``) or call ``close()``
    explicitly when done.
    """

    __slots__ = ("_closed", "_cond", "_deps", "_holder_tid", "_limits")

    def __init__(
        self,
        *,
        checker: ArtifactChecker,
        limits: Limits,
        store: CheckStore | None = None,
        attempt_limits: Limits | None = None,
        observer: VerificationObserver | None = None,
    ) -> None:
        """Initializes an engine bound to ``checker`` and default operation ``limits``.

        The caller retains ownership of both ``checker`` and ``store``
        lifecycles; ``close()`` and context exit do not close ``checker`` or
        ``store``.

        Args:
            checker: Backend verifying individual bound artifacts.
            limits: Default resource ceilings for each operation.
            store: Optional shared check store (defaults to a fresh ``MemoryCheckStore``).
            attempt_limits: Optional tighter ceilings applied to each optional candidate probe.
            observer: Optional read-only observer notified of every recorded ``Observation``.

        Raises:
            ValueError: If ``checker.policy_fingerprint`` is empty.
        """
        if not checker.policy_fingerprint:
            raise ValueError("checker.policy_fingerprint must be non-empty")
        resolved_store: CheckStore = MemoryCheckStore() if store is None else store
        self._deps = _EngineDeps(
            checker=checker,
            store=resolved_store,
            attempt_limits=attempt_limits,
            observer=observer,
        )
        self._limits = limits
        self._cond = Condition(Lock())
        self._closed = False
        self._holder_tid: int | None = None

    def __enter__(self) -> Self:
        """Returns this open engine for scoped ``with`` management.

        Raises:
            RuntimeError: If the engine is already closed.
        """
        with self._cond:
            if self._closed:
                raise RuntimeError("engine is closed")
        return self

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_value: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        """Closes the engine on context exit without closing ``checker`` or ``store``."""
        self.close()

    def _wait_for_slot_locked(self, tid: int, deadline: float) -> bool:
        if self._closed:
            raise RuntimeError("engine is closed")
        if self._holder_tid == tid:
            raise RuntimeError("same-thread re-entry into engine.operation() is not allowed")
        while self._holder_tid is not None:
            if self._closed:
                raise RuntimeError("engine is closed")
            remaining = deadline - monotonic()
            if remaining <= 0.0:
                return False
            self._cond.wait(timeout=remaining)
        if self._closed:
            raise RuntimeError("engine is closed")
        if monotonic() >= deadline:
            return False
        self._holder_tid = tid
        return True

    def _acquire(
        self, requested_limits: Limits | None
    ) -> tuple[_ActiveVerifier | _AdmissionDeniedVerifier, int | None]:
        effective = _tighten_limits(self._limits, requested_limits)
        deadline = monotonic() + effective.seconds
        # Build Budget before taking _cond so no nested lock acquisition happens.
        op_budget = Budget(effective)
        tid = get_ident()
        with self._cond:
            acquired = self._wait_for_slot_locked(tid, deadline)
        if not acquired:
            return _AdmissionDeniedVerifier(), None
        verifier = _ActiveVerifier(deps=self._deps, op_budget=op_budget)
        return verifier, tid

    def _release(self, tid: int) -> None:
        with self._cond:
            if self._holder_tid == tid:
                self._holder_tid = None
                self._cond.notify_all()

    def operation(self, *, limits: Limits | None = None) -> AbstractContextManager[Verifier]:
        """Opens an exclusive verification scope yielding a scoped ``Verifier``.

        If waiting for the exclusive execution slot exceeds the operation
        deadline, entry does not raise; it yields a scoped verifier whose
        ``verify()`` and ``verify_derivation()`` calls return
        ``LimitExceeded(stage='admission', scope='operation', cause='deadline')``
        until scope exit.
        """
        return _OperationScope(self, limits)

    def close(self) -> None:
        """Prevents new operations from starting without interrupting an active call.

        Does not close the injected ``checker`` or ``store``; callers own their cleanup.
        """
        with self._cond:
            self._closed = True
            self._cond.notify_all()
