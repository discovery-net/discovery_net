# Docstring Style Guide

This guide defines how humans and coding agents write docstrings across `discovery_net`, adapted from the [Google Python Style Guide (§3.8)](https://google.github.io/styleguide/pyguide.html#38-comments-and-docstrings) and Google's class-comment standards.

## 1. Core Principle: Document the Abstraction Boundary

A docstring documents the **caller's contract**—what a module, class, or function is for, and how to use it without reading its implementation.

- **Explain *what* it is and *how/when* to use it**, not internal mechanics.
- **Describe caller-visible semantics**: lifecycle, side effects, exclusivity, thread or scope ownership, and error conditions.
- **Use plain caller-facing language.** Avoid undefined internal jargon (such as *"admission"*, *"forced set"*, or *"reconcile"*) unless the type itself defines and exposes that concept.
- **Keep architecture rationale out of docstrings.** Design motivation, RFC constraints, negative lists of what a class is *not*, and subtle implementation notes belong in `README.md`, RFCs, or `#` inline comments.

| Put in the docstring (caller boundary) | Leave out (README, RFC, or `#` comment) |
| --- | --- |
| What the module, class, or method represents or does | Implementer TODOs or design rules (*"Own ..."*, *"Preserve ..."*) |
| When and how to call it (direct call vs. context manager, `close()`) | Internal ownership slogans (*"Only the engine schedules search"*) |
| Caller-visible invariants (immutability, non-refundable charges, exclusivity) | Implementation mechanisms (`flock`, locks, dict layouts, helper classes) |
| Non-obvious `Attributes:`, `Args:`, `Returns:`, `Raises:` | Tautologies repeating type annotations (`root: The root.`) |

## 2. Rules by Construct

### Formatting (§3.8.1)
- Always use triple double-quotes (`"""`).
- Start with a concise one-line summary (target `<= 80` characters, hard repo line limit `100`) ending with a period.
- If adding details or sections, leave one blank line after the summary line.
- Enforce non-empty public module and package docstrings (`D100`, `D104`, `D419` in `make lint`).

### Modules and Packages (§3.8.2)
- Start with a one-line summary of what the module provides to callers.
- For package `__init__` files and non-trivial modules, follow with 1–2 short paragraphs covering:
  1. **What the module abstracts / owns** (its single responsibility).
  2. **What callers need to know** (key invariants, plus a short `Typical usage example:` on public entry points).
  3. **Where the boundary stops** (what stays outside or must not be imported here).
- Do not list private helper functions or internal data structures.

### Classes, Protocols, Dataclasses, and Exceptions (§3.8.4)
- **Classes are nouns, not commands.** Start with a noun phrase describing what the object represents (e.g., `"Long-lived verifier managing..."`, `"A structurally validated artifact..."`), never an imperative verb (`"Own..."`, `"Preserve..."`, `"Identify..."`).
- **Exceptions** start with `"Raised when ..."`.
- Add a short body paragraph whenever lifecycle, usage mode, or invariants are non-obvious (e.g., entering `operation()` to obtain a `Verifier`, or that `close()` rejects future operations).
- Document non-obvious public fields in an `Attributes:` section. Omit `Attributes:` on tiny self-explanatory wrappers where the class summary and typed field names already say everything.

### Functions and Methods (§3.8.3)
- Use **descriptive third-person singular** consistently across functions and methods (`"Verifies..."`, `"Opens..."`, `"Returns..."`, `"Raises..."`).
- Include `Args:`, `Returns:`, `Yields:`, and `Raises:` only when they add real contract information beyond the type signature (such as units, ownership, preconditions, or specific failure modes).

---

## 3. Few-Shot Examples

### Example 1: Stateful Runtime Protocol (`Engine`)

**Bad** — imperative implementer note, unexplained internal jargon (*"admission"*), undocumented methods:
```python
class Engine(Protocol):
    """Own admission once across calls, including caller preparation and cleanup."""

    def operation(self, *, limits: Limits | None = ...) -> AbstractContextManager[Verifier]: ...
    def close(self) -> None: ...
```

**Good** — states what the class is, how to obtain a `Verifier`, and what each method does:
```python
class Engine(Protocol):
    """Long-lived verification runtime managing exclusive execution and cleanup.

    Enter ``operation()`` to obtain a scoped ``Verifier`` backed by an exclusive
    execution slot and a shared resource budget. Call ``close()`` when finished
    to release held resources.
    """

    def operation(self, *, limits: Limits | None = ...) -> AbstractContextManager[Verifier]:
        """Opens an exclusive verification scope yielding a ``Verifier``."""
        ...

    def close(self) -> None:
        """Releases resources held by the engine and rejects subsequent operations."""
        ...
```

### Example 2: Data Record (`@dataclass`)

**Bad** — states an architecture policy slogan instead of what the record represents:
```python
@dataclass(frozen=True, slots=True)
class Incomplete:
    """Operational uncertainty supplies no support for either sign."""

    cause: str
    blocker: Ref | None = ...
```

**Good** — noun phrase defining the value plus concise `Attributes:` for non-obvious fields:
```python
@dataclass(frozen=True, slots=True)
class Incomplete:
    """Inconclusive local check caused by an operational error or missing input.

    Attributes:
        cause: Machine-readable reason the check could not complete.
        blocker: Reference to the missing or blocking artifact, if known.
    """

    cause: str
    blocker: Ref | None = ...
```

### Example 3: Exception Class

**Bad** — imperative verb on an exception; talks about internal retry strategy without defining when it is raised:
```python
class BudgetExceeded(Exception):
    """Identify the governing limit. An outer refusal takes priority over a probe."""

    scope: Literal["operation", "call", "attempt"]
    cause: Literal["work", "transient_bytes", "deadline", "cancelled"]
```

**Good** — `"Raised when ..."` summary, clear precedence rule, documented attributes:
```python
class BudgetExceeded(Exception):
    """Raised when a resource limit or cancellation stops execution.

    When both an outer scope and a nested attempt are exhausted, ``scope``
    identifies the enclosing governing scope.

    Attributes:
        scope: Enclosing boundary whose limit fired (``operation``, ``call``, or ``attempt``).
        cause: Specific limit or signal that stopped execution.
    """

    scope: Literal["operation", "call", "attempt"]
    cause: Literal["work", "transient_bytes", "deadline", "cancelled"]
```

### Example 4: Dependency-Inverted Backend Protocol

**Bad** — negative exclusion list and imperative bullet:
```python
class ArtifactChecker(Protocol):
    """Check one bound job. Search and persistence are outside this capability."""

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CheckResult: ...
    def replay(self, request: CheckRequest, bundle: Bundle, *, budget: Budget) -> CheckResult:
        """Independently check the supplied instance with compilation disabled."""
        ...
```

**Good** — defines the capability positively and gives every method a clear contract:
```python
class ArtifactChecker(Protocol):
    """Backend interface for compiling and kernel-checking a single bound artifact."""

    def compile_and_check(self, request: CheckRequest, *, budget: Budget) -> CheckResult:
        """Compiles sources from scratch and verifies the resulting declarations."""
        ...

    def replay(self, request: CheckRequest, bundle: Bundle, *, budget: Budget) -> CheckResult:
        """Independently re-verifies ``bundle`` against ``request`` without compiling."""
        ...
```

### Example 5: Module Docstring

**Bad** — internal boundary slogan with no caller-facing abstraction summary:
```python
"""Public questions and operation ownership. Admission and search stay private here."""
```

**Good** — states what the module abstracts, what callers get, and where the boundary stops:
```python
"""Public verification interfaces, outcomes, and operation lifecycle types.

Defines the two top-level runtime protocols: ``Engine`` (owns exclusive run
slots, shared budgets, and cleanup) and ``Verifier`` (answers claim assessment
and named-derivation queries inside an active ``engine.operation()`` block).

This package orchestrates ``planning``, ``checking``, and ``evaluation``. It
returns typed ``InvalidRequest`` and ``LimitExceeded`` values instead of
leaking internal exceptions, and keeps scheduling and locking private.
"""
```

### Example 6: Avoiding Noisy Boilerplate

Do not pad well-typed signatures with redundant `Args:` or `Returns:` lines:

**Bad:**
```python
def charge(self, work: int) -> None:
    """Debits work units from this budget.

    Args:
        work: The work to charge.

    Returns:
        None.
    """
```

**Good** — keep only the non-obvious behavior (`Raises:`):
```python
def charge(self, work: int) -> None:
    """Debits work units from this budget and all enclosing scopes.

    Raises:
        BudgetExceeded: If the charge exceeds remaining work or the run stopped.
    """
```
