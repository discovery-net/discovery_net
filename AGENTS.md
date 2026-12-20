# Before opening or updating a pull request

Follow [the contributor checks](CONTRIBUTING.md#5-pull-request-expectations) and [the design and modularity guardrails](CONTRIBUTING.md#design-and-modularity-guardrails-non-lintable-smells) from the repository root.

1. Confirm the target branch and run `make lint` (or `python -m tools.lint <path>` for a targeted package audit). For a stacked PR or stale fork, use `make lint LINT_BASE=<target-ref-or-sha>`.
2. Fix all blocking findings (`DN002`, `DN003`, `DN008`–`DN015`, Ruff/format) in the changed files. Review advisory warnings about function length (`DN001`), class size (`DN016`), module size (`DN017`), nesting (`PLR1702`), and argument count (`PLR0913`). Prefer static typing + structural `match` over inline `type()`/`isinstance()` checks, small cohesive modules over god objects, and specific exception handlers. Explain any retained warnings in the PR.
3. Run `mypy src tests tools`, the fast unit suite in the contributor guide and relevant focused tests (plus `mypy --strict benchmarks/<file>.py` and `--assert-thresholds` when adding or editing benchmarks).
4. Report the exact commands and outcomes, including skipped checks and their reasons. Keep unrelated edits out of the PR.
