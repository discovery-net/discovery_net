# Before opening or updating a pull request

Follow [the contributor checks](CONTRIBUTING.md#5-pull-request-expectations) from the repository root.

1. Confirm the target branch and run `make lint`. For a stacked PR or stale fork, use `make lint LINT_BASE=<target-ref-or-sha>`.
2. Fix blocking findings in the changed files. Review warnings about function length, nesting and related settings. Prefer guard clauses, typed configuration objects and specific exception handlers. Explain retained warnings in the PR.
3. Run `mypy src tests tools`, the fast unit suite in the contributor guide and relevant focused tests.
4. Report the exact commands and outcomes, including skipped checks and their reasons. Keep unrelated edits out of the PR.
