## Summary

<!-- Link related issue(s) or RFC (e.g., Closes #123) and summarize what changed and why. -->

## Boundary & Compatibility

- **Boundary:** `consensus` | `off-consensus` | `cross-boundary`
- **Breaking changes / rollout notes:** <!-- Note any wire, enum, CLI, or operator upgrade steps, or write "None." -->

## Verification

<!-- List the exact checks run and note any skipped suites (e.g., Docker/CometBFT integration tests). -->
- [ ] `ruff check .`
- [ ] `ruff format --check .`
- [ ] `mypy src tests`
- [ ] `pytest`
