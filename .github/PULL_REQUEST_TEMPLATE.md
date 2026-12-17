## Summary

<!-- Link related issue(s) or RFC (e.g., Closes #123) and summarize what changed and why. -->

## Boundary & Compatibility

- **Boundary:** `consensus` | `off-consensus` | `cross-boundary`
- **Breaking changes / rollout notes:** <!-- Note any wire, enum, CLI, or operator upgrade steps, or write "None." -->

## Verification

<!-- List the exact checks run and note any skipped suites (e.g., Docker/CometBFT integration tests). -->
- [ ] `make lint` against the PR base, with any retained warnings explained
- [ ] `mypy src tests tools`
- [ ] Fast unit suite and tests relevant to the change (list commands and skips)
