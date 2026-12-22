# Contributing and Triaging Issues

This guide defines how humans and coding agents file, triage, prioritize, and close issues and pull requests in `discovery-net/discovery_net`.

## 1. Before You Open an Issue

1. **Keep vulnerabilities private.** Do **not** open a public GitHub issue for suspected security vulnerabilities, sandbox escapes, consensus exploits, or sensitive reproductions—a public `security` label does not make an issue private. Contact a maintainer privately until GitHub Private Vulnerability Reporting and `SECURITY.md` are enabled on this repository.
2. **Check for duplicates.** Search open and closed issues, active PRs, and `docs/rfcs/`. If an existing issue shares the same acceptance check, add your reproduction or evidence there instead of opening a duplicate.
3. **Describe one observable outcome.** Use a short title with a verb and subsystem (e.g., *"Prevent Inspector feed paging from skipping entries after a burst"*). Split work into separate issues when it has distinct owners, compatibility decisions, or acceptance checks.
4. **Use an RFC for protocol design changes.** Competing designs or changes to what signed ledger data means belong in `docs/rfcs/` before implementation PRs land.
5. **Close with evidence.** When closing an issue, link the PR/commit, state the tested revision and checks run, and note any remaining limits or temporary workarounds.

---

## 2. Priority Rubric (`priority:P0`–`priority:P3`)

A priority tells maintainers **when to act**. Reporters may suggest one, and a maintainer assigns **exactly one** after triage. Keep **evidence confidence** and **fix size** separate from priority. Do not force a priority label onto exploratory `rfc` or `question` issues until the team commits to implementing them.

| Label | Decision Rule | Required Response |
|---|---|---|
| `priority:P0` | **Critical:** Active or credibly imminent severe harm on a supported deployment with no safe workaround (e.g., consensus divergence / `app_hash` split, irreversible loss of signed history, live Lean soundness or sandbox bypass, trivial remote node halt). | Interrupt affected work. Contain or hotfix and verify recovery before resuming. |
| `priority:P1` | **Release Blocker:** Severe correctness, soundness, security, compatibility, or scaling failure that can be isolated or held before shipping (e.g., `ProcessProposal` accepting invalid blocks, $O(N)$ full-DB re-decode per commit, broken pre-release migration). | Assign an owner now. Fix or disable the path before the next `v0.x.0` release. |
| `priority:P2` | **Planned:** Recoverable bug with a reasonable workaround, important structural refactor, or scheduled roadmap feature. | Schedule after `P0`/`P1`; does not block a release. |
| `priority:P3` | **Backlog:** Polish, minor UI/doc/test/packaging hygiene with little immediate operational impact. | Batch opportunistically; good candidates for `good first issue`. |

### Calibration Examples

- **Reader rejects supported signed history:** If caught before a planned upgrade, hold the upgrade at `priority:P1`. If a required upgrade leaves a live chain unable to recover or roll back, escalate to `priority:P0`.
- **Off-consensus mislabeling affecting trust:** An indexer or UI presents an unverified or informal relation as kernel-verified. Hold release or disable the display path at `priority:P1`.
- **Schema or grammar simplification:** A design proposal without a demonstrated failure or imminent compatibility commitment is an `rfc` (or `priority:P2` once accepted). File any independently reproduced correctness bug separately.

Revisit priority whenever exposure, workarounds, or reproduced evidence change, and note why in a comment.

---

## 3. Labels

Use **3 orthogonal axes**, aiming for **2–3 labels per issue**. Avoid creating duplicate label sets (such as bare `P0` alongside `priority:P0` or overlapping pillar/area tags).

| Axis | Labels | Rule |
|---|---|---|
| **Kind** | `bug`, `enhancement`, `refactor`, `rfc`, `documentation`, `question` | Choose **one**. |
| **Area** | `area:protocol` *(wire, schemas, grammar)*, `area:consensus` *(node, ABCI, storage, governance)*, `area:verification` *(Lean 4, Mathlib, sandbox)*, `area:graph` *(indexing, truth propagation, queries, GraphQL, CLI)*, `area:inspector` *(UI, HTTP server, demo)*, `area:packaging` *(PyPI, CI, localnet, releases)* | Choose **one** primary area when routing helps. |
| **Priority** | `priority:P0`, `priority:P1`, `priority:P2`, `priority:P3` | Choose **one** on triaged bugs and committed work. |
| **Modifiers** *(sparse)* | `security`, `breaking-change`, `good first issue`, `help wanted`, `duplicate`, `invalid`, `wontfix` | Apply only when true. |

**Untriaged filter:** Any open bug or committed work item without a `priority:*` label needs triage (no separate `triage` label required):

```text
is:open -label:priority:P0 -label:priority:P1 -label:priority:P2 -label:priority:P3 -label:rfc -label:question
```

**Milestones:** Keep at most **one** active GitHub Milestone (e.g., `v0.3.0`) containing `priority:P0` and `priority:P1` release-blockers only. Leave everything else unmilestoned.

---

## 4. Required Body Fields (Humans & Coding Agents)

Every bug report or technical proposal must state two fields in the issue body (provided as dropdowns in `.github/ISSUE_TEMPLATE/`):

- **Evidence:** `reproduced` | `inspected` | `hypothesis` — state the exact commit SHA and observation the evidence supports. Never report a `hypothesis` as a confirmed failure.
- **Boundary:** `consensus` | `off-consensus` | `cross-boundary` | `unknown` — state whether identical inputs could affect transaction acceptance, canonical signed bytes, replay, or `app_hash`. (`unknown` is fine if the reporter cannot determine it.)
- **Acceptance check:** One concrete test or observable condition that proves the issue is resolved.

---

## 5. Pull Request Expectations

Before opening or updating a PR, humans and agents should follow these steps.

- Link the motivating issue or RFC (if one exists) and summarize the behavior change.
- Install the development dependencies with `python -m pip install -e '.[dev]'` and run the following checks from the repository root.
  ```bash
  make lint
  mypy src tests tools
  pytest -q --ignore=tests/integration --ignore=tests/docker \
    -k "not test_cli_verify and not test_mathlib"
  ```
- Run the relevant focused tests for any affected Lean, integration or Docker paths. Report the commands, results, remaining warnings and any skipped suites.
- Call out any `breaking-change` wire, enum, CLI, or operator-upgrade impact and update `CHANGELOG.md` under `[Unreleased]`.

### Python lint policy

`make lint` checks changed Python files (including stubs, staged edits, unstaged edits, and non-ignored new files) against the branch base, enforcing all rules on new files while ratcheting only newly introduced, touched, or worsened findings on existing files. It skips deleted files, symlinks, and generated CometBFT bindings. Use `make lint-all` or pass explicit paths to audit whole files including pre-existing legacy debt.

Use a current target ref. Without an override the runner looks for `upstream/main`, `origin/main`, then `main` locally. For stacked PRs or forks, run `make lint LINT_BASE=<target-ref-or-sha>`. You can also audit specific files or packages directly with `python -m tools.lint src/discovery_net/verification`. CI compares against the PR base or the previous main commit. Type checks and the fast unit suite stay project-wide.

| Standard | Enforcement on changed files |
|---|---|
| Unused arguments | Ruff ARG001–ARG005 block unused function, method, class method, static method and lambda parameters. Remove them or mark intentionally unused parameters with a leading underscore when the calling convention allows it. Use `pytest.mark.usefixtures` for setup-only fixtures. |
| Unused definitions | Vulture warns at 60% confidence and above. DN004 labels unread dataclass fields, DN005 unreferenced private functions and methods, DN006 unused enum members and DN007 unread annotated settings. DN007 takes precedence for classes ending in `Config`, `Configuration`, `Settings`, `Options` or `Policy`. |
| Layer boundaries | DN008 blocks direct imports that violate [the layer rules](tools/import_policy.py). It checks absolute and relative imports, including imports inside functions, across both legacy layers and `verification`'s internal DAG and stdlib-only isolation. |
| Cross-package private imports | DN018 blocks importing `_`-prefixed modules or symbols from a different subpackage under `discovery_net` (*Inappropriate Intimacy*; dunders excluded, `# lint-reason:` opt-out). Export a small public helper or keep the code in the owning package. |
| Numeric state codes | DN009 blocks integer literals used as defaults in `state.get(key, 0)`, as values in `state[key] = 1`, or in equality checks such as `current == 2` after a direct lookup. Prefer `VisitState.UNSEEN`, `VisitState.VISITING` and `VisitState.DONE` or named constants. |
| Exact `type()` checks | DN010 blocks `type(x) is / is not / == / != / in / not in` outside `tests/`. Rely on `mypy --strict` for internal typed contracts, structural `match` + `assert_never` for union dispatch, and `isinstance(n, bool)` for Python's `bool`-is-an-`int` value guard. |
| Redundant `isinstance()` | DN011 blocks `isinstance()` checks on parameters, fields, annotated locals, or homogeneous loop variables already guaranteed by static typing. Reserve runtime checks for union narrowing, `bool` guards on `int`, or untrusted external I/O boundaries (`# lint-reason:`). |
| Parameter type erasure | DN012 blocks bare `: object` / `: Any` parameters outside dunders, `*args`/`**kwargs`, and DN002 config names unless justified at an untrusted deserialization boundary with `# lint-reason:`. |
| Multi-branch type dispatch | DN013 blocks 3+ branch `isinstance()` `if`/`elif` or consecutive-`if` chains on the same target(s); use structural `match` with field destructuring and `assert_never`. |
| Defensive slot-probing | DN014 blocks 2-argument `getattr(obj, name)` and `except AttributeError` guards on typed objects (do not defend internal calls against `object.__new__`). Three-argument `getattr(module, "FLAG", default)` remains allowed. |
| Nested `match` statements | DN015 blocks nested `match` statements in the same function scope. Flatten into a tuple `match a, b:` or extract a focused helper. |
| Function length | DN001 warns above 40 lines from `def` through the last statement, including the signature. |
| Class size & cohesion | DN016 warns on non-test, non-benchmark classes exceeding 15 total methods (including private `_` methods), 12 attributes/`__slots__`, or 250 lines. Prefer Extract Class or Unit of Work (or justify with `# lint-reason:`). |
| Module size | DN017 warns on non-test, non-benchmark `.py` modules exceeding 500 lines or 20 top-level functions. Prefer Split Phase or Extract Module (or justify with `# lint-reason:`). |
| Wide tuple returns | DN019 warns on non-test, non-generated `src/` functions returning fixed-length `tuple[...]` annotations with 3 or more elements (regardless of element types; skips 2-tuples and variable-length `tuple[T, ...]`). Prefer a frozen `@dataclass(slots=True)` or `NamedTuple` (or justify with `# lint-reason:`). |
| Control flow | PLR1702 warns above two nested blocks. Prefer a guard clause or a focused helper. |
| Complexity and branches | C901 blocks complexity above 10. PLR0912 blocks more than 12 branches per function. |
| Exception handling | DN003 requires a `# lint-reason: <why recovery is safe>` comment on or immediately above a broad catch or suppression. Prefer specific exceptions. Handlers ending in a raise are exempt. |
| Public documentation | D100, D104 and D419 require nonempty public module and package docstrings. Describe the module's responsibility. |
| Early returns | RET505–RET508 reject unnecessary `else` branches after a return, raise, continue or break. |
| Configuration | DN002 requires a specific type for parameters named or ending in `config`, `cfg`, `settings` or `options` as a separate word. PLR0913 flags more than five parameters for review. Group related settings into a typed object such as a dataclass. |

Vulture scans the selected files together. It recognizes registered pytest fixtures, Pydantic validators and serializers, and Strawberry fields by their decorator names. It can miss callers in unchanged files, dynamic lookups and public SDK usage. It can also mistake a different use of the same name for a reference. Check callers before deleting anything. The custom labels reuse Vulture's findings, so a field gets one warning. A tool or parse failure blocks lint. Dead-code findings are advisory.

DN008 keeps application code (`entrypoints`, `inspector`, `research`, `graphql`, `setup`) out of the graph model, wire format, ledger and node. The graph model, wire and ledger cannot import the node. The graph model cannot import wire. Legacy layers (`knowledge_graph`, `wire`, `ledger`, `node`) also cannot import `verification`. Inside `verification`, DN008 enforces stdlib-only isolation and the internal subpackage DAG (`models`/`budget` as pure leaves; `_lean_syntax` depending only on `models`/`budget`; `planning`/`checking`/`evaluation` independent of one another; `checking.backends` depending only on `models`/`budget`; `storage` and `lean` depending only on `models`/`budget`/`checking.backends`, with `lean` and `planning` sharing `_lean_syntax`; and `runtime` orchestrating internal subpackages without circular top-level imports). Keep import-boundary and `python -I -S` isolation tests for indirect or dynamic imports.

DN009 checks maps named `state` or `states`, including attributes and names ending in `_state` or `_states`. It follows a direct lookup assigned to a local name in the same scope. It does not trace values through other functions. Numeric keys, booleans and ordinary counters remain valid.

DN010–DN015 enforce static typing (`mypy --strict`) and structural `match` inside typed Python modules while keeping runtime validation at genuine untrusted external I/O boundaries (JSON, disk, wire) and domain/value invariants (`ValueError` for range, uniqueness, or `isinstance(n, bool)` on `int`). DN018 blocks cross-package private imports; DN016, DN017, and DN019 are advisory design-review prompts (matching DN001) that catch private-method god classes, oversized files, and wide positional tuple returns missed by Ruff's built-in rules.

Review warnings and explain any that remain. Lint cannot decide which settings belong together or whether an exception rationale is sound. `make lint-all` applies the same policy to the whole checkout, including legacy debt. Direct Ruff commands alone skip the repository-specific checks. Scheduled, manual and release jobs retain the existing full-repository Ruff and formatting checks.

### Design and modularity guardrails (non-lintable smells)

Static linters catch syntax-level bloat, but cannot reliably detect higher-level design smells. Reviewers and coding agents should check these explicitly during design and PR review:

- **Avoid God Method Objects & Parallel Collections:** Do not accumulate 15+ methods or manually synced `foo_list: list[T]` + `foo_seen: set[T]` / `active_path` + `active_index` field pairs on one mutable orchestrator class. Use Python's insertion-ordered `dict[T, None]` for ordered sets, or extract cohesive units (`Extract Class`, `Unit of Work` for transactional staging/rollback).
- **Use `Protocol` DI only at real variation seams — use immutable data pipelines internally:** Introduce `Protocol`-based dependency injection at external I/O, OS/platform, or benchmarked-strategy boundaries (e.g. `ArtifactChecker`, `CheckStore`, `_EvictionPolicy`, `_SizeEstimator`, OS sandbox runner, or a pluggable candidate scheduler). Between pure internal stages (e.g. snapshot → slice → solver), decouple via immutable dataclasses and focused private modules rather than speculative internal `Protocol` factories.
- **Simple v1 + benchmark-driven swap:** Ship the simplest readable algorithm and data structure behind a swappable private seam first. Only pay the complexity cost of specialized structures (persistent tries, multi-layer memos, lock sharding) when a reproducible benchmark gate (`benchmarks/*_bench.py`) empirically demands it.
- **Eliminate avoidable `| None` via discriminated unions:** Keep `| None` only for genuine domain absence (such as a cache miss on `CheckStore.pin`). Prefer flat discriminated unions (`CheckedBundle | Rejected | Incomplete`) over nullable companion fields (`bundle: Bundle | None`) that admit illegal states.
- **Separate abstraction levels & apply Rule of Three:** Keep low-level byte/encoding/metering helpers separate from high-level session or orchestration logic once a file approaches ~400–500 lines (`DN017`). Inline small cross-cutting helpers for 1–2 callers; extract one shared private helper before copying a 4th time.
- **Store computed facts only (no mirrored fields or duplicated micro-guards):** Never copy raw fields onto an internal or cached record when callers already hold the source object — read from the source or delegate via `@property`, and share one source of truth for validation predicates and bit/shift constants.
  - *Avoid:* `IntrinsicOk(toolchain=art.toolchain, dependencies=art.dependencies, ...)` or pasting the same 6-line UTF-8 surrogate check in three places.
  - *Prefer:* keep only computed outputs (`compilation_order`, `all_edges`, ...) on `IntrinsicOk`, read `artifact.toolchain` directly (or `@property def toolchain` on `CommittedNode`), and share one `is_valid_utf8()` helper.
- **Use Python stdlib and canonical libraries before hand-rolling:** Check Python's stdlib first (and trustworthy existing repo dependencies outside stdlib-isolated packages) before writing standard algorithms or utilities. Hand-roll only when a concrete domain invariant rules out the canonical implementation.
  - *Use stdlib:* `graphlib.TopologicalSorter` (+ `heapq` for deterministic tie-breaking) instead of a multi-function custom Kahn loop; `unicodedata.normalize` + `str.casefold()` instead of custom Unicode folding.
  - *Justified custom:* canonical `.lean` path checks (`PurePosixPath` silently strips `.` and `//`), Lean identifier regex (`str.isidentifier()` rejects `'`), or a persistent radix trie required for `shared_bitmap` pruning and cooperative `Budget.charge()`.
- **Earn every helper (no trivial wrappers or lint-driven trampoline splits):** Inline 1–3 line single-caller wrappers. When `PLR1702` nesting or `C901` complexity triggers, simplify control flow (guard clauses, stdlib primitives) instead of mechanically slicing one tight loop into multi-argument trampoline helpers.
  - *Avoid:* `def _valid_refs(refs): return all(valid_ref(r) for r in refs)` (1 caller), or splitting one loop into `_add_edges(a, b, c, d, e)` + `_release(b, c, f)` + `_drain(...)` solely to appease `PLR1702`.
  - *Prefer:* inline `all(valid_ref(r) for r in refs)` and flatten the algorithm with guard clauses or a stdlib primitive (`TopologicalSorter`).
- **Keep external-execution packages split by concern from day one:** Any backend touching filesystems, binary artifacts, or OS subprocesses (such as `verification.lean`) must separate (1) pure binary/format validation (zero subprocesses, directly fuzzable), (2) workspace staging, (3) a platform-specific OS confinement runner behind a private DI `Protocol`, and (4) a thin public adapter composing them.
- **Primitive Obsession (Fowler):** Do not erase distinct `NewType`s into `str` collections or pack 3+ unnamed values into a positional tuple (`DN019` warns on 3+ tuple returns; review still catches internal string/tuple erasure).
  - *Avoid:* `seen_planned: set[tuple[str, str]]` mixing `Ref` and `LogicalId` via `str(...)`, or returning `tuple[int, int, int, int]`.
  - *Prefer:* separate typed sets (`seen_ref_pairs: set[tuple[Ref, Ref]]`, `seen_logical_pairs: set[tuple[LogicalId, LogicalId]]`) and a frozen `@dataclass(slots=True)` such as `SeedDelta`.
- **Temporal Coupling (implicit call-order dependency):** Do not let a safety invariant depend on lazily cached state populated only when another method ran first.
  - *Avoid:* checking `if self._scan is not None and self._scan.chain_ids != {chain_id}:` inside `submit()`, which silently skips validation if a caller omits `resolve_existing()`.
  - *Prefer:* load or derive the required state unconditionally (`scan = self._load_scan()`) before enforcing the invariant.
- **Exception Boundary Leakage / Overly Broad Catch:** Do not widen a top-level entrypoint's `except` tuple with generic exceptions such as `RuntimeError` to handle one subcommand's failure mode.
  - *Avoid:* catching `RuntimeError` in top-level `main()`, which masks unexpected programmer bugs across unrelated subcommands.
  - *Prefer:* catch the known callee `RuntimeError` at its call site (e.g., inside `_seed()`) and translate it to a specific domain error (`SubmissionError`) or handle it locally.
- **Parse, Don't Validate (Alexis King):** Do not thread untyped `argparse.Namespace` through command handlers or duplicate output-model assembly across branches.
  - *Avoid:* reading `arguments.<field>` throughout a handler and repeating the same 9-field `_SeedOutput(...)` constructor in `--dry-run` and apply branches.
  - *Prefer:* parse once into a frozen typed options dataclass (e.g., `VerificationCliOptions`, `_SeedCliOptions`) and share one output helper (`_write_seed_output(...)`).
