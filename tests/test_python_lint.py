"""Regression tests for lint scope, policy thresholds and diagnostics."""

import ast
import shutil
import subprocess
from pathlib import Path

import pytest

from tools.dead_code import check_unused
from tools.import_policy import forbidden_imports
from tools.lint import _selected_files, lint, python_files
from tools.python_policy import check_source, diagnostics


def _git(*args: str) -> None:
    subprocess.run(["git", "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


@pytest.fixture
def checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Use a disposable repository with the same Ruff configuration as CI."""
    shutil.copyfile(Path(__file__).parents[1] / "pyproject.toml", tmp_path / "pyproject.toml")
    monkeypatch.chdir(tmp_path)
    _git("init", "-b", "main")
    _git("config", "user.name", "Lint tests")
    _git("config", "user.email", "lint@example.invalid")
    for name in ("untouched.py", "old.py", "remove.py", "edited.py", "staged.py"):
        Path(name).write_text("# Original\n")
    _git("add", ".")
    _git("commit", "-m", "Initial files")
    return tmp_path


@pytest.mark.usefixtures("checkout")
def test_python_files_uses_branch_point_and_working_tree() -> None:
    _git("branch", "topic")
    Path("upstream.py").touch()
    _git("add", ".")
    _git("commit", "-m", "Other work on main")
    _git("switch", "topic")
    _git("mv", "old.py", "renamed file.py")
    _git("rm", "remove.py")
    _git("commit", "-m", "Rename and delete")
    Path("staged.py").write_text("x = 1\n")
    _git("add", "staged.py")
    Path("edited.py").write_text("y = 2\n")
    Path("new.pyi").touch()
    Path("notes.md").touch()
    Path(".gitignore").write_text("ignored.py\n")
    Path("ignored.py").touch()
    generated = Path("src/discovery_net/_cometbft")
    generated.mkdir(parents=True)
    (generated / "api.py").touch()
    assert python_files("main") == [
        Path("edited.py"),
        Path("new.pyi"),
        Path("renamed file.py"),
        Path("staged.py"),
    ]
    assert Path("untouched.py") in python_files(None)


@pytest.mark.usefixtures("checkout")
def test_empty_diff_never_invokes_ruff_on_the_whole_tree() -> None:
    assert python_files("main") == []
    assert lint([]) == 0


@pytest.mark.usefixtures("checkout")
def test_invalid_revision_fails_instead_of_skipping_lint() -> None:
    with pytest.raises(subprocess.CalledProcessError):
        python_files("unknown-revision")


@pytest.mark.parametrize(
    ("source", "rule"),
    [
        ("x = 1\n", "D100"),
        ("def f(x): return 1", "ARG001"),
        ("class C:\n    def f(self, x): return 1", "ARG002"),
        ("class C:\n    @classmethod\n    def f(cls, x): return 1", "ARG003"),
        ("class C:\n    @staticmethod\n    def f(x): return 1", "ARG004"),
        ("f = lambda x: 1", "ARG005"),
        (
            '"""Example."""\n\n\ndef f(a):\n'
            "    if a:\n        return 1\n    else:\n        return 0\n",
            "RET505",
        ),
        ('"""Example."""\n\ndef f(x):\n' + "    if x:\n        return x\n" * 10, "C901"),
        ('"""Example."""\n\ndef f(x):\n' + "    if x:\n        return x\n" * 13, "PLR0912"),
    ],
)
@pytest.mark.usefixtures("checkout")
def test_required_ruff_rules(capfd: pytest.CaptureFixture[str], source: str, rule: str) -> None:
    path = Path("example.py")
    path.write_text(source)
    assert lint([path]) == 1
    assert rule in capfd.readouterr().out


@pytest.mark.usefixtures("checkout")
def test_advice_does_not_block_valid_code(capfd: pytest.CaptureFixture[str]) -> None:
    path = Path("example.py")
    path.write_text(
        '"""Example."""\n\n\ndef compute(a, b, c, d, e, f):\n'
        "    for item in a:\n        for value in item:\n            if value:\n"
        "                print(value, b, c, d, e, f)\n"
    )
    assert lint([path]) == 0
    output = capfd.readouterr().out
    assert "warning PLR1702" in output
    assert "warning PLR0913" in output


def test_function_length_includes_signature_and_handles_async(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = "async def f():\n" + "    pass\n" * 39
    assert not list(diagnostics(source))
    path = tmp_path / "example.py"
    path.write_text(source + "    pass\n")
    assert check_source(path) == 0
    assert "warning DN001" in capsys.readouterr().out


@pytest.mark.parametrize(
    "parameter",
    ["cfg", "config: Any", "db_settings: dict[str, int]", 'options: "Mapping[str, object]"'],
)
def test_untyped_configuration(parameter: str) -> None:
    result = list(diagnostics(f"def f(*, {parameter}): pass"))
    assert "DN002" in result[0][1]


@pytest.mark.parametrize(
    "source",
    [
        "try: f()\nexcept Exception: pass",
        "try: f()\nexcept (RuntimeError, BaseException): pass",
        "with contextlib.suppress(Exception): pass",
        "from contextlib import suppress as ignore\nwith ignore(Exception): pass",
        "try: f()\nexcept Exception: pass  # lint-reason: ",
        "try: f()\nexcept Exception: pass  # lint-reason: ...",
        "try: f()\nexcept Exception:\n    if recoverable: return\n    raise",
    ],
)
def test_suppression_requires_a_reason(source: str) -> None:
    assert "DN003" in next(diagnostics(source))[1]


def test_justified_or_specific_exception_handling() -> None:
    source = """\
def run(config: WorkerConfig):
    try:
        apply(config)
    except Exception:
        cleanup()
        raise
    with suppress(FileNotFoundError):
        remove_file()
    # lint-reason: A reporting failure must not hide the job result.
    with suppress(Exception):
        report()
"""
    assert not list(diagnostics(source))


@pytest.mark.usefixtures("checkout")
def test_two_nested_blocks_are_within_the_target(capfd: pytest.CaptureFixture[str]) -> None:
    path = Path("example.py")
    path.write_text(
        '"""Example."""\n\n\ndef compute(values):\n'
        "    for value in values:\n        if value:\n            print(value)\n\n\ncompute([])\n"
    )
    assert lint([path]) == 0
    assert "warning" not in capfd.readouterr().out


@pytest.mark.usefixtures("checkout")
def test_changed_files_share_references_and_skip_other_files(
    capfd: pytest.CaptureFixture[str],
) -> None:
    Path("edited.py").write_text(
        '"""Definitions."""\n\n\ndef _helper():\n    return 1\n'
        "\n\ndef unreachable():\n    return 2\n"
    )
    Path("caller.py").write_text(
        '"""Caller."""\n\nfrom edited import _helper\n\nprint(_helper())\n'
    )
    assert lint(python_files("main")) == 0
    output = capfd.readouterr().out
    assert "warning Vulture unused function 'unreachable'" in output
    assert "_helper" not in output
    assert "untouched.py" not in output
    _git("add", "caller.py")
    _git("commit", "-m", "Existing caller")
    assert lint(python_files("main")) == 0
    output = capfd.readouterr().out
    assert "warning DN005" in output and "_helper" in output
    assert "caller.py" not in output


def test_framework_callbacks_are_registered(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "callbacks.py"
    path.write_text(
        "from pydantic import field_validator\n"
        "class Model:\n"
        '    @field_validator("name")\n'
        "    @classmethod\n"
        "    def _validate(cls, value):\n"
        "        return value.strip()\n"
    )
    assert check_unused([path]) == 0
    assert "_validate" not in capfd.readouterr().out


def test_vulture_parse_error_blocks_lint(tmp_path: Path) -> None:
    path = tmp_path / "broken.py"
    path.write_text("def broken(:\n")
    assert check_unused([path]) == 1


_MEMBER_EXAMPLES = '''"""Examples."""

import dataclasses
from enum import StrEnum


@dataclasses.dataclass(frozen=True)
class Result:
    ignored: int
    count: int = 1

    def _unused_method(self):
        return self.count


class Mode(StrEnum):
    LIVE = "live"
    LEGACY = "legacy"


@dataclasses.dataclass
class WorkerSettings:
    deadline: int = 10
    retries: int = 2


print(Result(ignored=1).count, Mode.LIVE, WorkerSettings(deadline=5).retries)
'''


@pytest.mark.usefixtures("checkout")
def test_unused_members_are_advisory_and_reads_are_respected(
    capfd: pytest.CaptureFixture[str],
) -> None:
    path = Path("field examples.py")
    path.write_text(_MEMBER_EXAMPLES)
    assert lint([path]) == 0
    output = capfd.readouterr().out
    for code, name in (
        ("DN004", "Result.ignored"),
        ("DN005", "_unused_method"),
        ("DN006", "Mode.LEGACY"),
        ("DN007", "WorkerSettings.deadline"),
    ):
        assert any(f"warning {code}" in line and name in line for line in output.splitlines())
    assert "Result.count" not in output
    assert "Mode.LIVE" not in output
    assert "WorkerSettings.retries" not in output


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("node/store/reader.py", "import discovery_net.inspector as ui"),
        ("node/store/reader.py", "from ... import entrypoints"),
        ("ledger/reader.py", "from ..node.store import queries"),
        ("knowledge_graph/models.py", "from discovery_net.wire import codec"),
        ("wire/codec.py", "def f():\n    from ..node import runtime"),
        ("knowledge_graph/models.py", "from discovery_net.verification import models"),
        ("wire/codec.py", "from ..verification import budget"),
        ("ledger/reader.py", "import discovery_net.verification.checking"),
        ("node/store/reader.py", "from discovery_net.verification import planning"),
    ],
)
def test_forbidden_imports(path: str, source: str) -> None:
    findings = list(diagnostics(source, path=Path("src/discovery_net") / path))
    assert len(findings) == 1
    assert findings[0][1].startswith("DN008")


@pytest.mark.usefixtures("checkout")
def test_layer_violation_blocks_lint(capfd: pytest.CaptureFixture[str]) -> None:
    path = Path("src/discovery_net/node/util.py")
    path.parent.mkdir(parents=True)
    path.write_text('"""Example."""\n\nfrom .. import inspector\n\nprint(inspector)\n')
    assert lint([path]) == 1
    assert "DN008" in capfd.readouterr().out


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("src/discovery_net/node/util.py", "from .. import inspector_helpers"),
        ("src/discovery_net/node/util.py", "from ..ledger.reader import LedgerIdentity"),
        ("src/discovery_net/entrypoints/cli.py", "from ..inspector import models"),
        ("tests/verification/test_example.py", "import discovery_net.inspector"),
    ],
)
def test_allowed_imports(path: str, source: str) -> None:
    assert not list(diagnostics(source, path=Path(path)))


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("verification/models.py", "from .budget import Budget"),
        ("verification/models.py", "import pydantic"),
        ("verification/budget.py", "from .models import Ref"),
        ("verification/_lean_syntax.py", "from .planning import Plan"),
        ("verification/_lean_syntax.py", "from .lean import LeanArtifactChecker"),
        ("verification/_lean_syntax.py", "import pydantic"),
        ("verification/checking/backends.py", "from . import open_session"),
        ("verification/checking/backends.py", "from ._session import CheckSession"),
        ("verification/checking/backends.py", "from ..planning import Plan"),
        ("verification/checking/_session.py", "from ..planning import Plan"),
        ("verification/checking/_session.py", "from .._lean_syntax import RESERVED_ROOTS"),
        ("verification/checking/_session.py", "from ..evaluation import assess"),
        ("verification/checking/_session.py", "from ..storage import sqlite"),
        ("verification/checking/_session.py", "from ..lean import runner"),
        ("verification/checking/_session.py", "from ..runtime import Engine"),
        (
            "verification/checking/_session.py",
            "from discovery_net.verification import Limits",
        ),
        ("verification/checking/_session.py", "import discovery_net.node"),
        ("verification/checking/_session.py", "import cryptography"),
        ("verification/planning/_plan.py", "from ..checking import open_session"),
        ("verification/planning/_plan.py", "from ..lean import LeanArtifactChecker"),
        ("verification/evaluation/_solver.py", "from ..planning import Plan"),
        ("verification/evaluation/_solver.py", "from .._lean_syntax import RESERVED_ROOTS"),
        ("verification/storage/sqlite.py", "from ..checking import open_session"),
        ("verification/storage/sqlite.py", "from ..checking._session import CheckSession"),
        ("verification/storage/sqlite.py", "from ..lean import runner"),
        ("verification/storage/sqlite.py", "from .._lean_syntax import RESERVED_ROOTS"),
        ("verification/lean/runner.py", "from ..checking import open_session"),
        ("verification/lean/runner.py", "from ..planning import Plan"),
        ("verification/lean/runner.py", "from ..storage import sqlite"),
        ("verification/runtime/engine.py", "import discovery_net.verification"),
        ("verification/runtime/engine.py", "from discovery_net.verification import Engine"),
        ("verification/runtime/engine.py", "from .. import Engine"),
        ("verification/__init__.py", "from .checking import open_session"),
        ("verification/__init__.py", "from .planning import Plan"),
        ("verification/__init__.py", "from .storage import sqlite"),
        ("verification/__init__.py", "from .lean import runner"),
        ("verification/undeclared/mod.py", "from ..models import Ref"),
        ("verification/undeclared.py", "from .budget import Budget"),
    ],
)
def test_verification_forbidden_imports(path: str, source: str) -> None:
    full_path = Path("src/discovery_net") / path
    findings = list(forbidden_imports(full_path, ast.parse(source)))
    assert len(findings) == 1
    assert findings[0][1].startswith("DN008")
    assert list(diagnostics(source, path=full_path)) == findings


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("verification/models.py", "from dataclasses import dataclass"),
        ("verification/budget.py", "from __future__ import annotations\nimport threading"),
        (
            "verification/_lean_syntax.py",
            "from .models import Source\nfrom .budget import Budget",
        ),
        ("verification/checking/backends.py", "from ..models import Artifact"),
        ("verification/checking/backends.py", "from ..budget import Budget"),
        ("verification/checking/_session.py", "import hashlib\nfrom ..models import Ref"),
        ("verification/checking/_session.py", "from ..budget import Budget"),
        ("verification/checking/_session.py", "from .backends import CheckStore"),
        ("verification/checking/_session.py", "from ._keys import compute_check_key"),
        (
            "verification/planning/_plan.py",
            "from ..models import Source\n"
            "from . import _imports\n"
            "from .._lean_syntax import RESERVED_ROOTS",
        ),
        ("verification/evaluation/_solver.py", "from ..budget import Budget"),
        ("verification/storage/sqlite.py", "from ..checking.backends import CheckStore"),
        ("verification/storage/sqlite.py", "from ..checking import backends"),
        ("verification/lean/runner.py", "from ..checking.backends import ArtifactChecker"),
        (
            "verification/lean/runner.py",
            "from ..models import Checked\nfrom .._lean_syntax import extract_imports",
        ),
        (
            "verification/runtime/engine.py",
            "from ..checking import open_session\n"
            "from ..planning import Plan\n"
            "from ..evaluation import assess\n"
            "from ..storage import sqlite\n"
            "from ..lean import runner\n"
            "from ..models import Artifact\n"
            "from ..budget import Budget",
        ),
        (
            "verification/__init__.py",
            "from .models import Artifact\n"
            "from .budget import Limits\n"
            "from .evaluation import AssessmentResult\n"
            "from .runtime import Engine",
        ),
        ("verification/undeclared/mod.py", "import hashlib"),
    ],
)
def test_verification_allowed_imports(path: str, source: str) -> None:
    assert not list(diagnostics(source, path=Path("src/discovery_net") / path))


def test_numeric_states_in_nested_visit_block_lint(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = """\
def order_files():
    state: dict[str, int] = {}

    def visit(path):
        current = state.get(path, 0)
        if current == 1:
            raise ValueError("cycle")
        if current == 2:
            return
        state[path] = 1
        for child in deps[path]:
            visit(child)
        state[path] = 2
"""
    path = tmp_path / "compiler.py"
    path.write_text(source)
    assert check_source(path) == 5
    lines = capsys.readouterr().out.splitlines()
    assert [line.split(":")[1] for line in lines] == ["5", "6", "8", "10", "13"]
    assert all("DN009" in line for line in lines)


def test_numeric_states_in_iteration_report_once_per_line() -> None:
    source = """\
for ref in refs:
    node_state = state.get(ref, 0)
    if node_state == 2:
        continue
    state[ref] = 1
    if state.get(parent, 0) == 1:
        raise ValueError("cycle")
    if state.get(parent, 0) == 0:
        stack.append(parent)
"""
    assert [line for line, _ in diagnostics(source)] == [2, 3, 5, 6, 8]


@pytest.mark.parametrize(
    "source",
    [
        "self.visit_states[path] = -1",
        "if 1 != state[path]: pass",
        "current: int = states.get(key, UNSEEN)\nif current == 1: pass",
        "if 0 == self.node_state.get(path): pass",
    ],
)
def test_numeric_state_variants(source: str) -> None:
    [(_, message)] = diagnostics(source)
    assert message.startswith("DN009")


def test_named_states_and_unrelated_numbers_are_allowed() -> None:
    source = """\
current = state.get(0, Visit.UNSEEN)
if current == Visit.VISITING:
    state[1] = Visit.DONE
if state[2] != DONE:
    state[2] = VISITING
state[3] = True
attempts[key] = attempts.get(key, 0) + 1
counts = [current == 1 for current in numbers]
def check(current):
    return current == 1
current = len(queue)
if current == 2:
    return_early()
"""
    assert not list(diagnostics(source))


@pytest.mark.usefixtures("checkout")
def test_numeric_state_blocks_lint_even_when_ruff_passes(capfd: pytest.CaptureFixture[str]) -> None:
    path = Path("traversal.py")
    path.write_text(
        '"""Walk."""\n\n\ndef visit(state, path):\n    state[path] = 1\n\n\nvisit({}, "root")\n'
    )
    assert lint([path]) == 1
    output = capfd.readouterr().out
    assert "All checks passed!" in output
    assert "traversal.py:5: DN009" in output


@pytest.mark.parametrize(
    "source",
    [
        "if type(budget) is not Budget:\n    raise TypeError('bad')\n",
        "if type(outcome) is Checked:\n    pass\n",
        "if type(raw) not in _ARTIFACTS:\n    raise TypeError('bad')\n",
        "if type(raw) == str:\n    pass\n",
        "if str != type(raw):\n    pass\n",
    ],
)
def test_exact_type_comparison_flagged_by_dn010(source: str) -> None:
    [(line, message)] = diagnostics(source)
    assert line == 1
    assert message.startswith("DN010")
    assert "mypy --strict" in message
    assert "match" in message
    assert "isinstance(n, bool)" in message


def test_dn010_emits_full_guidance_once_per_file() -> None:
    source = """\
def f(a: Budget, b: Budget) -> None:
    if type(a) is not Budget:
        raise TypeError("a")
    if type(b) is not Budget:
        raise TypeError("b")
"""
    findings = list(diagnostics(source))
    assert [line for line, _ in findings] == [2, 4]
    assert "\n" in findings[0][1]
    assert "\n" not in findings[1][1]
    assert findings[1][1].startswith("DN010 ")


def test_redundant_isinstance_checks_flagged_by_dn011() -> None:
    source = """\
class Limits:
    work: int

    def __post_init__(self) -> None:
        if not isinstance(self.work, int):
            raise TypeError("work")


def run(
    budget: Budget,
    observations: Mapping[Ref, Observation],
    items: tuple[Source, ...],
) -> None:
    if not isinstance(budget, Budget):
        raise TypeError("budget")
    if not isinstance(observations, Mapping):
        raise TypeError("observations")
    for src in items:
        if not isinstance(src, Source):
            raise TypeError("src")
    for ref, obs in observations.items():
        if not isinstance(obs, Observation):
            raise TypeError("obs")
"""
    findings = list(diagnostics(source))
    assert [line for line, _ in findings] == [5, 14, 16, 19, 22]
    assert all(msg.startswith("DN011") for _, msg in findings)


def test_legitimate_isinstance_narrowing_and_bool_guard_allowed() -> None:
    source = """\
def handle(
    artifact: Artifact,
    value: int | str,
    maybe: Source | None,
    count: int,
) -> None:
    if isinstance(artifact, Proof | Refutation):
        pass
    if isinstance(value, int):
        pass
    if isinstance(maybe, Source):
        pass
    if isinstance(count, bool) or count <= 0:
        raise ValueError("count")
    x = something_untyped()
    if isinstance(x, str):
        pass
"""
    assert not list(diagnostics(source))


def test_bare_object_and_any_parameter_erasure_flagged_by_dn012() -> None:
    source = """\
def parse(
    request: object,
    extra: Any,
) -> None:
    pass
"""
    findings = list(diagnostics(source))
    assert [line for line, _ in findings] == [2, 3]
    assert findings[0][1].startswith("DN012 (parameter 'request')")
    assert "lint-reason:" in findings[0][1]
    assert findings[1][1].startswith("DN012 (parameter 'extra')")


def test_dn012_allows_dunders_variadic_args_and_lint_reason() -> None:
    source = """\
class Box:
    def __eq__(self, other: object) -> bool:
        return False

    def __exit__(self, *_exc: object) -> None:
        pass


def forward(*args: object, **kwargs: object) -> None:
    pass


# lint-reason: decodes untrusted JSON payload at wire boundary
def decode_payload(raw: object) -> dict[str, str]:
    return {}
"""
    assert not list(diagnostics(source))


def test_isinstance_dispatch_chains_flagged_by_dn013() -> None:
    source = """\
def handle_elif(x: Outcome) -> int:
    if isinstance(x, Checked):
        return 1
    elif isinstance(x, Rejected):
        return 2
    elif isinstance(x, Blocked):
        return 3
    elif isinstance(x, Incomplete):
        return 4
    return 0


def handle_consecutive(a: Node, b: Node) -> int:
    if isinstance(a, Leaf) and isinstance(b, Leaf):
        return 1
    if isinstance(a, Leaf):
        return 2
    if isinstance(b, Leaf):
        return 3
    return 4
"""
    findings = list(diagnostics(source))
    assert [line for line, _ in findings] == [2, 14]
    assert all(msg.startswith("DN013") for _, msg in findings)
    assert "match" in findings[0][1]


def test_slot_probing_flagged_by_dn014_while_three_arg_getattr_allowed() -> None:
    source = """\
def read_slot(req: Request, name: str) -> str:
    return getattr(req, name)


def probe(src: Source) -> bytes:
    try:
        return src.content
    except AttributeError as err:
        raise ValueError("malformed") from err


def platform_flag() -> int:
    return getattr(os, "O_NOFOLLOW", 0)
"""
    findings = list(diagnostics(source))
    assert [line for line, _ in findings] == [2, 8]
    assert all(msg.startswith("DN014") for _, msg in findings)
    assert "object.__new__" in findings[0][1]


def test_typing_policy_respects_lint_reason_and_skips_tests() -> None:
    source = """\
def f(raw: object, budget: Budget) -> None:  # lint-reason: untrusted boundary
    if type(budget) is not Budget:  # lint-reason: explicit check
        raise TypeError("budget")
    if not isinstance(budget, Budget):  # lint-reason: explicit check
        raise TypeError("budget")
    getattr(raw, "field")  # lint-reason: dynamic reflection
"""
    assert not list(diagnostics(source))

    uncommented = """\
def test_helper(raw: object, budget: Budget) -> None:
    assert type(budget) is Budget
    getattr(raw, "field")
"""
    assert not list(diagnostics(uncommented, path=Path("tests/test_sample.py")))


@pytest.mark.usefixtures("checkout")
def test_typing_policy_blocks_lint(capfd: pytest.CaptureFixture[str]) -> None:
    path = Path("src/sample.py")
    path.parent.mkdir(parents=True)
    path.write_text(
        '"""Sample."""\n\n\ndef check(budget: int) -> None:\n'
        '    if type(budget) is not int:\n        raise TypeError("budget")\n'
    )
    assert lint([path]) == 1
    output = capfd.readouterr().out
    assert "src/sample.py:5: DN010" in output


@pytest.mark.usefixtures("checkout")
def test_selected_files_expands_directories_and_skips_generated() -> None:
    pkg = Path("src/pkg")
    pkg.mkdir(parents=True)
    (pkg / "a.py").write_text('"""A."""\n')
    (pkg / "b.pyi").write_text('"""B."""\n')
    (pkg / "notes.txt").write_text("ignored\n")
    gen = Path("src/discovery_net/_cometbft")
    gen.mkdir(parents=True)
    (gen / "gen.py").write_text("# generated\n")
    assert _selected_files(["src"]) == [Path("src/pkg/a.py"), Path("src/pkg/b.pyi")]
    with pytest.raises(SystemExit, match="Path not found"):
        _selected_files(["does/not/exist"])


def test_nested_match_flagged_by_dn015() -> None:
    nested = """\
def merge(a: Node, b: Node) -> int:
    match a:
        case Leaf():
            match b:
                case Leaf():
                    return 1
                case Branch():
                    return 2
        case Branch():
            return 3
"""
    [(line, message)] = diagnostics(nested)
    assert line == 4
    assert message.startswith("DN015")
    assert "match a, b:" in message


def test_flat_tuple_and_inner_helper_match_allowed() -> None:
    allowed = """\
def merge_flat(a: Node, b: Node) -> int:
    match a, b:
        case Leaf(), Leaf():
            return 1
        case _:
            return 2


def merge_with_inner_helper(a: Node, b: Node) -> int:
    match a:
        case Leaf():
            def inner(x: Node) -> int:
                match x:
                    case Leaf():
                        return 1
                    case _:
                        return 2
            return inner(b)
        case _:
            return 3
"""
    assert not list(diagnostics(allowed))


def test_dn016_warns_on_god_class_private_methods_and_slots() -> None:
    many_private_methods = "class Blob:\n" + "".join(
        f"    def _step_{i}(self) -> None: pass\n" for i in range(16)
    )
    [(line, msg)] = diagnostics(many_private_methods)
    assert line == 1
    assert msg.startswith("warning DN016 Blob has 16 methods")

    many_slots = (
        "class TooManySlots:\n    __slots__ = (" + ", ".join(f"'f{i}'" for i in range(13)) + ")\n"
    )
    [(line2, msg2)] = diagnostics(many_slots)
    assert line2 == 1
    assert msg2.startswith("warning DN016 TooManySlots has 0 methods, 13 attributes")

    many_init_attrs = "class TooManyInitAttrs:\n    def __init__(self) -> None:\n" + "".join(
        f"        self.f{i} = {i}\n" for i in range(13)
    )
    [(line3, msg3)] = diagnostics(many_init_attrs)
    assert line3 == 1
    assert "13 attributes" in msg3


def test_dn016_warns_on_class_span_and_respects_lint_reason_and_skips() -> None:
    long_class = "class Tall:\n" + "    x = 1\n" * 250
    [(line, msg)] = diagnostics(long_class)
    assert line == 1
    assert msg.startswith("warning DN016 Tall")

    justified = "# lint-reason: cohesive state machine\n@dataclass\n" + long_class
    assert not list(diagnostics(justified))

    assert not list(diagnostics(long_class, path=Path("tests/test_big.py")))
    assert not list(diagnostics(long_class, path=Path("benchmarks/big_bench.py")))
    assert not list(diagnostics(long_class, path=Path("src/pkg/stub.pyi")))


def test_dn017_warns_on_oversized_module_and_respects_lint_reason_and_skips() -> None:
    many_fns = "".join(f"def _f{i}() -> int:\n    return {i}\n" for i in range(21))
    [(line, msg)] = diagnostics(many_fns)
    assert line == 1
    assert msg.startswith("warning DN017 module spans")
    assert "21 top-level functions" in msg

    long_mod = '"""Long."""\n' + "x = 1\n" * 500
    [(line2, msg2)] = diagnostics(long_mod)
    assert line2 == 1
    assert msg2.startswith("warning DN017 module spans 501 lines")

    justified = '"""Long."""\n# lint-reason: generated lookup tables\n' + "x = 1\n" * 500
    assert not list(diagnostics(justified))

    assert not list(diagnostics(many_fns, path=Path("tests/test_many.py")))
    assert not list(diagnostics(many_fns, path=Path("benchmarks/many_bench.py")))
    assert not list(diagnostics(many_fns, path=Path("src/pkg/stub.pyi")))


@pytest.mark.usefixtures("checkout")
def test_dn016_and_dn017_are_advisory_and_do_not_block_lint(
    capfd: pytest.CaptureFixture[str],
) -> None:
    path = Path("src/big.py")
    path.parent.mkdir(parents=True)
    body = '"""Big module."""\n\n\n' + "".join(
        f"def f{i}() -> int:\n    return {i}\n\n\n" for i in range(21)
    )
    body += "class Blob:\n    __slots__ = (" + ", ".join(f'"a{i}"' for i in range(13)) + ")\n"
    path.write_text(body)
    assert lint([path]) == 0
    output = capfd.readouterr().out
    assert "warning DN016 Blob" in output
    assert "warning DN017 module" in output


@pytest.mark.parametrize(
    ("path", "source"),
    [
        (
            "entrypoints/_seeding_target.py",
            "from discovery_net.submission._cometbft_rpc_client import Client",
        ),
        ("entrypoints/cli.py", "import discovery_net.submission._cometbft_rpc_client"),
        ("entrypoints/cli.py", "from discovery_net.submission import _helper"),
        ("entrypoints/cli.py", "from ..submission import _helper"),
    ],
)
def test_dn018_blocks_cross_package_private_imports(path: str, source: str) -> None:
    findings = list(diagnostics(source, path=Path("src/discovery_net") / path))
    assert len(findings) == 1
    assert findings[0][1].startswith("DN018")
    assert "# lint-reason:" in findings[0][1]


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("src/discovery_net/entrypoints/cli.py", "from ._cli_parser import build_argument_parser"),
        (
            "src/discovery_net/entrypoints/cli.py",
            "from discovery_net.entrypoints._cli_parser import build_argument_parser",
        ),
        ("src/discovery_net/entrypoints/cli.py", "from discovery_net.submission import Client"),
        ("src/discovery_net/entrypoints/cli.py", "from discovery_net.submission import __all__"),
        (
            "src/discovery_net/entrypoints/cli.py",
            "# lint-reason: temporary migration bridge\n"
            "from discovery_net.submission._cometbft_rpc_client import Client",
        ),
        (
            "src/discovery_net/_cometbft/gen.py",
            "from discovery_net.submission._cometbft_rpc_client import Client",
        ),
        (
            "tests/test_sample.py",
            "from discovery_net.submission._cometbft_rpc_client import Client",
        ),
    ],
)
def test_dn018_allows_same_package_public_dunder_justified_and_tests(
    path: str, source: str
) -> None:
    assert not list(diagnostics(source, path=Path(path)))


@pytest.mark.usefixtures("checkout")
def test_dn018_blocks_lint(capfd: pytest.CaptureFixture[str]) -> None:
    path = Path("src/discovery_net/entrypoints/sample.py")
    path.parent.mkdir(parents=True)
    path.write_text('"""Sample."""\n\nfrom discovery_net.submission._client import Client\n')
    assert lint([path]) == 1
    assert "DN018" in capfd.readouterr().out


@pytest.mark.parametrize(
    ("source", "arity"),
    [
        ("def f() -> tuple[int, int, int]: return (1, 2, 3)\n", 3),
        ("def f() -> tuple[str, int, bool, bytes]: return ('a', 1, True, b'')\n", 4),
        ("def f() -> tuple[int, int, int] | None: return None\n", 3),
        ('def f() -> "tuple[int, int, int]": return (1, 2, 3)\n', 3),
        ("def f() -> typing.Tuple[int, int, int]: return (1, 2, 3)\n", 3),
    ],
)
def test_dn019_warns_on_wide_fixed_tuple_returns(source: str, arity: int) -> None:
    [(line, msg)] = diagnostics(source, path=Path("src/discovery_net/sample.py"))
    assert line == 1
    assert msg.startswith(f"warning DN019 f returns a {arity}-tuple")
    assert "@dataclass(slots=True)" in msg


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("src/discovery_net/sample.py", "def f() -> tuple[int, int]: return (1, 2)\n"),
        ("src/discovery_net/sample.py", "def f() -> tuple[str, ...]: return ()\n"),
        (
            "src/discovery_net/sample.py",
            "# lint-reason: matches external wire tuple\n"
            "def f() -> tuple[int, int, int]: return (1, 2, 3)\n",
        ),
        ("tests/test_sample.py", "def f() -> tuple[int, int, int]: return (1, 2, 3)\n"),
        ("benchmarks/sample_bench.py", "def f() -> tuple[int, int, int]: return (1, 2, 3)\n"),
        ("tools/sample.py", "def f() -> tuple[int, int, int]: return (1, 2, 3)\n"),
        (
            "src/discovery_net/_cometbft/gen.py",
            "def f() -> tuple[int, int, int]: return (1, 2, 3)\n",
        ),
        ("src/discovery_net/sample.pyi", "def f() -> tuple[int, int, int]: ...\n"),
    ],
)
def test_dn019_skips_narrow_variadic_justified_and_out_of_scope_paths(
    path: str, source: str
) -> None:
    assert not list(diagnostics(source, path=Path(path)))


@pytest.mark.usefixtures("checkout")
def test_dn019_is_advisory_and_does_not_block_lint(capfd: pytest.CaptureFixture[str]) -> None:
    path = Path("src/discovery_net/wide.py")
    path.parent.mkdir(parents=True)
    path.write_text(
        '"""Wide tuple."""\n\n\ndef counts() -> tuple[int, int, int]:\n    return 1, 2, 3\n'
    )
    assert lint([path]) == 0
    assert "warning DN019 counts returns a 3-tuple" in capfd.readouterr().out


_LEGACY_WITH_DEBT = """\
def high_complexity(flag: int) -> int:
    if flag == 1:
        return 1
    if flag == 2:
        return 2
    if flag == 3:
        return 3
    if flag == 4:
        return 4
    if flag == 5:
        return 5
    if flag == 6:
        return 6
    if flag == 7:
        return 7
    if flag == 8:
        return 8
    if flag == 9:
        return 9
    if flag == 10:
        return 10
    return 0


def legacy_policy_debt(value: int, state: dict[str, int]) -> int:
    if not isinstance(value, int):
        raise TypeError("value")
    state["k"] = 1
    return value


def simple_helper(x: int) -> int:
    return x + 1
"""


@pytest.mark.usefixtures("checkout")
def test_diff_mode_enforces_full_checks_on_new_files(capfd: pytest.CaptureFixture[str]) -> None:
    path = Path("src/new_module.py")
    path.parent.mkdir(parents=True)
    path.write_text(
        "def bad(x: int) -> int:\n"
        "    if not isinstance(x, int):\n"
        '        raise TypeError("x")\n' + "    if x:\n        return x\n" * 10 + "    return 0\n"
    )
    assert lint(python_files("main"), base="main") == 1
    output = capfd.readouterr().out
    assert "D100" in output
    assert "C901" in output
    assert "DN011" in output


@pytest.mark.usefixtures("checkout")
def test_diff_mode_allows_clean_edit_in_legacy_file_with_untouched_debt(
    capfd: pytest.CaptureFixture[str],
) -> None:
    path = Path("src/legacy.py")
    path.parent.mkdir(parents=True)
    path.write_text(_LEGACY_WITH_DEBT)
    _git("add", str(path))
    _git("commit", "-m", "Add legacy file")

    path.write_text(_LEGACY_WITH_DEBT.replace("return x + 1", "return x + 2"))
    assert lint(python_files("main"), base="main") == 0
    output = capfd.readouterr().out
    assert "D100" not in output
    assert "DN009" not in output
    assert "DN011" not in output
    assert "C901" not in output

    # Whole-file audit (explicit path and --all) still reports every pre-existing violation.
    assert lint([path]) == 1
    whole_output = capfd.readouterr().out
    assert "D100" in whole_output
    assert "DN009" in whole_output
    assert "DN011" in whole_output
    assert "C901" in whole_output
    assert lint(python_files(None)) == 1
    all_output = capfd.readouterr().out
    assert "DN011" in all_output
    assert "C901" in all_output


@pytest.mark.usefixtures("checkout")
@pytest.mark.parametrize(
    ("replacement", "expected_code"),
    [
        (
            "def simple_helper(x: int) -> int:\n"
            "    if not isinstance(x, int):\n"
            '        raise TypeError("x")\n'
            "    return x + 1",
            "DN011",
        ),
        (
            "def simple_helper(x: int) -> int:\n"
            "    state: dict[str, int] = {}\n"
            '    state["a"] = 1\n'
            "    return x + 1",
            "DN009",
        ),
        (
            "def simple_helper(x: int) -> int:\n    import os\n\n    return x + 1",
            "F401",
        ),
    ],
)
def test_diff_mode_blocks_newly_introduced_violations(
    capfd: pytest.CaptureFixture[str],
    replacement: str,
    expected_code: str,
) -> None:
    path = Path("src/legacy.py")
    path.parent.mkdir(parents=True)
    path.write_text(_LEGACY_WITH_DEBT)
    _git("add", str(path))
    _git("commit", "-m", "Add legacy file")

    path.write_text(
        _LEGACY_WITH_DEBT.replace(
            "def simple_helper(x: int) -> int:\n    return x + 1", replacement
        )
    )
    assert lint(python_files("main"), base="main") == 1
    assert expected_code in capfd.readouterr().out


@pytest.mark.usefixtures("checkout")
def test_diff_mode_ratchets_function_complexity_without_blocking_neutral_edits(
    capfd: pytest.CaptureFixture[str],
) -> None:
    path = Path("src/legacy.py")
    path.parent.mkdir(parents=True)
    path.write_text(_LEGACY_WITH_DEBT)
    _git("add", str(path))
    _git("commit", "-m", "Add legacy file")

    # Neutral edit inside a pre-existing high-complexity function passes.
    path.write_text(_LEGACY_WITH_DEBT.replace("return 10", "return 100"))
    assert lint(python_files("main"), base="main") == 0
    assert "C901" not in capfd.readouterr().out

    # Increasing complexity inside the same function blocks.
    worsened = _LEGACY_WITH_DEBT.replace(
        "    return 0\n",
        "    if flag == 11:\n        return 11\n    return 0\n",
    )
    path.write_text(worsened)
    assert lint(python_files("main"), base="main") == 1
    assert "C901" in capfd.readouterr().out


@pytest.mark.usefixtures("checkout")
def test_diff_mode_blocks_docstring_deletion(capfd: pytest.CaptureFixture[str]) -> None:
    doc_path = Path("src/documented.py")
    doc_path.parent.mkdir(parents=True)
    doc_path.write_text('"""Module docstring."""\n\nVALUE = 1\n')
    _git("add", str(doc_path))
    _git("commit", "-m", "Add documented module")

    doc_path.write_text("VALUE = 1\n")
    assert lint([doc_path], base="main") == 1
    assert "D100" in capfd.readouterr().out


@pytest.mark.usefixtures("checkout")
def test_diff_mode_enforces_dn017_ratchet(capfd: pytest.CaptureFixture[str]) -> None:
    big_path = Path("src/oversized.py")
    big_path.parent.mkdir(parents=True)
    base_big = '"""Oversized legacy module."""\n\n' + "".join(f"X{i} = {i}\n" for i in range(505))
    big_path.write_text(base_big)
    growing = Path("src/growing.py")
    base_small = '"""Small."""\n\n' + "".join(f"Y{i} = {i}\n" for i in range(490))
    growing.write_text(base_small)
    _git("add", str(big_path), str(growing))
    _git("commit", "-m", "Add oversized and near-limit modules")

    # Editing an already->500-line file without increasing its line count passes.
    big_path.write_text(base_big.replace("X0 = 0", "X0 = 99"))
    assert lint([big_path], base="main") == 0
    assert "DN017" not in capfd.readouterr().out

    # Growing an already->500-line file emits an advisory DN017 warning (consistent with --all).
    big_path.write_text(base_big + "EXTRA = 1\n")
    assert lint([big_path], base="main") == 0
    assert "warning DN017" in capfd.readouterr().out

    # Crossing >500 lines for the first time and creating a >500-line new file both warn.
    growing.write_text(base_small + "".join(f"Z{i} = {i}\n" for i in range(15)))
    assert lint([growing], base="main") == 0
    assert "warning DN017" in capfd.readouterr().out

    brand_new_big = Path("src/brand_new_big.py")
    brand_new_big.write_text('"""Too big."""\n\n' + "".join(f"W{i} = {i}\n" for i in range(505)))
    assert lint([brand_new_big], base="main") == 0
    assert "warning DN017" in capfd.readouterr().out


@pytest.mark.usefixtures("checkout")
def test_diff_mode_suppresses_untouched_advisory_warnings(
    capfd: pytest.CaptureFixture[str],
) -> None:
    path = Path("src/advisory.py")
    path.parent.mkdir(parents=True)
    long_and_nested = (
        '"""Advisory legacy."""\n\n\n'
        "def untouched_long_and_nested(items: list[list[int]]) -> int:\n"
        "    total = 0\n"
        "    for group in items:\n"
        "        for value in group:\n"
        "            if value > 0:\n"
        "                total += value\n" + "    total += 0\n" * 36 + "    return total\n\n\n"
        "def touched(x: int) -> int:\n"
        "    return x + 1\n"
    )
    path.write_text(long_and_nested)
    _git("add", str(path))
    _git("commit", "-m", "Add advisory legacy")

    path.write_text(long_and_nested.replace("return x + 1", "return x + 2"))
    assert lint(python_files("main"), base="main") == 0
    output = capfd.readouterr().out
    assert "warning PLR1702" not in output
    assert "warning DN001" not in output
    assert "warning Vulture" not in output


@pytest.mark.usefixtures("checkout")
def test_diff_mode_always_blocks_syntax_errors(capfd: pytest.CaptureFixture[str]) -> None:
    path = Path("src/broken.py")
    path.parent.mkdir(parents=True)
    path.write_text('"""Ok."""\n\nVALUE = 1\n')
    _git("add", str(path))
    _git("commit", "-m", "Add valid module")

    path.write_text('"""Ok."""\n\ndef broken(:\n')
    assert lint(python_files("main"), base="main") == 1
    output = capfd.readouterr().out
    assert "invalid-syntax" in output or "cannot parse Python source" in output


@pytest.mark.usefixtures("checkout")
def test_diff_mode_catches_new_same_line_same_code_ruff_findings(
    capfd: pytest.CaptureFixture[str],
) -> None:
    arg_path = Path("src/same_line_arg.py")
    arg_path.parent.mkdir(parents=True)
    arg_base = (
        '"""Unused argument collision."""\n\n\n'
        "def f(already_unused: int, used_arg: int) -> int:\n"
        "    return used_arg + 1\n"
    )
    arg_path.write_text(arg_base)

    imp_path = Path("src/same_line_import.py")
    imp_base = '"""Unused import collision."""\n\nimport os, sys\n\nVALUE = sys.version\n'
    imp_path.write_text(imp_base)
    _git("add", str(arg_path), str(imp_path))
    _git("commit", "-m", "Add same-line pre-existing lint debt")

    arg_path.write_text(arg_base.replace("return used_arg + 1", "return 0"))
    assert lint([arg_path], base="main") == 1
    arg_out = capfd.readouterr().out
    assert "ARG001" in arg_out and "used_arg" in arg_out

    imp_path.write_text(imp_base.replace("VALUE = sys.version", 'VALUE = "constant"'))
    assert lint([imp_path], base="main") == 1
    imp_out = capfd.readouterr().out
    assert "F401" in imp_out and "`sys`" in imp_out
