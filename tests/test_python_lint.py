"""Regression tests for lint scope, policy thresholds and diagnostics."""

import shutil
import subprocess
from pathlib import Path

import pytest

from tools.dead_code import check_unused
from tools.lint import lint, python_files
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
        ("verification_v2/api.py", "from ..knowledge_graph import Graph"),
        ("verification_v2/api.py", "if TYPE_CHECKING:\n    import pydantic"),
        ("verification_v2/cache/read.py", "def f():\n    from ...ledger import Store"),
        ("verification_v2/api.py", "import discovery_net.verification_v2.contracts"),
        ("node/worker.py", "from ..verification_v2 import Artifact"),
        ("ledger/store.py", "import discovery_net.verification_v2"),
        ("verification/worker.py", "import discovery_net.inspector as ui"),
        ("verification/cache/view.py", "from ... import entrypoints"),
        ("verification/cache/view.py", "from ...node.runtime import process"),
        ("node/store/reader.py", "from discovery_net import verification"),
        ("ledger/reader.py", "from ..node.store import queries"),
        ("knowledge_graph/models.py", "from discovery_net.wire import codec"),
        ("wire/codec.py", "def f():\n    from ..verification import LeanVerifier"),
    ],
)
def test_forbidden_imports(path: str, source: str) -> None:
    findings = list(diagnostics(source, path=Path("src/discovery_net") / path))
    assert len(findings) == 1
    assert findings[0][1].startswith("DN008")


@pytest.mark.usefixtures("checkout")
def test_layer_violation_blocks_lint(capfd: pytest.CaptureFixture[str]) -> None:
    path = Path("src/discovery_net/verification/util.py")
    path.parent.mkdir(parents=True)
    path.write_text('"""Example."""\n\nfrom .. import inspector\n\nprint(inspector)\n')
    assert lint([path]) == 1
    assert "DN008" in capfd.readouterr().out


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("src/discovery_net/verification_v2/api.py", "from .context import Context"),
        ("src/discovery_net/verification_v2/cache/read.py", "from ..context import Context"),
        ("src/discovery_net/verification_v2/api.py", "from typing import Protocol"),
        ("src/discovery_net/verification/util.py", "from .. import inspector_helpers"),
        ("src/discovery_net/verification/util.py", "from ..ledger.reader import LedgerIdentity"),
        ("src/discovery_net/entrypoints/cli.py", "from ..inspector import models"),
        ("tests/verification/test_example.py", "import discovery_net.inspector"),
    ],
)
def test_allowed_imports(path: str, source: str) -> None:
    assert not list(diagnostics(source, path=Path(path)))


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
