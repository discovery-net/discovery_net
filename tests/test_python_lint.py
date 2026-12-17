"""Regression tests for lint scope, policy thresholds and diagnostics."""

import shutil
import subprocess
from pathlib import Path

import pytest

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


def test_python_files_uses_branch_point_and_working_tree(checkout: Path) -> None:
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


def test_empty_diff_never_invokes_ruff_on_the_whole_tree(checkout: Path) -> None:
    assert python_files("main") == []
    assert lint([]) == 0


def test_invalid_revision_fails_instead_of_skipping_lint(checkout: Path) -> None:
    with pytest.raises(subprocess.CalledProcessError):
        python_files("unknown-revision")


@pytest.mark.parametrize(
    ("source", "rule"),
    [
        ("x = 1\n", "D100"),
        (
            '"""Example."""\n\n\ndef f(a):\n'
            "    if a:\n        return 1\n    else:\n        return 0\n",
            "RET505",
        ),
        ('"""Example."""\n\ndef f(x):\n' + "    if x:\n        return x\n" * 10, "C901"),
        ('"""Example."""\n\ndef f(x):\n' + "    if x:\n        return x\n" * 13, "PLR0912"),
    ],
)
def test_required_ruff_rules(
    checkout: Path, capfd: pytest.CaptureFixture[str], source: str, rule: str
) -> None:
    path = Path("example.py")
    path.write_text(source)
    assert lint([path]) == 1
    assert rule in capfd.readouterr().out


def test_advice_does_not_block_valid_code(
    checkout: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    path = Path("example.py")
    path.write_text(
        '"""Example."""\n\n\ndef compute(a, b, c, d, e, f):\n'
        "    for item in a:\n        for value in item:\n            if value:\n"
        "                print(value)\n"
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


def test_two_nested_blocks_are_within_the_target(
    checkout: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    path = Path("example.py")
    path.write_text(
        '"""Example."""\n\n\ndef compute(values):\n'
        "    for value in values:\n        if value:\n            print(value)\n"
    )
    assert lint([path]) == 0
    assert "warning" not in capfd.readouterr().out
