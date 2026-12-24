"""Render the optional setup prompts without handling peer or chain state."""

import os
import random
import re
import shutil
from pathlib import Path

import questionary
from prompt_toolkit import Application
from prompt_toolkit.filters import Always
from prompt_toolkit.shortcuts import clear
from questionary.prompts.common import InquirerControl

# Match the Inspector palette without loading web assets in a terminal.
_LIGHT = os.environ.get("COLORFGBG", "").split(";")[-1] in {"7", "15"}
_BLUE = "#2449ed" if _LIGHT else "#90b6ff"
_GREEN = "#117665" if _LIGHT else "#50d7b7"
if os.environ.get("NO_COLOR"):
    _BLUE = _GREEN = "default"

_STYLE = questionary.Style.from_dict(
    {
        "qmark": _BLUE,
        "question": "bold",
        "selected": f"{_BLUE} bold noreverse",
        "answer": _GREEN,
        "instruction": "dim",
    }
)

_BANNER = """\
▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄
██░▄▄▀██░██▄▀▀░██░▄▄▀██░▄▄░██░███░██░▄▄▄██░▄▄░██░██░██
██░██░██░██▀▄▄▀██░█████░██░███░█░███░▄▄▄██░▀▄▀██▄░░▄██
██░▀▀▄██░██░▄▄▀██░▀▀▄██░▀▀░████░████░▀▀▀██░██░███░░███
▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀"""


_ADJECTIVES = ("amber", "brisk", "calm", "gentle", "lively", "quiet", "silver", "swift", "vivid")
_NOUNS = ("cedar", "comet", "falcon", "fjord", "lark", "orbit", "otter", "panda", "river", "willow")


def header() -> None:
    """Clear the visible terminal and show the wordmark when it fits."""
    clear()
    if shutil.get_terminal_size().columns > len(_BANNER.splitlines()[0]):
        questionary.print(_BANNER + "\n", style=_BLUE)
    questionary.print("┌  Discovery Net Wizard", style=f"{_BLUE} bold")


def note(title: str, *lines: str) -> None:
    """Keep public paths, identifiers and fingerprints easy to copy."""
    questionary.print(f"\n◇  {title}", style=f"{_BLUE} bold")
    for line in lines:
        print(f"│  {line}")


def navigate(message: str, *choices: str) -> str:
    """Keep results visible until the operator opens the next screen."""
    choice = select(message, *choices)
    if choice != "Exit":
        header()
    return choice


def select(message: str, *choices: str) -> str:
    """Keep the filled radio button on the option that Enter will accept."""
    if message:
        print()
    question = questionary.select(
        message,
        choices,
        qmark="◆ " if message else "",
        pointer="",
        use_indicator=True,
        style=_STYLE,
        instruction=" ",
        erase_when_done=not message,
    )
    question.application.before_render.add_handler(_render_choices)
    return str(question.unsafe_ask())


def _render_choices(app: Application[str]) -> None:
    """Wrap long labels and link Questionary's checked state to keyboard focus."""
    for window in app.layout.find_all_windows():
        match window.content:
            case InquirerControl() as menu:
                if not window.wrap_lines():
                    window.wrap_lines = Always()
                menu.selected_options[:] = [menu.get_pointed_at().value]
                return


def field(message: str, default: str = "") -> str:
    """Accept the displayed default on Enter, or replace it with a typed or pasted value."""
    print()
    value = questionary.text(
        message,
        instruction=f"[{default}]" if default else "",
        qmark="◆ ",
        style=_STYLE,
        validate=lambda text: (
            (bool((text or default).strip()) and text.isprintable()) or "Enter a value on one line."
        ),
    ).unsafe_ask()
    return str(value or default).strip()


def path(message: str) -> Path:
    """Read a local path, including home-relative input such as ~/node."""
    return Path(field(message)).expanduser()


def name(message: str, used: set[str]) -> str:
    """Suggest a free local name. Only the operator's confirmed choice becomes a path."""
    used = {value.casefold() for value in used}
    prefix = f"{random.choice(_ADJECTIVES)}-{random.choice(_NOUNS)}"
    number = random.randint(10, 99)
    while f"{prefix}-{number}" in used:
        number += 1
    while True:
        value = field(message, f"{prefix}-{number}")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value):
            note("Invalid name", "Letters and digits, plus . _ - after the first character")
        elif value.casefold() in used:
            note("Name unavailable")
        else:
            return value
