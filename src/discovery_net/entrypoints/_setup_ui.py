"""Render the optional setup prompts without handling peer or chain state."""

import os
import random
import re
import shutil
from pathlib import Path

import questionary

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
        "pointer": _BLUE,
        "highlighted": f"{_BLUE} bold",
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


def intro() -> None:
    """Show the wordmark only when it fits on one line per row."""
    if shutil.get_terminal_size().columns > len(_BANNER.splitlines()[0]):
        questionary.print(_BANNER + "\n", style=_BLUE)
    questionary.print("┌  Discovery Net Wizard", style=f"{_BLUE} bold")


def note(title: str, *lines: str) -> None:
    """Keep public paths, identifiers and fingerprints easy to copy."""
    questionary.print(f"\n◇  {title}", style=f"{_BLUE} bold")
    for line in lines:
        print(f"│  {line}")


def select(message: str, *choices: str) -> str:
    """Show choices, clearing an untitled menu before the next screen repeats its selection."""
    if message:
        print()
    return str(
        questionary.select(
            message,
            choices,
            qmark="◆ " if message else "",
            pointer="●",
            style=_STYLE,
            instruction=" ",
            erase_when_done=not message,
        ).unsafe_ask()
    )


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
