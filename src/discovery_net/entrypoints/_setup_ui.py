"""Render the optional setup prompts without handling peer or chain state."""

import os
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


def intro() -> None:
    """Show the wordmark only when it fits on one line per row."""
    if shutil.get_terminal_size().columns > len(_BANNER.splitlines()[0]):
        questionary.print(_BANNER, style=_BLUE)
    questionary.print("┌  Discovery Net setup", style=f"{_BLUE} bold")
    print("│  ↑ ↓  Move    Enter  Choose    Ctrl+C  Exit")
    print("│  Prepare a node offline. Start it separately when ready.")


def note(title: str, *lines: str) -> None:
    """Keep public paths, identifiers and fingerprints easy to copy."""
    questionary.print(f"│\n◇  {title}", style=f"{_BLUE} bold")
    for line in lines:
        print(f"│  {line}")


def select(message: str, *choices: str) -> str:
    """Offer keyboard navigation and propagate cancellation to the setup entrypoint."""
    return str(
        questionary.select(
            message, choices, qmark="◆ ", pointer="●", style=_STYLE, instruction=" "
        ).unsafe_ask()
    )


def field(message: str, default: str = "") -> str:
    """Accept the displayed default on Enter, or replace it with a typed or pasted value."""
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


def path(message: str, default: str = "") -> Path:
    """Read a local path, including home-relative input such as ~/node."""
    return Path(field(message, default)).expanduser()
