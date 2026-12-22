"""Zero-dependency stdlib stdin/stdout fallback ``Prompter``.

Used automatically when ``--plain`` is passed, ``TERM=dumb``, ``NO_COLOR`` is
set, or the optional ``questionary`` extra is not installed. Degrades Unicode
rails and status glyphs to plain ASCII (``+``, ``|``, ``-``, ``*``, ``x``, ``!``).
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from typing import TextIO

from discovery_net.setup.interfaces import Choice, WizardCancelled


class PlainStdinPrompter:
    """Interactive ``Prompter`` backed strictly by stdlib text streams."""

    def __init__(
        self,
        *,
        input_stream: TextIO | None = None,
        output_stream: TextIO | None = None,
    ) -> None:
        self._in = input_stream if input_stream is not None else sys.stdin
        self._out = output_stream if output_stream is not None else sys.stdout

    def banner(self, title: str, subtitle: str = "") -> None:
        """Print an ASCII banner box."""
        bar = "-" * max(len(title) + 4, 40)
        self._write(f"+{bar}+\n|  {title}\n")
        if subtitle:
            self._write(f"|  {subtitle}\n")
        self._write(f"+{bar}+\n")

    def note(self, title: str, body: str) -> None:
        """Print an ASCII-framed informational card."""
        self._write(f"\n+-- {title} --+\n")
        for line in body.splitlines():
            self._write(f"| {line}\n")
        self._write("+--------------------+\n")

    def text(
        self,
        prompt: str,
        *,
        default: str = "",
        validate: Callable[[str], str | None] | None = None,
    ) -> str:
        """Prompt for a single line of text with optional default and validation."""
        suffix = f" [{default}]" if default else ""
        while True:
            raw = self._read_line(f"{prompt}{suffix}: ")
            value = raw.strip() if raw.strip() else default
            if validate is None:
                return value
            error = validate(value)
            if error is None:
                return value
            self._write(f"! {error}\n")

    def select[T](
        self,
        prompt: str,
        choices: Sequence[Choice[T]],
        *,
        default: T | None = None,
    ) -> T:
        """Prompt for one enabled item by number."""
        enabled = self._render_choices(prompt, choices, multi=False)
        if not enabled:
            raise ValueError("select requires at least one enabled choice")
        default_num = _find_default_number(enabled, default)
        suffix = f" [{default_num}]" if default_num is not None else ""
        while True:
            raw = self._read_line(f"Enter choice number{suffix}: ").strip()
            if not raw and default_num is not None:
                return enabled[default_num]
            selected = _parse_single_index(raw, enabled)
            if selected is not None:
                return selected
            self._write("! Invalid selection; enter an enabled choice number.\n")

    def multiselect[T](
        self,
        prompt: str,
        choices: Sequence[Choice[T]],
        *,
        instruction: str = "",
    ) -> tuple[T, ...]:
        """Prompt for zero or more enabled items via comma-separated numbers."""
        enabled = self._render_choices(prompt, choices, multi=True)
        if instruction:
            self._write(f"| {instruction}\n")
        while True:
            raw = self._read_line("Enter comma-separated numbers (blank for none): ").strip()
            if not raw:
                return ()
            parsed, error = _parse_multi_indices(raw, enabled)
            if error is None:
                return parsed
            self._write(f"! {error}\n")

    def confirm(self, prompt: str, *, default: bool = False) -> bool:
        """Prompt for a yes/no answer."""
        hint = "[Y/n]" if default else "[y/N]"
        while True:
            raw = self._read_line(f"{prompt} {hint}: ").strip().lower()
            if not raw:
                return default
            if raw in {"y", "yes"}:
                return True
            if raw in {"n", "no"}:
                return False
            self._write("! Please answer 'y' or 'n'.\n")

    @contextmanager
    def status(self, message: str) -> Iterator[None]:
        """Print ASCII start/completion markers around a blocking operation."""
        self._write(f"* {message}...\n")
        try:
            yield
        except BaseException:
            self._write(f"! {message} (failed)\n")
            raise
        self._write(f"+ {message}\n")

    def _render_choices[T](
        self,
        prompt: str,
        choices: Sequence[Choice[T]],
        *,
        multi: bool,
    ) -> dict[int, T]:
        self._write(f"\n* {prompt}\n")
        enabled: dict[int, T] = {}
        last_group: str | None = None
        next_num = 1
        for choice in choices:
            if choice.group and choice.group != last_group:
                self._write(f"  --- {choice.group} ---\n")
                last_group = choice.group
            hint = f" ({choice.hint})" if choice.hint else ""
            if choice.disabled is not None:
                self._write(f"  [x] {choice.label}{hint} [locked: {choice.disabled}]\n")
                continue
            marker = "[ ] " if multi else ""
            self._write(f"  {next_num}) {marker}{choice.label}{hint}\n")
            enabled[next_num] = choice.value
            next_num += 1
        return enabled

    def _read_line(self, prompt: str) -> str:
        self._write(prompt)
        try:
            line = self._in.readline()
        except KeyboardInterrupt as error:
            raise WizardCancelled from error
        if line == "":
            raise WizardCancelled
        return line.rstrip("\r\n")

    def _write(self, text: str) -> None:
        self._out.write(text)
        self._out.flush()


def _find_default_number[T](enabled: dict[int, T], default: T | None) -> int | None:
    if default is None:
        return None
    for num, value in enabled.items():
        if value == default:
            return num
    return None


def _parse_single_index[T](raw: str, enabled: dict[int, T]) -> T | None:
    if not raw.isdigit():
        return None
    return enabled.get(int(raw))


def _parse_multi_indices[T](raw: str, enabled: dict[int, T]) -> tuple[tuple[T, ...], str | None]:
    picked: list[T] = []
    seen: set[int] = set()
    for token in raw.split(","):
        cleaned = token.strip()
        if not cleaned:
            continue
        if not cleaned.isdigit() or int(cleaned) not in enabled:
            return (), f"Invalid choice {cleaned!r}; enter enabled numbers separated by commas."
        idx = int(cleaned)
        if idx not in seen:
            seen.add(idx)
            picked.append(enabled[idx])
    return tuple(picked), None
