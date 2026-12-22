"""Unit tests for plain-mode ``discovery_net.setup.wizard`` driven through ``FakePrompter``."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from discovery_net.setup.interfaces import Choice, WizardCancelled
from discovery_net.setup.preflight import EnvironmentReport, ToolStatus
from discovery_net.setup.spec import KeyPolicy
from discovery_net.setup.wizard import WizardAction, run_wizard

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PACKS_ROOT = _REPO_ROOT / "seed" / "packs"
_COMPOSE_FILE = _REPO_ROOT / "localnet" / "compose.yaml"


@dataclass
class FakePrompter:
    """Deterministic scripted ``Prompter`` capturing rendered prompts, choices, and cards."""

    answers: list[Any]
    notes: list[tuple[str, str]] = field(default_factory=list)
    select_calls: list[tuple[str, tuple[Choice[Any], ...], Any]] = field(default_factory=list)
    confirm_calls: list[tuple[str, bool]] = field(default_factory=list)
    text_errors: list[str] = field(default_factory=list)

    def banner(self, title: str, subtitle: str = "") -> None:
        self.notes.append(("banner", f"{title}: {subtitle}"))

    def note(self, title: str, body: str) -> None:
        self.notes.append((title, body))

    def text(
        self,
        prompt: str,
        *,
        default: str = "",
        validate: Callable[[str], str | None] | None = None,
    ) -> str:
        while True:
            raw = self._pop(prompt)
            value = default if raw == "" else str(raw)
            if validate is None:
                return value
            err = validate(value)
            if err is None:
                return value
            self.text_errors.append(err)

    def select[T](
        self,
        prompt: str,
        choices: Sequence[Choice[T]],
        *,
        default: T | None = None,
    ) -> T:
        self.select_calls.append((prompt, tuple(choices), default))
        chosen = self._pop(prompt)
        for item in choices:
            if item.value == chosen:
                assert item.disabled is None, f"script selected disabled choice: {item.disabled}"
                return item.value
        raise AssertionError(
            f"choice {chosen!r} not in {[c.value for c in choices]} for {prompt!r}"
        )

    def multiselect[T](
        self,
        prompt: str,
        choices: Sequence[Choice[T]],
        *,
        instruction: str = "",
    ) -> tuple[T, ...]:
        del prompt, choices, instruction
        return ()

    def confirm(self, prompt: str, *, default: bool = False) -> bool:
        self.confirm_calls.append((prompt, default))
        return bool(self._pop(prompt))

    @contextmanager
    def status(self, message: str) -> Iterator[None]:
        self.notes.append(("status", message))
        yield

    def _pop(self, prompt: str) -> Any:
        if not self.answers:
            raise AssertionError(f"FakePrompter ran out of answers at prompt {prompt!r}")
        item = self.answers.pop(0)
        if item is WizardCancelled:
            raise WizardCancelled
        return item


def _ready_env(*, docker: bool = True) -> EnvironmentReport:
    return EnvironmentReport(
        docker=ToolStatus(available=docker, detail="27.0" if docker else "not running"),
        docker_compose=ToolStatus(available=docker, detail="2.29" if docker else "missing"),
        cometbft=ToolStatus(available=False, detail="not installed"),
        lean=ToolStatus(available=False, detail="optional"),
        free_disk_bytes=50 * 1024**3,
        rpc_port_available=True,
        inspector_port_available=True,
        packs_dir=_PACKS_ROOT,
        compose_file=_COMPOSE_FILE if docker else None,
        repo_root=_REPO_ROOT,
    )


def _write_key(path: Path, *, mode: int) -> Path:
    key = Ed25519PrivateKey.generate()
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    if os.name == "posix":
        os.chmod(path, mode)
    return path


def test_plain_quickstart_intent_auto_links_and_cancels_cleanly(tmp_path: Path) -> None:
    prompter = FakePrompter(["quickstart", "none", False, "launch"])
    res = run_wizard(prompter, _ready_env(), cwd=tmp_path)
    assert res.action is WizardAction.LAUNCH
    assert res.spec is not None and res.spec.seeding.pack_ids == ()
    assert not (tmp_path / "run").exists()

    # MSC2020 Detailed + Formal Conjectures auto-links map-fc-msc2020-l1 & shows verbatim NOTICE.
    prompter2 = FakePrompter(["quickstart", "msc2020_l2", True, False, True, True, "launch"])
    res2 = run_wizard(prompter2, _ready_env(), cwd=tmp_path)
    assert res2.spec is not None
    assert "map-fc-msc2020-l1" in res2.spec.seeding.pack_ids
    assert "map-fc-arxiv-msc2020-l1" in res2.spec.seeding.pack_ids
    assert "CC-BY-NC-SA-4.0" in res2.accepted_licenses
    notice_cards = [body for title, body in prompter2.notes if "NOTICE" in title]
    assert notice_cards and "per-paper license terms" in notice_cards[0]

    with pytest.raises(WizardCancelled):
        run_wizard(FakePrompter(["quickstart", WizardCancelled]), _ready_env(), cwd=tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_plain_custom_back_edit_upfront_pem_and_missing_docker(tmp_path: Path) -> None:
    bad_key = _write_key(tmp_path / "loose.pem", mode=0o644)
    good_key = _write_key(tmp_path / "good.pem", mode=0o600)
    prompter = FakePrompter(
        [
            "custom",
            "my-chain-1",
            "val-1",
            str(tmp_path / "state"),
            "back",
            "my-chain-2",
            "val-2",
            str(tmp_path / "state2"),
            "keep",
            "arxiv",
            False,
            "existing",
            str(bad_key),
            str(good_key),
            "keep",
            "edit",
            "inspector",
            "disable",
            "launch",
        ]
    )
    res = run_wizard(prompter, _ready_env(), cwd=tmp_path)
    assert res.spec is not None
    assert res.spec.chain_id == "my-chain-2"
    assert res.spec.seeding.key_policy is KeyPolicy.EXISTING
    assert res.spec.seeding.private_key_path == good_key.resolve()
    assert res.spec.inspector.enabled is False
    if os.name == "posix":
        assert any("chmod 600" in err for err in prompter.text_errors)

    demo_prompter = FakePrompter(["demo"])
    demo_res = run_wizard(demo_prompter, _ready_env(docker=False), cwd=tmp_path)
    assert demo_res.action is WizardAction.DEMO_INSPECTOR
    assert any("Docker daemon is not running" in body for _, body in demo_prompter.notes)
    assert any("Save Config" in body for _, body in demo_prompter.notes)
