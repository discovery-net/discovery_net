"""Declarative plain-mode wizard steps backed by ``SeedIntent`` and ``resolve_seed_intent``."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from discovery_net.seeding import SeedCatalog
from discovery_net.setup.intent import (
    LICENSE_INFO,
    TAXONOMY_OPTIONS,
    ResolvedSeedPlan,
    SeedIntent,
    resolve_explicit_packs,
    resolve_seed_intent,
    split_license_badges,
    taxonomy_label,
)
from discovery_net.setup.interfaces import Choice, Prompter, WizardBack, WizardCancelled
from discovery_net.setup.preflight import EnvironmentReport
from discovery_net.setup.seeding_targets import load_ed25519_private_key
from discovery_net.setup.spec import (
    ChainSetupSpec,
    DockerLocalnetBackend,
    InspectorSpec,
    KeyPolicy,
    SeedingSpec,
    default_p2p_network,
    validate_chain_id_text,
    validate_moniker_text,
)


@dataclass(slots=True)
class WizardState:
    """Mutable working state held across steps until Review emits a frozen ``ChainSetupSpec``."""

    chain_id: str
    moniker: str
    data_dir: Path
    backend: DockerLocalnetBackend
    seeding: SeedingSpec
    inspector: InspectorSpec
    accepted_licenses: frozenset[str]
    reuse_existing: bool
    dry_run_only: bool
    cwd: Path
    env: EnvironmentReport
    catalog: SeedCatalog

    def current_intent(self) -> SeedIntent:
        """Return the active ``SeedIntent`` (defaulting to an empty graph)."""
        return self.seeding.intent if self.seeding.intent is not None else SeedIntent()

    def current_plan(self) -> ResolvedSeedPlan:
        """Resolve explicit ``pack_ids`` or ``SeedIntent`` against the seed catalog."""
        if self.seeding.intent is None and self.seeding.pack_ids:
            return resolve_explicit_packs(self.seeding.pack_ids, self.catalog)
        return resolve_seed_intent(self.current_intent(), self.catalog)

    def to_spec(self) -> ChainSetupSpec:
        """Build an immutable ``ChainSetupSpec`` with resolved ``pack_ids`` and ``intent``."""
        plan = self.current_plan()
        seeding = self.seeding.model_copy(
            update={
                "packs_dir": self.catalog.packs_root if plan.pack_ids else self.env.packs_dir,
                "pack_ids": plan.pack_ids,
            }
        )
        return ChainSetupSpec(
            chain_id=self.chain_id,
            moniker=self.moniker,
            data_dir=self.data_dir.resolve(),
            backend=self.backend,
            seeding=seeding,
            inspector=self.inspector,
        )


@dataclass(frozen=True, slots=True)
class WizardStep:
    """Declarative step driving plain setup, ``← Back``, Review, and ``Edit a section →``."""

    step_id: str
    title: str
    visible_when: Callable[[WizardState], bool]
    run: Callable[[Prompter, WizardState], None]
    summary_rows: Callable[[WizardState], tuple[tuple[str, str], ...]]


def ensure_data_dir_safe(prompter: Prompter, state: WizardState) -> None:
    """Prompt explicitly before reusing or changing a non-empty ``data_dir``."""
    while _dir_is_non_empty(state.data_dir) and not state.reuse_existing:
        action = prompter.select(
            f"Directory {state.data_dir} already exists and is not empty",
            (
                Choice("reuse", "Reuse existing directory", hint="preserve existing ledger & keys"),
                Choice("other", "Pick another directory"),
                Choice("back", "← Back"),
                Choice("cancel", "Cancel"),
            ),
            default="other",
        )
        if action == "cancel":
            raise WizardCancelled
        if action == "back":
            raise WizardBack
        if action == "reuse":
            state.reuse_existing = True
            return
        new_dir = prompter.text(
            "Data directory",
            default=f"{state.data_dir}-2",
            validate=_validate_non_blank_path,
        )
        state.data_dir = Path(new_dir).expanduser().resolve()


def run_seed_intent_step(prompter: Prompter, state: WizardState) -> None:
    """Prompt for plain-English math organization, statements, and non-CC0 license notice."""
    current = state.current_intent()
    tax_choices: list[Choice[str]] = [
        Choice(opt.choice, opt.label, hint=opt.description) for opt in TAXONOMY_OPTIONS
    ]
    tax_choices.append(Choice("back", "← Back"))
    tax_pick = prompter.select(
        "How should mathematics be organized?", tax_choices, default=current.taxonomy
    )
    if tax_pick == "back":
        raise WizardBack

    include_fc = prompter.confirm(
        "Seed Formal Conjectures statements (Lean v4.36.0)?",
        default=current.include_formal_conjectures,
    )
    include_sa = (
        prompter.confirm(
            "Also include Wikipedia, MathOverflow & OEIS statements (CC-BY-SA-4.0)?",
            default=current.include_cc_by_sa,
        )
        if include_fc
        else False
    )
    include_arxiv = (
        prompter.confirm(
            "Also include arXiv-derived statements (per-paper URL licenses)?",
            default=current.include_arxiv_statements,
        )
        if include_fc
        else False
    )
    new_intent = SeedIntent(
        taxonomy=next(opt.choice for opt in TAXONOMY_OPTIONS if opt.choice == tax_pick),
        include_formal_conjectures=include_fc,
        include_cc_by_sa=include_sa,
        include_arxiv_statements=include_arxiv,
    )
    plan = resolve_seed_intent(new_intent, state.catalog)
    accepted = _confirm_plan_licenses(prompter, plan)
    state.seeding = state.seeding.model_copy(
        update={"intent": new_intent, "pack_ids": plan.pack_ids}
    )
    state.accepted_licenses = accepted


def _confirm_plan_licenses(prompter: Prompter, plan: ResolvedSeedPlan) -> frozenset[str]:
    if not plan.has_non_cc0_licenses:
        return frozenset()
    summary_lines = [
        f"- {badge}: {LICENSE_INFO[badge].summary}" if badge in LICENSE_INFO else f"- {badge}"
        for badge in split_license_badges(plan.non_cc0_licenses)
    ]
    notice_blocks = [
        f"[{pack.pack_id}] {pack.license}\n"
        f"LICENSE: {pack.license_path or 'n/a'}\n"
        f"{pack.read_notice() or '(no NOTICE file)'}"
        for pack in plan.non_cc0_packs
    ]
    prompter.note(
        "License Review (verbatim NOTICE)",
        "\n".join(summary_lines) + "\n\n" + "\n\n".join(notice_blocks),
    )
    if not prompter.confirm(
        "Accept these non-CC0 licenses and write content permanently to the ledger?",
        default=False,
    ):
        raise WizardBack
    return frozenset(plan.non_cc0_licenses)


def _dir_is_non_empty(path: Path) -> bool:
    if not path.exists():
        return False
    if not path.is_dir():
        return True
    try:
        return next(path.iterdir(), None) is not None
    except OSError:
        return True


def _step_identity(prompter: Prompter, state: WizardState) -> None:
    state.chain_id = prompter.text(
        "Chain ID", default=state.chain_id, validate=validate_chain_id_text
    ).strip()
    state.moniker = prompter.text(
        "Validator moniker", default=state.moniker, validate=validate_moniker_text
    ).strip()
    default_dir = str((state.cwd / "run" / state.chain_id).resolve())
    raw_dir = prompter.text(
        "Data directory", default=default_dir, validate=_validate_non_blank_path
    )
    state.data_dir = Path(raw_dir).expanduser().resolve()
    state.reuse_existing = False
    ensure_data_dir_safe(prompter, state)


def _step_network(prompter: Prompter, state: WizardState) -> None:
    nav = prompter.select(
        "Backend & network configuration",
        (
            Choice("configure", "Configure Docker localnet settings"),
            Choice("keep", "Keep current settings", hint=f"RPC port {state.backend.rpc_port}"),
            Choice("back", "← Back"),
        ),
        default="configure",
    )
    if nav == "back":
        raise WizardBack
    if nav == "keep":
        return
    port_text = prompter.text(
        "Host CometBFT RPC port", default=str(state.backend.rpc_port), validate=_validate_port_text
    )
    image = prompter.text(
        "Docker image tag", default=state.backend.image, validate=_validate_nospace
    )
    default_net = state.backend.p2p_network or default_p2p_network(state.chain_id)
    p2p_net = prompter.text(
        "Docker P2P network name", default=default_net, validate=validate_moniker_text
    )
    egress = prompter.confirm(
        "Allow outbound P2P egress (non-internal Docker network)?", default=state.backend.egress
    )
    state.backend = DockerLocalnetBackend(
        image=image.strip(),
        p2p_network=p2p_net.strip(),
        rpc_port=int(port_text.strip()),
        egress=egress,
    )


def _step_seeding_key(prompter: Prompter, state: WizardState) -> None:
    policy = prompter.select(
        "Seeding Ed25519 signing key policy",
        (
            Choice("ephemeral", "Ephemeral key (recommended)", hint="discarded after seeding"),
            Choice(
                "generate",
                "Generate & save key",
                hint=f"{state.data_dir / 'keys' / 'seeder.pem'} (chmod 600)",
            ),
            Choice(
                "existing",
                "Existing Ed25519 PEM private key",
                hint="validated upfront (O_NOFOLLOW, chmod 600)",
            ),
            Choice("back", "← Back"),
        ),
        default=state.seeding.key_policy.value,
    )
    if policy == "back":
        raise WizardBack
    if policy == "existing":
        raw_path = prompter.text(
            "Path to unencrypted Ed25519 PEM private key",
            default=str(state.seeding.private_key_path or ""),
            validate=_validate_existing_pem_path,
        )
        key_path: Path | None = Path(raw_path).expanduser().resolve()
    else:
        key_path = None
    state.seeding = SeedingSpec(
        packs_dir=state.seeding.packs_dir,
        intent=state.seeding.intent,
        pack_ids=state.seeding.pack_ids,
        key_policy=KeyPolicy(policy),
        private_key_path=key_path,
    )


def _step_inspector(prompter: Prompter, state: WizardState) -> None:
    mode = prompter.select(
        "Web Inspector settings",
        (
            Choice(
                "keep",
                f"Enabled at http://{state.inspector.listen_host}:{state.inspector.listen_port}",
            ),
            Choice("customize", "Customize host / port"),
            Choice("disable", "Disable Web Inspector"),
            Choice("back", "← Back"),
        ),
        default="keep" if state.inspector.enabled else "disable",
    )
    if mode == "back":
        raise WizardBack
    if mode == "keep":
        state.inspector = state.inspector.model_copy(update={"enabled": True})
        return
    if mode == "disable":
        state.inspector = state.inspector.model_copy(update={"enabled": False})
        return
    host = prompter.text(
        "Inspector listen host", default=state.inspector.listen_host, validate=_validate_nospace
    )
    port_text = prompter.text(
        "Inspector listen port",
        default=str(state.inspector.listen_port),
        validate=_validate_port_text,
    )
    state.inspector = InspectorSpec(
        enabled=True, listen_host=host.strip(), listen_port=int(port_text.strip())
    )


def _validate_non_blank_path(value: str) -> str | None:
    return "path must be non-blank" if (not value.strip() or "\x00" in value) else None


def _validate_nospace(value: str) -> str | None:
    cleaned = value.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return "value must be non-blank without spaces"
    return None


def _validate_port_text(value: str) -> str | None:
    cleaned = value.strip()
    if not cleaned.isdigit() or not (1 <= int(cleaned) <= 65535):
        return "port must be an integer between 1 and 65535"
    return None


def _validate_existing_pem_path(value: str) -> str | None:
    cleaned = value.strip()
    if not cleaned:
        return "private key path is required"
    try:
        load_ed25519_private_key(Path(cleaned).expanduser())
    except (OSError, ValueError) as error:
        return str(error)
    return None


def _seed_summary(state: WizardState) -> tuple[tuple[str, str], ...]:
    intent = state.current_intent()
    plan = state.current_plan()
    stmts = "Formal Conjectures" if intent.include_formal_conjectures else "none"
    if intent.include_cc_by_sa:
        stmts += " + Wikipedia/OEIS"
    if intent.include_arxiv_statements:
        stmts += " + arXiv"
    summary = (
        f"{plan.area_count:,} areas, {plan.statement_count:,} statements, {plan.edge_count:,} edges"
    )
    return (
        ("Organization", taxonomy_label(intent.taxonomy)),
        ("Statements", stmts),
        ("Graph size", summary),
    )


WIZARD_STEPS: Final[tuple[WizardStep, ...]] = (
    WizardStep(
        step_id="identity",
        title="Chain identity & storage",
        visible_when=lambda _state: True,
        run=_step_identity,
        summary_rows=lambda s: (
            ("Chain ID", s.chain_id),
            ("Moniker", s.moniker),
            ("Data dir", str(s.data_dir.resolve()) + (" (reuse)" if s.reuse_existing else "")),
        ),
    ),
    WizardStep(
        step_id="network",
        title="Docker localnet & ports",
        visible_when=lambda _state: True,
        run=_step_network,
        summary_rows=lambda s: (
            ("Backend", f"docker-localnet ({s.backend.image})"),
            ("RPC URL", f"http://127.0.0.1:{s.backend.rpc_port}"),
            ("P2P network", s.backend.p2p_network or default_p2p_network(s.chain_id)),
        ),
    ),
    WizardStep(
        step_id="seeding_intent",
        title="Math organization & statements",
        visible_when=lambda _state: True,
        run=run_seed_intent_step,
        summary_rows=_seed_summary,
    ),
    WizardStep(
        step_id="seeding_key",
        title="Seeding key policy",
        visible_when=lambda s: bool(s.current_plan().pack_ids),
        run=_step_seeding_key,
        summary_rows=lambda s: (
            (
                "Seeding key",
                (
                    f"existing ({s.seeding.private_key_path})"
                    if s.seeding.key_policy is KeyPolicy.EXISTING
                    else s.seeding.key_policy.value
                ),
            ),
        ),
    ),
    WizardStep(
        step_id="inspector",
        title="Web Inspector",
        visible_when=lambda _state: True,
        run=_step_inspector,
        summary_rows=lambda s: (
            (
                "Web Inspector",
                f"http://{s.inspector.listen_host}:{s.inspector.listen_port}"
                if s.inspector.enabled
                else "disabled",
            ),
        ),
    ),
)
