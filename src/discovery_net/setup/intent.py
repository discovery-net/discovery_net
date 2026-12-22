"""Intent-based seeding resolver that hides internal seed pack IDs from end users.

Users choose *what* they want (mathematical organization depth and which kinds of
formal statements to include). ``resolve_seed_intent`` dynamically resolves the
exact pack closure and automatically attaches every ``mappings`` pack whose
dependencies are satisfied by that closure so users can never forget links or
select dangling mappings.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Literal, Self

from pydantic import BaseModel, ConfigDict, model_validator

from discovery_net.seeding import (
    PUBLIC_DOMAIN_LICENSE,
    SeedCatalog,
    SeedPackSummary,
    parse_spdx_terms,
)

type TaxonomyChoice = Literal["none", "arxiv", "msc2020_l1", "msc2020_l2", "msc2020_l3"]

STATEMENTS_CLI_CHOICES: Final[tuple[str, ...]] = ("none", "fc", "fc+sa", "fc+arxiv", "all")

_LARGE_PACK_ID: Final[str] = "msc2020-l3"
_FC_BASE_PACK: Final[str] = "formal-conjectures"
_FC_SA_PACK: Final[str] = "formal-conjectures-cc-by-sa"
_FC_ARXIV_PACK: Final[str] = "formal-conjectures-arxiv"


@dataclass(frozen=True, slots=True)
class TaxonomyOption:
    """User-facing taxonomy option mapped internally to one root seed pack."""

    choice: TaxonomyChoice
    cli_value: str
    label: str
    description: str
    pack_id: str | None


TAXONOMY_OPTIONS: Final[tuple[TaxonomyOption, ...]] = (
    TaxonomyOption(
        choice="none",
        cli_value="none",
        label="None (flat graph)",
        description="Start empty without a preloaded math subject taxonomy",
        pack_id=None,
    ),
    TaxonomyOption(
        choice="arxiv",
        cli_value="arxiv",
        label="arXiv Math (32 categories · public domain)",
        description="CC0-1.0 · lightweight math subject categories",
        pack_id="arxiv-math",
    ),
    TaxonomyOption(
        choice="msc2020_l1",
        cli_value="msc2020-l1",
        label="MSC2020 Broad (63 areas · fast browser view)",
        description="CC-BY-NC-SA-4.0 · top-level MSC2020 mathematical areas",
        pack_id="msc2020-l1",
    ),
    TaxonomyOption(
        choice="msc2020_l2",
        cli_value="msc2020-l2",
        label="MSC2020 Detailed (597 areas · recommended)",
        description="CC-BY-NC-SA-4.0 · two-level MSC2020 subject hierarchy",
        pack_id="msc2020-l2",
    ),
    TaxonomyOption(
        choice="msc2020_l3",
        cli_value="msc2020-l3",
        label="MSC2020 Full tree (6,100 topics · slower browser view)",
        description="CC-BY-NC-SA-4.0 · complete 3-level MSC2020 classification",
        pack_id="msc2020-l3",
    ),
)

_TAXONOMY_PACK_MAP: Final[dict[TaxonomyChoice, str | None]] = {
    opt.choice: opt.pack_id for opt in TAXONOMY_OPTIONS
}
_TAXONOMY_CLI_MAP: Final[dict[str, TaxonomyChoice]] = {
    opt.cli_value: opt.choice for opt in TAXONOMY_OPTIONS
}


class SeedIntent(BaseModel):
    """High-level user intent describing what mathematical knowledge to seed."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    taxonomy: TaxonomyChoice = "none"
    include_formal_conjectures: bool = False
    include_cc_by_sa: bool = False
    include_arxiv_statements: bool = False

    @model_validator(mode="after")
    def _validate_sub_toggles(self) -> Self:
        if not self.include_formal_conjectures and (
            self.include_cc_by_sa or self.include_arxiv_statements
        ):
            raise ValueError(
                "include_cc_by_sa and include_arxiv_statements require "
                "include_formal_conjectures=True"
            )
        return self


@dataclass(frozen=True, slots=True)
class ResolvedSeedPlan:
    """Resolved seed packs, auto-linked mappings, counts, licenses, and warnings."""

    pack_ids: tuple[str, ...]
    auto_linked_map_ids: tuple[str, ...]
    edge_count: int
    area_count: int
    statement_count: int
    estimated_bytes: int
    estimated_tx_count: int
    required_licenses: tuple[str, ...]
    non_cc0_packs: tuple[SeedPackSummary, ...]
    warnings: tuple[str, ...]
    missing_or_broken: tuple[str, ...] = ()

    @property
    def has_non_cc0_licenses(self) -> bool:
        """Return ``True`` when at least one resolved pack requires non-CC0 acceptance."""
        return bool(self.non_cc0_packs)

    @property
    def non_cc0_licenses(self) -> tuple[str, ...]:
        """Return unique non-CC0 SPDX expressions required across the resolved closure."""
        return tuple(
            dict.fromkeys(lic for lic in self.required_licenses if lic != PUBLIC_DOMAIN_LICENSE)
        )


def resolve_seed_intent(intent: SeedIntent, catalog: SeedCatalog) -> ResolvedSeedPlan:
    """Resolve user ``SeedIntent`` into packs, auto-linked mappings, counts, and licenses."""
    requested_roots = _root_packs_for_intent(intent)
    if not requested_roots:
        return _empty_plan()

    available_roots, missing = _filter_available_roots(requested_roots, catalog)
    if not available_roots:
        return _empty_plan(missing_or_broken=tuple(missing))

    node_closure = catalog.resolve_closure(available_roots)
    node_ids = {pack.pack_id for pack in node_closure}
    auto_maps = _discover_auto_linked_maps(node_ids, catalog)
    full_closure = catalog.resolve_closure((*available_roots, *auto_maps))
    return _plan_from_closure(full_closure, auto_maps=auto_maps, missing_or_broken=tuple(missing))


def intent_from_cli(
    *,
    taxonomy: str | None = None,
    statements: str | None = None,
) -> SeedIntent:
    """Translate ``--taxonomy`` and ``--statements`` CLI flags into a ``SeedIntent``."""
    tax_choice: TaxonomyChoice = "none"
    if taxonomy is not None:
        if taxonomy not in _TAXONOMY_CLI_MAP:
            raise ValueError(f"unsupported --taxonomy value: {taxonomy!r}")
        tax_choice = _TAXONOMY_CLI_MAP[taxonomy]

    stmt = statements or "none"
    if stmt == "none":
        return SeedIntent(taxonomy=tax_choice)
    if stmt == "fc":
        return SeedIntent(taxonomy=tax_choice, include_formal_conjectures=True)
    if stmt == "fc+sa":
        return SeedIntent(
            taxonomy=tax_choice, include_formal_conjectures=True, include_cc_by_sa=True
        )
    if stmt == "fc+arxiv":
        return SeedIntent(
            taxonomy=tax_choice, include_formal_conjectures=True, include_arxiv_statements=True
        )
    if stmt == "all":
        return SeedIntent(
            taxonomy=tax_choice,
            include_formal_conjectures=True,
            include_cc_by_sa=True,
            include_arxiv_statements=True,
        )
    raise ValueError(f"unsupported --statements value: {stmt!r}")


def intent_to_cli_flags(intent: SeedIntent) -> tuple[str, str]:
    """Return ``(taxonomy_flag_value, statements_flag_value)`` for replay commands."""
    tax_cli = next(opt.cli_value for opt in TAXONOMY_OPTIONS if opt.choice == intent.taxonomy)
    if not intent.include_formal_conjectures:
        return tax_cli, "none"
    if intent.include_cc_by_sa and intent.include_arxiv_statements:
        return tax_cli, "all"
    if intent.include_cc_by_sa:
        return tax_cli, "fc+sa"
    if intent.include_arxiv_statements:
        return tax_cli, "fc+arxiv"
    return tax_cli, "fc"


def split_license_badges(expressions: Sequence[str]) -> tuple[str, ...]:
    """Expand flat ``AND`` SPDX expressions into deduplicated individual badge IDs."""
    terms = (term for expr in expressions for term in _expand_badge_expression(expr))
    return tuple(dict.fromkeys(terms))


def _expand_badge_expression(expr: str) -> tuple[str, ...]:
    try:
        return parse_spdx_terms(expr)
    except ValueError:
        stripped = expr.strip()
        return (stripped,) if stripped else ()


def taxonomy_label(choice: TaxonomyChoice) -> str:
    """Return the plain-English label for ``choice``."""
    return next(opt.label for opt in TAXONOMY_OPTIONS if opt.choice == choice)


def _root_packs_for_intent(intent: SeedIntent) -> list[str]:
    roots: list[str] = []
    tax_pack = _TAXONOMY_PACK_MAP[intent.taxonomy]
    if tax_pack is not None:
        roots.append(tax_pack)
    if intent.include_formal_conjectures:
        roots.append(_FC_BASE_PACK)
    if intent.include_cc_by_sa:
        roots.append(_FC_SA_PACK)
    if intent.include_arxiv_statements:
        roots.append(_FC_ARXIV_PACK)
    return roots


def _filter_available_roots(
    pack_ids: Sequence[str], catalog: SeedCatalog
) -> tuple[list[str], list[str]]:
    available: list[str] = []
    missing: list[str] = []
    for pid in pack_ids:
        summary = catalog.by_id(pid)
        if summary is None:
            missing.append(f"Seed pack {pid!r} was not found in {catalog.packs_root}.")
            continue
        if summary.disabled_reason is not None:
            missing.append(f"Seed pack {pid!r} is unavailable: {summary.disabled_reason}")
            continue
        available.append(pid)
    return available, missing


def _discover_auto_linked_maps(node_ids: set[str], catalog: SeedCatalog) -> tuple[str, ...]:
    linked: list[str] = []
    for pack in catalog.packs:
        if pack.group != "mappings" or pack.disabled_reason is not None:
            continue
        if pack.depends_on and set(pack.depends_on).issubset(node_ids):
            linked.append(pack.pack_id)
    return tuple(linked)


def _plan_from_closure(
    closure: tuple[SeedPackSummary, ...],
    *,
    auto_maps: tuple[str, ...],
    missing_or_broken: tuple[str, ...],
) -> ResolvedSeedPlan:
    warnings: list[str] = []
    if any(pack.pack_id == _LARGE_PACK_ID for pack in closure):
        warnings.append(
            "MSC2020 Full tree adds 6,100 topics (5,503 leaf nodes); "
            "initial browser graph layout will take a few seconds."
        )
    if any(pack.pack_id == _FC_ARXIV_PACK for pack in closure):
        warnings.append(
            "arXiv-derived statements link to individual arXiv papers with per-paper terms."
        )
    required_licenses = tuple(dict.fromkeys(pack.license for pack in closure if pack.license))
    non_cc0_packs = tuple(pack for pack in closure if pack.license != PUBLIC_DOMAIN_LICENSE)
    area_count = sum(pack.node_count for pack in closure if pack.group == "taxonomy")
    stmt_count = sum(
        pack.node_count for pack in closure if pack.group in {"statements", "definitions"}
    )
    return ResolvedSeedPlan(
        pack_ids=tuple(pack.pack_id for pack in closure),
        auto_linked_map_ids=auto_maps,
        edge_count=sum(pack.edge_count for pack in closure),
        area_count=area_count,
        statement_count=stmt_count,
        estimated_bytes=sum(pack.total_bytes for pack in closure),
        estimated_tx_count=sum(pack.estimated_tx_count for pack in closure),
        required_licenses=required_licenses,
        non_cc0_packs=non_cc0_packs,
        warnings=tuple(warnings),
        missing_or_broken=missing_or_broken,
    )


def _empty_plan(*, missing_or_broken: tuple[str, ...] = ()) -> ResolvedSeedPlan:
    return ResolvedSeedPlan(
        pack_ids=(),
        auto_linked_map_ids=(),
        edge_count=0,
        area_count=0,
        statement_count=0,
        estimated_bytes=0,
        estimated_tx_count=0,
        required_licenses=(),
        non_cc0_packs=(),
        warnings=(),
        missing_or_broken=missing_or_broken,
    )
