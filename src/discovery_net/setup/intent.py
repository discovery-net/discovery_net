"""Resolve setup flags into seed packs, their dependencies and applicable mappings.

The saved intent uses stable taxonomy names. The CLI spells them with hyphens
and lets operators choose statements without knowing individual pack IDs.
"""

from __future__ import annotations

from typing import Final, Literal, Self

from pydantic import BaseModel, model_validator

from discovery_net.seeding import SeedCatalog

type TaxonomyChoice = Literal["none", "arxiv", "msc2020_l1", "msc2020_l2", "msc2020_l3"]

_TAXONOMY_PACK_MAP: Final[dict[TaxonomyChoice, str | None]] = {
    "none": None,
    "arxiv": "arxiv-math",
    "msc2020_l1": "msc2020-l1",
    "msc2020_l2": "msc2020-l2",
    "msc2020_l3": "msc2020-l3",
}
_TAXONOMY_CLI_MAP: Final[dict[str, TaxonomyChoice]] = {
    choice.replace("_", "-"): choice for choice in _TAXONOMY_PACK_MAP
}
TAXONOMY_CLI_CHOICES: Final[tuple[str, ...]] = tuple(_TAXONOMY_CLI_MAP)
STATEMENTS_CLI_CHOICES: Final[tuple[str, ...]] = ("none", "fc", "fc+sa", "fc+arxiv", "all")


class SeedIntent(BaseModel, extra="forbid", frozen=True):
    """High-level user intent describing what mathematical knowledge to seed."""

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


def resolve_seed_intent(intent: SeedIntent, catalog: SeedCatalog) -> tuple[str, ...]:
    """Return the ordered pack IDs for a selection, including applicable mappings.

    An edge-only pack is included when its declared dependencies are already
    present in the selection's dependency closure.

    Raises:
        FileNotFoundError: If a requested pack is missing or unavailable.
    """
    roots = _root_packs_for_intent(intent)
    try:
        closure = catalog.resolve_closure(roots)
    except ValueError as error:
        raise FileNotFoundError(
            f"Cannot select seed packs in {catalog.packs_root}: {error}"
        ) from error
    selected = {pack.pack_id for pack in closure}
    mappings = tuple(
        pack.pack_id
        for pack in catalog.packs
        if pack.is_mapping
        and pack.disabled_reason is None
        and pack.depends_on
        and selected.issuperset(pack.depends_on)
    )
    if mappings:
        closure = catalog.resolve_closure((*roots, *mappings))
    return tuple(pack.pack_id for pack in closure)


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
    tax_cli = intent.taxonomy.replace("_", "-")
    if not intent.include_formal_conjectures:
        return tax_cli, "none"
    if intent.include_cc_by_sa and intent.include_arxiv_statements:
        return tax_cli, "all"
    if intent.include_cc_by_sa:
        return tax_cli, "fc+sa"
    if intent.include_arxiv_statements:
        return tax_cli, "fc+arxiv"
    return tax_cli, "fc"


def _root_packs_for_intent(intent: SeedIntent) -> list[str]:
    roots: list[str] = []
    tax_pack = _TAXONOMY_PACK_MAP[intent.taxonomy]
    if tax_pack is not None:
        roots.append(tax_pack)
    if intent.include_formal_conjectures:
        roots.append("formal-conjectures")
    if intent.include_cc_by_sa:
        roots.append("formal-conjectures-cc-by-sa")
    if intent.include_arxiv_statements:
        roots.append("formal-conjectures-arxiv")
    return roots
