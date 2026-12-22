"""Unit tests for intent-based seeding resolution and dynamic mapping-pack auto-linking."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from discovery_net.seeding import discover_seed_catalog
from discovery_net.setup.intent import (
    STATEMENTS_CLI_CHOICES,
    TAXONOMY_CLI_CHOICES,
    SeedIntent,
    intent_from_cli,
    intent_to_cli_flags,
    resolve_seed_intent,
)

_PACKS_ROOT = Path(__file__).resolve().parent.parent / "seed" / "packs"


def test_intent_validation_and_cli_roundtrip() -> None:
    with pytest.raises(ValidationError, match="include_formal_conjectures=True"):
        SeedIntent(include_cc_by_sa=True)
    with pytest.raises(ValidationError, match="include_formal_conjectures=True"):
        SeedIntent(include_arxiv_statements=True)

    assert STATEMENTS_CLI_CHOICES == ("none", "fc", "fc+sa", "fc+arxiv", "all")
    assert TAXONOMY_CLI_CHOICES == ("none", "arxiv", "msc2020-l1", "msc2020-l2", "msc2020-l3")
    for tax in TAXONOMY_CLI_CHOICES:
        for stmt in STATEMENTS_CLI_CHOICES:
            intent = intent_from_cli(taxonomy=tax, statements=stmt)
            assert intent_to_cli_flags(intent) == (tax, stmt)


def test_resolve_seed_intent_auto_links_matching_mappings_only() -> None:
    catalog = discover_seed_catalog(_PACKS_ROOT)

    assert resolve_seed_intent(SeedIntent(), catalog) == ()
    arxiv_fc = resolve_seed_intent(
        SeedIntent(taxonomy="arxiv", include_formal_conjectures=True), catalog
    )
    assert set(arxiv_fc) == {"arxiv-math", "formal-conjectures"}

    msc_fc = resolve_seed_intent(
        SeedIntent(taxonomy="msc2020_l2", include_formal_conjectures=True), catalog
    )
    assert set(msc_fc) == {
        "msc2020-l1",
        "msc2020-l2",
        "formal-conjectures",
        "map-fc-msc2020-l1",
    }
    assert msc_fc.index("msc2020-l1") < msc_fc.index("map-fc-msc2020-l1")


def test_resolve_seed_intent_links_only_selected_statement_sources() -> None:
    catalog = discover_seed_catalog(_PACKS_ROOT)
    msc_fc_sa = resolve_seed_intent(
        intent_from_cli(taxonomy="msc2020-l2", statements="fc+sa"), catalog
    )
    assert {pid for pid in msc_fc_sa if pid.startswith("map-")} == {
        "map-fc-msc2020-l1",
        "map-fc-sa-msc2020-l1",
    }
    full = resolve_seed_intent(intent_from_cli(taxonomy="msc2020-l3", statements="all"), catalog)
    assert {pid for pid in full if pid.startswith("map-")} == {
        "map-fc-msc2020-l1",
        "map-fc-sa-msc2020-l1",
        "map-fc-arxiv-msc2020-l1",
    }


def test_resolve_seed_intent_rejects_missing_and_broken_packs(tmp_path: Path) -> None:
    intent = SeedIntent(taxonomy="msc2020_l2")
    with pytest.raises(FileNotFoundError, match="msc2020-l2"):
        resolve_seed_intent(intent, discover_seed_catalog(tmp_path))
    (tmp_path / "msc2020-l2").mkdir()
    with pytest.raises(FileNotFoundError, match=r"missing manifest\.json"):
        resolve_seed_intent(intent, discover_seed_catalog(tmp_path))
