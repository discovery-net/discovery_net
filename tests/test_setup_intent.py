"""Unit tests for intent-based seeding resolution and dynamic mapping-pack auto-linking."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from discovery_net.seeding import discover_seed_catalog
from discovery_net.setup.intent import (
    SeedIntent,
    intent_from_cli,
    intent_to_cli_flags,
    resolve_explicit_packs,
    resolve_seed_intent,
    split_license_badges,
)

_PACKS_ROOT = Path(__file__).resolve().parent.parent / "seed" / "packs"


def test_intent_validation_and_cli_roundtrip() -> None:
    with pytest.raises(ValidationError, match="include_formal_conjectures=True"):
        SeedIntent(include_cc_by_sa=True)
    with pytest.raises(ValidationError, match="include_formal_conjectures=True"):
        SeedIntent(include_arxiv_statements=True)

    for tax in ("none", "arxiv", "msc2020-l1", "msc2020-l2", "msc2020-l3"):
        for stmt in ("none", "fc", "fc+sa", "fc+arxiv", "all"):
            intent = intent_from_cli(taxonomy=tax, statements=stmt)
            assert intent_to_cli_flags(intent) == (tax, stmt)


def test_resolve_seed_intent_auto_links_matching_mappings_only() -> None:
    catalog = discover_seed_catalog(_PACKS_ROOT)

    empty = resolve_seed_intent(SeedIntent(), catalog)
    assert empty.pack_ids == ()
    assert empty.auto_linked_map_ids == ()
    assert empty.has_non_cc0_licenses is False

    arxiv_fc = resolve_seed_intent(
        SeedIntent(taxonomy="arxiv", include_formal_conjectures=True), catalog
    )
    assert set(arxiv_fc.pack_ids) == {"arxiv-math", "formal-conjectures"}
    assert arxiv_fc.auto_linked_map_ids == ()

    msc_fc = resolve_seed_intent(
        SeedIntent(taxonomy="msc2020_l2", include_formal_conjectures=True), catalog
    )
    assert msc_fc.auto_linked_map_ids == ("map-fc-msc2020-l1",)
    assert set(msc_fc.pack_ids) == {
        "msc2020-l1",
        "msc2020-l2",
        "formal-conjectures",
        "map-fc-msc2020-l1",
    }
    assert msc_fc.area_count == 63 + 534
    assert msc_fc.statement_count == 1844
    assert msc_fc.edge_count == 534 + 2366

    msc_fc_sa = resolve_seed_intent(
        SeedIntent(
            taxonomy="msc2020_l2",
            include_formal_conjectures=True,
            include_cc_by_sa=True,
        ),
        catalog,
    )
    assert set(msc_fc_sa.auto_linked_map_ids) == {"map-fc-msc2020-l1", "map-fc-sa-msc2020-l1"}
    assert msc_fc_sa.statement_count == 1844 + 938
    assert msc_fc_sa.edge_count == 534 + 2366 + 1121
    assert split_license_badges(msc_fc_sa.required_licenses) == (
        "Apache-2.0",
        "CC-BY-4.0",
        "CC-BY-SA-4.0",
        "CC-BY-NC-SA-4.0",
    )


def test_resolve_seed_intent_full_all_and_warnings() -> None:
    catalog = discover_seed_catalog(_PACKS_ROOT)
    full = resolve_seed_intent(
        SeedIntent(
            taxonomy="msc2020_l3",
            include_formal_conjectures=True,
            include_cc_by_sa=True,
            include_arxiv_statements=True,
        ),
        catalog,
    )
    assert set(full.auto_linked_map_ids) == {
        "map-fc-msc2020-l1",
        "map-fc-sa-msc2020-l1",
        "map-fc-arxiv-msc2020-l1",
    }
    assert any("6,100 topics" in w for w in full.warnings)
    assert any("per-paper terms" in w for w in full.warnings)

    explicit = resolve_explicit_packs(("formal-conjectures-arxiv",), catalog)
    assert explicit.pack_ids == ("formal-conjectures-arxiv",)
    assert explicit.statement_count == 2
    assert explicit.missing_or_broken == ()


def test_resolve_seed_intent_reports_missing_or_broken_separately(tmp_path: Path) -> None:
    empty_catalog = discover_seed_catalog(tmp_path)
    plan = resolve_seed_intent(SeedIntent(taxonomy="msc2020_l2"), empty_catalog)
    assert plan.pack_ids == ()
    assert len(plan.missing_or_broken) == 1
    assert "msc2020-l2" in plan.missing_or_broken[0]
    assert plan.warnings == ()
