"""Acceptance tests for ``discovery_net.seeding.catalog`` and unified license matching."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from discovery_net.seeding import (
    discover_seed_catalog,
    license_allowed,
    load_seed_packs,
    select_seed_packs,
)
from discovery_net.setup.seeding_targets import check_seed_licenses

_PACKS_ROOT = Path(__file__).resolve().parent.parent / "seed" / "packs"


def test_discover_seed_catalog_committed_packs_counts_groups_and_closures() -> None:
    catalog = discover_seed_catalog(_PACKS_ROOT)
    by_id = {pack.pack_id: pack for pack in catalog.packs}

    assert set(by_id) == {
        "arxiv-math",
        "msc2020-l1",
        "msc2020-l2",
        "msc2020-l3",
        "formal-conjectures",
        "formal-conjectures-cc-by-sa",
        "formal-conjectures-arxiv",
        "map-fc-msc2020-l1",
        "map-fc-sa-msc2020-l1",
        "map-fc-arxiv-msc2020-l1",
    }
    assert by_id["arxiv-math"].group == "taxonomy"
    assert by_id["arxiv-math"].node_count == 32
    assert by_id["arxiv-math"].edge_count == 0
    assert by_id["arxiv-math"].is_public_domain is True
    assert by_id["arxiv-math"].has_lean is False

    assert by_id["msc2020-l3"].node_count == 5503
    assert by_id["msc2020-l3"].edge_count == 5503
    assert by_id["msc2020-l3"].transitive_depends_on == ("msc2020-l1", "msc2020-l2")

    assert by_id["formal-conjectures"].group == "statements"
    assert by_id["formal-conjectures"].node_count == 1844
    assert by_id["formal-conjectures"].has_lean is True
    assert by_id["formal-conjectures"].estimated_tx_count >= 12

    mapping = by_id["map-fc-msc2020-l1"]
    assert mapping.group == "mappings"
    assert mapping.node_count == 0
    assert mapping.edge_count == 2366
    assert set(mapping.transitive_depends_on) == {"formal-conjectures", "msc2020-l1"}
    assert set(mapping.transitive_licenses) == {"Apache-2.0 AND CC-BY-4.0", "CC-BY-NC-SA-4.0"}


def test_catalog_transitive_lock_reasons_and_verbatim_notice() -> None:
    catalog = discover_seed_catalog(_PACKS_ROOT)
    permissive = frozenset({"CC0-1.0", "Apache-2.0", "CC-BY-4.0"})

    assert catalog.lock_reason("arxiv-math", frozenset({"CC0-1.0"})) is None
    assert catalog.lock_reason("formal-conjectures", permissive) is None
    assert catalog.lock_reason("formal-conjectures-cc-by-sa", permissive) == (
        "requires Apache-2.0 AND CC-BY-SA-4.0"
    )
    assert catalog.lock_reason("map-fc-msc2020-l1", permissive) == (
        "depends on msc2020-l1 (CC-BY-NC-SA-4.0)"
    )

    fc_arxiv = catalog.by_id("formal-conjectures-arxiv")
    assert fc_arxiv is not None
    assert fc_arxiv.license_path is not None and fc_arxiv.license_path.is_file()
    notice = fc_arxiv.read_notice()
    assert notice is not None
    assert "per-paper license terms" in notice


def test_discover_seed_catalog_handles_malformed_and_missing_packs(tmp_path: Path) -> None:
    empty = discover_seed_catalog(tmp_path / "does-not-exist")
    assert empty.packs == ()

    packs_root = tmp_path / "packs"
    (packs_root / "no-manifest").mkdir(parents=True)
    (packs_root / "bad-json").mkdir()
    (packs_root / "bad-json" / "manifest.json").write_text("{not-json", encoding="utf-8")

    (packs_root / "bad-dep").mkdir()
    (packs_root / "bad-dep" / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "pack_id": "bad-dep",
                "license": "CC0-1.0",
                "depends_on": ["gone"],
            }
        ),
        encoding="utf-8",
    )

    for a, b in (("cyc-a", "cyc-b"), ("cyc-b", "cyc-a")):
        (packs_root / a).mkdir()
        (packs_root / a / "manifest.json").write_text(
            json.dumps(
                {"schema_version": 1, "pack_id": a, "license": "CC0-1.0", "depends_on": [b]}
            ),
            encoding="utf-8",
        )

    catalog = discover_seed_catalog(packs_root)
    by_id = {pack.pack_id: pack for pack in catalog.packs}
    assert by_id["no-manifest"].disabled_reason == "missing manifest.json"
    assert by_id["bad-json"].disabled_reason is not None
    assert "invalid manifest.json" in by_id["bad-json"].disabled_reason
    assert by_id["bad-dep"].disabled_reason == "missing dependency 'gone'"
    assert by_id["cyc-a"].disabled_reason is not None
    assert "cycle" in by_id["cyc-a"].disabled_reason


def test_unified_license_matching_parity_across_loader_and_seed_gate() -> None:
    assert license_allowed("Apache-2.0 AND CC-BY-4.0", {"Apache-2.0 AND CC-BY-4.0"}) is True
    assert license_allowed("Apache-2.0 AND CC-BY-4.0", {"Apache-2.0", "CC-BY-4.0"}) is True
    assert license_allowed("Apache-2.0 AND CC-BY-4.0", {"CC-BY-4.0 AND Apache-2.0"}) is True
    assert license_allowed("Apache-2.0 AND CC-BY-NC-SA-4.0", {"Apache-2.0"}) is False
    assert license_allowed("CC-BY-NC-SA-4.0", {"Apache-2.0"}) is False
    assert license_allowed("Apache-2.0 AND CC-BY-SA-4.0", {"Apache-2.0 AND CC-BY-4.0"}) is False
    assert license_allowed("MIT", {"MIT OR Apache-2.0"}) is False

    fc_arxiv = load_seed_packs(_PACKS_ROOT, ("formal-conjectures-arxiv",))
    check_seed_licenses(fc_arxiv, frozenset({"Apache-2.0 AND CC-BY-4.0"}))
    check_seed_licenses(fc_arxiv, frozenset({"Apache-2.0", "CC-BY-4.0"}))

    selected_expr = select_seed_packs(
        _PACKS_ROOT,
        ("formal-conjectures-arxiv",),
        allowed_licenses={"Apache-2.0 AND CC-BY-4.0"},
    )
    selected_terms = select_seed_packs(
        _PACKS_ROOT,
        ("formal-conjectures-arxiv",),
        allowed_licenses={"Apache-2.0", "CC-BY-4.0"},
    )
    assert [p.manifest.pack_id for p in selected_expr] == ["formal-conjectures-arxiv"]
    assert [p.manifest.pack_id for p in selected_terms] == ["formal-conjectures-arxiv"]

    msc = load_seed_packs(_PACKS_ROOT, ("msc2020-l1",))
    with pytest.raises(ValueError, match=r"CC-BY-NC-SA-4\.0"):
        check_seed_licenses(msc, frozenset({"Apache-2.0"}))
    with pytest.raises(ValueError, match=r"Apache-2\.0 AND CC-BY-4\.0"):
        check_seed_licenses(fc_arxiv, frozenset({"Apache-2.0"}))
