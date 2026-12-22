"""Acceptance tests for ``discovery_net.seeding.catalog`` and unified license matching."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from discovery_net.seeding import (
    check_seed_licenses,
    discover_seed_catalog,
    license_allowed,
    load_seed_packs,
    parse_spdx_terms,
    select_seed_packs,
)
from discovery_net.wire import load_ed25519_private_key
from discovery_net.wire.keys import _MAX_PRIVATE_KEY_BYTES

_PACKS_ROOT = Path(__file__).resolve().parent.parent / "seed" / "packs"


def _write_manifest(pack_dir: Path, payload: dict[str, object]) -> None:
    pack_dir.mkdir(parents=True, exist_ok=True)
    (pack_dir / "manifest.json").write_text(json.dumps(payload), encoding="utf-8")


def test_discover_seed_catalog_committed_mappings_and_closures() -> None:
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
    assert [p.pack_id for p in catalog.resolve_closure(("msc2020-l3",))] == [
        "msc2020-l1",
        "msc2020-l2",
        "msc2020-l3",
    ]
    assert not by_id["formal-conjectures"].is_mapping
    assert by_id["map-fc-msc2020-l1"].is_mapping
    map_closure = catalog.resolve_closure(("map-fc-msc2020-l1",))
    assert {p.pack_id for p in map_closure} == {
        "formal-conjectures",
        "msc2020-l1",
        "map-fc-msc2020-l1",
    }


def test_arxiv_statement_pack_retains_license_and_attribution() -> None:
    pack = _PACKS_ROOT / "formal-conjectures-arxiv"
    assert (pack / "LICENSE").is_file()
    assert "per-paper license terms" in (pack / "NOTICE").read_text(encoding="utf-8")


def test_catalog_detects_edge_only_packs_and_rejects_bad_licenses(tmp_path: Path) -> None:
    links = tmp_path / "links"
    _write_manifest(links, {"schema_version": 1, "pack_id": "links", "license": "CC0-1.0"})
    (links / "nodes.jsonl").write_text("  \n", encoding="utf-8")
    (links / "edges.jsonl").write_text('\n{"from_id":"a:1","to_id":"a:2"}\n', encoding="utf-8")
    _write_manifest(
        tmp_path / "bad-license",
        {"schema_version": 1, "pack_id": "bad-license", "license": "AND"},
    )

    by_id = {pack.pack_id: pack for pack in discover_seed_catalog(tmp_path).packs}
    assert by_id["links"].is_mapping
    assert "malformed SPDX" in (by_id["bad-license"].disabled_reason or "")


def test_discover_seed_catalog_handles_malformed_and_missing_packs(tmp_path: Path) -> None:
    assert discover_seed_catalog(tmp_path / "does-not-exist").packs == ()

    packs_root = tmp_path / "packs"
    (packs_root / "no-manifest").mkdir(parents=True)
    (packs_root / "bad-json").mkdir()
    (packs_root / "bad-json" / "manifest.json").write_text("{not-json", encoding="utf-8")
    _write_manifest(
        packs_root / "bad-dep",
        {"schema_version": 1, "pack_id": "bad-dep", "license": "CC0-1.0", "depends_on": ["gone"]},
    )
    _write_manifest(
        packs_root / "depends-on-broken",
        {
            "schema_version": 1,
            "pack_id": "depends-on-broken",
            "license": "CC0-1.0",
            "depends_on": ["no-manifest"],
        },
    )
    for a, b in (("cyc-a", "cyc-b"), ("cyc-b", "cyc-a")):
        _write_manifest(
            packs_root / a,
            {"schema_version": 1, "pack_id": a, "license": "CC0-1.0", "depends_on": [b]},
        )

    catalog = discover_seed_catalog(packs_root)
    by_id = {pack.pack_id: pack for pack in catalog.packs}
    assert by_id["no-manifest"].disabled_reason == "missing manifest.json"
    assert "invalid manifest.json" in (by_id["bad-json"].disabled_reason or "")
    with pytest.raises(ValueError, match="missing dependency 'gone'"):
        catalog.resolve_closure(("bad-dep",))
    with pytest.raises(ValueError, match="no-manifest"):
        catalog.resolve_closure(("depends-on-broken",))
    with pytest.raises(ValueError, match="cycle"):
        catalog.resolve_closure(("cyc-a",))


def test_discover_seed_catalog_fails_closed_on_bad_node_kind(tmp_path: Path) -> None:
    packs_root = tmp_path / "packs"
    default_kind = packs_root / "default-kind"
    _write_manifest(
        default_kind, {"schema_version": 1, "pack_id": "default-kind", "license": "CC0-1.0"}
    )
    (default_kind / "nodes.jsonl").write_text(
        json.dumps({"logical_id": "demo:1", "title": "Algebra", "body": "Area."}) + "\n",
        encoding="utf-8",
    )

    for name, bad_kind in (("int-kind", 123), ("null-kind", None), ("unknown-kind", "bogus")):
        pack_dir = packs_root / name
        _write_manifest(pack_dir, {"schema_version": 1, "pack_id": name, "license": "CC0-1.0"})
        (pack_dir / "nodes.jsonl").write_text(
            json.dumps({"logical_id": "demo:1", "title": "T", "body": "B", "kind": bad_kind})
            + "\n",
            encoding="utf-8",
        )

    by_id = {pack.pack_id: pack for pack in discover_seed_catalog(packs_root).packs}
    assert by_id["default-kind"].disabled_reason is None
    assert not by_id["default-kind"].is_mapping
    for name in ("int-kind", "null-kind", "unknown-kind"):
        assert "malformed nodes.jsonl" in (by_id[name].disabled_reason or "")


def test_discover_seed_catalog_fails_closed_on_unreadable_edges(tmp_path: Path) -> None:
    packs_root = tmp_path / "packs"
    dir_edges = packs_root / "dir-edges"
    _write_manifest(dir_edges, {"schema_version": 1, "pack_id": "dir-edges", "license": "CC0-1.0"})
    (dir_edges / "edges.jsonl").mkdir()

    chmod_pack = packs_root / "chmod-edges"
    _write_manifest(
        chmod_pack, {"schema_version": 1, "pack_id": "chmod-edges", "license": "CC0-1.0"}
    )
    unreadable_edges = chmod_pack / "edges.jsonl"
    unreadable_edges.write_text('{"from_id":"a:1","to_id":"a:2"}\n', encoding="utf-8")

    chmod_applied = os.name == "posix" and os.geteuid() != 0
    if chmod_applied:
        unreadable_edges.chmod(0o000)
    try:
        by_id = {pack.pack_id: pack for pack in discover_seed_catalog(packs_root).packs}
    finally:
        if chmod_applied:
            unreadable_edges.chmod(0o600)

    assert "edges.jsonl" in (by_id["dir-edges"].disabled_reason or "")
    if chmod_applied:
        assert "edges.jsonl" in (by_id["chmod-edges"].disabled_reason or "")


def test_unified_license_matching_parity_across_loader_and_seed_gate() -> None:
    assert parse_spdx_terms("Apache-2.0 AND CC-BY-4.0") == ("Apache-2.0", "CC-BY-4.0")
    with pytest.raises(ValueError, match="malformed SPDX"):
        parse_spdx_terms("AND")

    assert license_allowed("Apache-2.0 AND CC-BY-4.0", {"Apache-2.0 AND CC-BY-4.0"}) is True
    assert license_allowed("Apache-2.0 AND CC-BY-4.0", {"Apache-2.0", "CC-BY-4.0"}) is True
    assert license_allowed("Apache-2.0 AND CC-BY-4.0", {"CC-BY-4.0 AND Apache-2.0"}) is True
    assert license_allowed("Apache-2.0 AND CC-BY-NC-SA-4.0", {"Apache-2.0"}) is False
    assert license_allowed("CC-BY-NC-SA-4.0", {"Apache-2.0"}) is False
    assert license_allowed("Apache-2.0 AND CC-BY-SA-4.0", {"Apache-2.0 AND CC-BY-4.0"}) is False
    assert license_allowed("MIT", {"MIT OR Apache-2.0"}) is False

    fc_arxiv = load_seed_packs(_PACKS_ROOT, ("formal-conjectures-arxiv",))
    check_seed_licenses(fc_arxiv, frozenset({"Apache-2.0 AND CC-BY-4.0"}))
    check_seed_licenses(fc_arxiv, ("Apache-2.0", "CC-BY-4.0"))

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


def test_load_ed25519_private_key_hygiene_and_toctou_size_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    good = tmp_path / "good.pem"
    good.write_bytes(pem)
    good.chmod(0o600)
    loaded = load_ed25519_private_key(good)
    assert loaded.public_key().public_bytes_raw() == key.public_key().public_bytes_raw()

    link = tmp_path / "link.pem"
    link.symlink_to(good)
    with pytest.raises(ValueError, match="symlink"):
        load_ed25519_private_key(link)
    with pytest.raises(ValueError, match="regular file"):
        load_ed25519_private_key(tmp_path)
    if os.name == "posix":
        loose = tmp_path / "loose.pem"
        loose.write_bytes(pem)
        loose.chmod(0o644)
        with pytest.raises(ValueError, match="overly permissive"):
            load_ed25519_private_key(loose)

    oversized = tmp_path / "big.pem"
    oversized.write_bytes(b"x" * (_MAX_PRIVATE_KEY_BYTES + 1))
    oversized.chmod(0o600)
    with pytest.raises(ValueError, match="exceeds"):
        load_ed25519_private_key(oversized)

    real_fstat = os.fstat
    monkeypatch.setattr(
        os,
        "fstat",
        lambda fd: type("_Stat", (), {"st_mode": real_fstat(fd).st_mode, "st_size": 64})(),
    )
    with pytest.raises(ValueError, match="exceeds"):
        load_ed25519_private_key(oversized)
