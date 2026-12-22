"""Fast, zero-corpus-parse discovery catalog for versioned seed packs.

Reads only ``manifest.json``, file sizes/line counts, and at most line 1 of
``nodes.jsonl`` per pack directory so interactive wizards and preflight checks
stay fast even on large statement corpora. Malformed packs are surfaced with a
per-pack ``disabled_reason`` rather than aborting catalog discovery.
"""

from __future__ import annotations

import json
import math
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from typing import Final, Literal

from pydantic import ValidationError

from discovery_net.seeding.loader import license_allowed
from discovery_net.seeding.models import SeedManifest

type SeedPackGroup = Literal["taxonomy", "definitions", "statements", "mappings", "other"]

_PUBLIC_DOMAIN_LICENSE: Final[str] = "CC0-1.0"
_MAX_ARTIFACTS_PER_TX: Final[int] = 256
_MAX_BYTES_PER_TX: Final[int] = 512 * 1024
_MAX_NOTICE_BYTES: Final[int] = 64 * 1024


@dataclass(frozen=True, slots=True)
class _NodeScan:
    count: int
    total_bytes: int
    first_kind: str | None
    has_lean: bool
    error: str | None = None


@dataclass(frozen=True, slots=True)
class _RawPack:
    pack_id: str
    pack_dir: Path
    license: str
    depends_on: tuple[str, ...]
    group: SeedPackGroup
    node_count: int
    edge_count: int
    total_bytes: int
    has_lean: bool
    disabled_reason: str | None = None


@dataclass(frozen=True, slots=True)
class SeedPackSummary:
    """Lightweight metadata and transitive closure summary for one seed pack."""

    pack_id: str
    pack_dir: Path
    license: str
    depends_on: tuple[str, ...]
    transitive_depends_on: tuple[str, ...]
    transitive_licenses: tuple[str, ...]
    group: SeedPackGroup
    node_count: int
    edge_count: int
    total_bytes: int
    has_lean: bool
    disabled_reason: str | None = None

    @property
    def estimated_tx_count(self) -> int:
        """Estimate CometBFT transaction chunks required for this pack alone."""
        node_txs = (
            max(
                math.ceil(self.node_count / _MAX_ARTIFACTS_PER_TX),
                math.ceil(self.total_bytes / _MAX_BYTES_PER_TX),
            )
            if self.node_count > 0
            else 0
        )
        edge_txs = math.ceil(self.edge_count / _MAX_ARTIFACTS_PER_TX) if self.edge_count > 0 else 0
        return node_txs + edge_txs

    @property
    def license_path(self) -> Path | None:
        """Return the pack's ``LICENSE`` file path when present."""
        candidate = self.pack_dir / "LICENSE"
        return candidate if candidate.is_file() else None

    @property
    def notice_path(self) -> Path | None:
        """Return the pack's ``NOTICE`` file path when present."""
        candidate = self.pack_dir / "NOTICE"
        return candidate if candidate.is_file() else None

    @property
    def is_public_domain(self) -> bool:
        """Return whether this pack and all transitive dependencies are strictly CC0-1.0."""
        return self.disabled_reason is None and all(
            lic == _PUBLIC_DOMAIN_LICENSE for lic in self.transitive_licenses
        )

    def read_notice(self) -> str | None:
        """Read verbatim ``NOTICE`` text bounded to 64 KiB, or ``None`` if absent."""
        path = self.notice_path
        if path is None:
            return None
        try:
            raw = path.read_bytes()
        except OSError:
            return None
        truncated = raw[:_MAX_NOTICE_BYTES]
        text = truncated.decode("utf-8", errors="replace").strip()
        return text or None


@dataclass(frozen=True, slots=True)
class SeedCatalog:
    """Discovered seed packs under one directory with closure and license queries."""

    packs_root: Path
    packs: tuple[SeedPackSummary, ...]

    def by_id(self, pack_id: str) -> SeedPackSummary | None:
        """Look up one pack summary by ``pack_id``."""
        for pack in self.packs:
            if pack.pack_id == pack_id:
                return pack
        return None

    def lock_reason(self, pack_id: str, allowed_licenses: Collection[str]) -> str | None:
        """Return why ``pack_id`` cannot be selected under ``allowed_licenses``, or ``None``."""
        pack = self.by_id(pack_id)
        if pack is None:
            return f"unknown pack {pack_id!r}"
        if pack.disabled_reason is not None:
            return pack.disabled_reason
        if not license_allowed(pack.license, allowed_licenses):
            return f"requires {pack.license}"
        return self._dependency_lock_reason(pack, allowed_licenses)

    def _dependency_lock_reason(
        self, pack: SeedPackSummary, allowed_licenses: Collection[str]
    ) -> str | None:
        for dep_id in pack.transitive_depends_on:
            dep = self.by_id(dep_id)
            if dep is None:
                return f"missing dependency {dep_id!r}"
            if dep.disabled_reason is not None:
                return f"dependency {dep_id!r}: {dep.disabled_reason}"
            if not license_allowed(dep.license, allowed_licenses):
                return f"depends on {dep_id} ({dep.license})"
        return None

    def resolve_closure(self, pack_ids: Sequence[str]) -> tuple[SeedPackSummary, ...]:
        """Return ``pack_ids`` plus transitive dependencies in topological order."""
        by_id = {pack.pack_id: pack for pack in self.packs}
        included: dict[str, SeedPackSummary] = {}
        pending = list(pack_ids)
        while pending:
            pid = pending.pop()
            if pid in included:
                continue
            summary = by_id.get(pid)
            if summary is None:
                raise ValueError(f"unknown seed pack: {pid!r}")
            if summary.disabled_reason is not None:
                raise ValueError(f"seed pack {pid!r} is unavailable: {summary.disabled_reason}")
            included[pid] = summary
            pending.extend(dep for dep in summary.depends_on if dep not in included)

        sorter: TopologicalSorter[str] = TopologicalSorter()
        for pid, summary in sorted(included.items()):
            sorter.add(pid, *summary.depends_on)
        try:
            return tuple(included[pid] for pid in sorter.static_order())
        except CycleError as error:
            raise ValueError(f"seed pack dependency cycle: {error}") from error


def discover_seed_catalog(packs_root: Path) -> SeedCatalog:
    """Scan ``packs_root`` and summarize every pack directory without full JSONL parsing."""
    if not packs_root.is_dir():
        return SeedCatalog(packs_root=packs_root, packs=())
    raw_packs: dict[str, _RawPack] = {}
    for entry in sorted(packs_root.iterdir(), key=lambda item: item.name):
        if entry.name.startswith(".") or not entry.is_dir():
            continue
        raw = _inspect_pack_dir(entry)
        raw_packs[raw.pack_id] = raw
    summaries = tuple(_finalize_summary(raw, raw_packs) for _, raw in sorted(raw_packs.items()))
    return SeedCatalog(packs_root=packs_root, packs=summaries)


def _count_non_blank_lines(path: Path) -> tuple[int, bytes | None]:
    count = 0
    first_line: bytes | None = None
    with path.open("rb") as stream:
        for raw_line in (line for line in stream if line.strip()):
            count += 1
            first_line = raw_line if first_line is None else first_line
    return count, first_line


def _scan_nodes_file(nodes_path: Path) -> _NodeScan:
    if not nodes_path.is_file():
        return _NodeScan(count=0, total_bytes=0, first_kind=None, has_lean=False)
    try:
        total_bytes = nodes_path.stat().st_size
        count, first_line = _count_non_blank_lines(nodes_path)
    except OSError as error:
        return _NodeScan(count=0, total_bytes=0, first_kind=None, has_lean=False, error=str(error))
    if first_line is None:
        return _NodeScan(count=0, total_bytes=total_bytes, first_kind=None, has_lean=False)
    return _parse_first_node(first_line, count=count, total_bytes=total_bytes)


def _parse_first_node(first_line: bytes, *, count: int, total_bytes: int) -> _NodeScan:
    try:
        decoded: object = json.loads(first_line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        return _NodeScan(
            count=count,
            total_bytes=total_bytes,
            first_kind=None,
            has_lean=False,
            error=f"malformed nodes.jsonl: {error}",
        )
    # lint-reason: untrusted JSONL disk boundary
    if not isinstance(decoded, dict):
        return _NodeScan(
            count=count,
            total_bytes=total_bytes,
            first_kind=None,
            has_lean=False,
            error="malformed nodes.jsonl: expected JSON object on line 1",
        )
    raw_kind: object = decoded.get("kind")
    # lint-reason: untrusted JSONL disk boundary
    first_kind = raw_kind if isinstance(raw_kind, str) else "mathematical_area"
    return _NodeScan(
        count=count,
        total_bytes=total_bytes,
        first_kind=first_kind,
        has_lean=decoded.get("lean") is not None,
    )


def _count_edges_file(edges_path: Path) -> tuple[int, int]:
    if not edges_path.is_file():
        return 0, 0
    try:
        total_bytes = edges_path.stat().st_size
        count, _ = _count_non_blank_lines(edges_path)
        return count, total_bytes
    except OSError:
        return 0, 0


def _classify_group(node_scan: _NodeScan, edge_count: int) -> SeedPackGroup:
    if node_scan.count == 0 and edge_count > 0:
        return "mappings"
    if node_scan.first_kind == "claim":
        return "statements"
    if node_scan.first_kind == "definition":
        return "definitions"
    if node_scan.first_kind == "mathematical_area":
        return "taxonomy"
    return "other"


def _inspect_pack_dir(pack_dir: Path) -> _RawPack:
    pack_id = pack_dir.name
    manifest_path = pack_dir / "manifest.json"
    if not manifest_path.is_file():
        return _disabled_raw(pack_dir, "missing manifest.json")
    try:
        manifest = SeedManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
        if manifest.pack_id != pack_id:
            return _disabled_raw(
                pack_dir,
                f"manifest pack_id {manifest.pack_id!r} does not match directory {pack_id!r}",
            )
        # Validate SPDX expression syntax upfront without accepting anything.
        license_allowed(manifest.license, ())
    except (OSError, UnicodeDecodeError, ValidationError, ValueError) as error:
        return _disabled_raw(pack_dir, f"invalid manifest.json: {error}")

    node_scan = _scan_nodes_file(pack_dir / "nodes.jsonl")
    edge_count, edge_bytes = _count_edges_file(pack_dir / "edges.jsonl")
    return _RawPack(
        pack_id=pack_id,
        pack_dir=pack_dir,
        license=manifest.license,
        depends_on=manifest.depends_on,
        group=_classify_group(node_scan, edge_count),
        node_count=node_scan.count,
        edge_count=edge_count,
        total_bytes=node_scan.total_bytes + edge_bytes,
        has_lean=node_scan.has_lean,
        disabled_reason=node_scan.error,
    )


def _disabled_raw(pack_dir: Path, reason: str) -> _RawPack:
    return _RawPack(
        pack_id=pack_dir.name,
        pack_dir=pack_dir,
        license="",
        depends_on=(),
        group="other",
        node_count=0,
        edge_count=0,
        total_bytes=0,
        has_lean=False,
        disabled_reason=reason,
    )


def _finalize_summary(raw: _RawPack, raw_packs: Mapping[str, _RawPack]) -> SeedPackSummary:
    if raw.disabled_reason is not None:
        return _summary_from_raw(raw, transitive_deps=(), transitive_licenses=())
    ordered, error = _resolve_raw_closure(raw.pack_id, raw_packs)
    if error is not None:
        return _summary_from_raw(
            raw,
            transitive_deps=(),
            transitive_licenses=(raw.license,) if raw.license else (),
            disabled_reason=error,
        )
    transitive_deps = tuple(pid for pid in ordered if pid != raw.pack_id)
    transitive_licenses = tuple(dict.fromkeys(raw_packs[pid].license for pid in ordered))
    return _summary_from_raw(
        raw,
        transitive_deps=transitive_deps,
        transitive_licenses=transitive_licenses,
    )


def _summary_from_raw(
    raw: _RawPack,
    *,
    transitive_deps: tuple[str, ...],
    transitive_licenses: tuple[str, ...],
    disabled_reason: str | None = None,
) -> SeedPackSummary:
    return SeedPackSummary(
        pack_id=raw.pack_id,
        pack_dir=raw.pack_dir,
        license=raw.license,
        depends_on=raw.depends_on,
        transitive_depends_on=transitive_deps,
        transitive_licenses=transitive_licenses,
        group=raw.group,
        node_count=raw.node_count,
        edge_count=raw.edge_count,
        total_bytes=raw.total_bytes,
        has_lean=raw.has_lean,
        disabled_reason=disabled_reason if disabled_reason is not None else raw.disabled_reason,
    )


def _resolve_raw_closure(
    root_id: str, raw_packs: Mapping[str, _RawPack]
) -> tuple[tuple[str, ...], str | None]:
    visited: dict[str, _RawPack] = {}
    pending = [root_id]
    while pending:
        current = pending.pop()
        if current in visited:
            continue
        item = raw_packs.get(current)
        if item is None:
            return (), f"missing dependency {current!r}"
        if item.disabled_reason is not None:
            return (), f"dependency {current!r} unavailable: {item.disabled_reason}"
        visited[current] = item
        pending.extend(dep for dep in item.depends_on if dep not in visited)

    sorter: TopologicalSorter[str] = TopologicalSorter()
    for pid, item in sorted(visited.items()):
        sorter.add(pid, *item.depends_on)
    try:
        return tuple(sorter.static_order()), None
    except CycleError as error:
        return (), f"dependency cycle: {error}"
