"""Fast, zero-corpus-parse discovery catalog for versioned seed packs.

Reads only ``manifest.json``, file sizes/line counts, and at most line 1 of
``nodes.jsonl`` per pack directory so interactive wizards and preflight checks
stay fast even on large statement corpora. Malformed packs are surfaced with a
per-pack ``disabled_reason`` rather than aborting catalog discovery.
"""

from __future__ import annotations

import json
import math
from collections.abc import Sequence
from dataclasses import dataclass, replace
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from typing import Final, Literal

from pydantic import ValidationError

from discovery_net.seeding.loader import parse_spdx_terms
from discovery_net.seeding.models import SeedManifest

type SeedPackGroup = Literal["taxonomy", "definitions", "statements", "mappings", "other"]

_MAX_ARTIFACTS_PER_TX: Final[int] = 256
_MAX_BYTES_PER_TX: Final[int] = 512 * 1024
_MAX_NOTICE_BYTES: Final[int] = 64 * 1024
_VALID_NODE_KINDS: Final[frozenset[str]] = frozenset({"mathematical_area", "definition", "claim"})


@dataclass(frozen=True, slots=True)
class _NodeScan:
    count: int
    total_bytes: int
    first_kind: str | None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class _EdgeScan:
    count: int
    total_bytes: int
    error: str | None = None


@dataclass(frozen=True, slots=True)
class SeedPackSummary:
    """Lightweight metadata summary for one seed pack."""

    pack_id: str
    pack_dir: Path
    license: str
    depends_on: tuple[str, ...]
    group: SeedPackGroup
    node_count: int
    edge_count: int
    total_bytes: int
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

    def read_notice(self) -> str | None:
        """Read verbatim ``NOTICE`` text bounded to 64 KiB, or ``None`` if absent.

        Raises:
            OSError: If ``NOTICE`` is present (including unreadable files, directories,
                or broken symlinks) and cannot be read.
        """
        path = self.pack_dir / "NOTICE"
        try:
            path.lstat()
        except FileNotFoundError:
            return None
        with path.open("rb") as stream:
            raw = stream.read(_MAX_NOTICE_BYTES)
        text = raw.decode("utf-8", errors="replace").strip()
        return text or None


@dataclass(frozen=True, slots=True)
class SeedCatalog:
    """Discovered seed packs under one directory with closure queries."""

    packs_root: Path
    packs: tuple[SeedPackSummary, ...]

    def by_id(self, pack_id: str) -> SeedPackSummary | None:
        """Look up one pack summary by ``pack_id``."""
        for pack in self.packs:
            if pack.pack_id == pack_id:
                return pack
        return None

    def resolve_closure(self, pack_ids: Sequence[str]) -> tuple[SeedPackSummary, ...]:
        """Return ``pack_ids`` plus transitive dependencies in topological order."""
        by_id = {pack.pack_id: pack for pack in self.packs}
        requested = set(pack_ids)
        included: dict[str, SeedPackSummary] = {}
        pending = list(pack_ids)
        while pending:
            pid = pending.pop()
            if pid in included:
                continue
            summary = _require_available_summary(pid, by_id, requested)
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
    scanned = tuple(
        _inspect_pack_dir(entry)
        for entry in sorted(packs_root.iterdir(), key=lambda item: item.name)
        if not entry.name.startswith(".") and entry.is_dir()
    )
    provisional = SeedCatalog(packs_root=packs_root, packs=scanned)
    finalized = tuple(_validate_pack_dependencies(summary, provisional) for summary in scanned)
    return SeedCatalog(packs_root=packs_root, packs=finalized)


def _require_available_summary(
    pid: str,
    by_id: dict[str, SeedPackSummary],
    requested: set[str],
) -> SeedPackSummary:
    summary = by_id.get(pid)
    if summary is None:
        if pid in requested:
            raise ValueError(f"unknown seed pack: {pid!r}")
        raise ValueError(f"missing dependency {pid!r}")
    if summary.disabled_reason is not None:
        if pid in requested:
            raise ValueError(f"seed pack {pid!r} is unavailable: {summary.disabled_reason}")
        raise ValueError(f"dependency {pid!r} unavailable: {summary.disabled_reason}")
    return summary


def _validate_pack_dependencies(
    summary: SeedPackSummary,
    catalog: SeedCatalog,
) -> SeedPackSummary:
    if summary.disabled_reason is not None:
        return summary
    try:
        catalog.resolve_closure((summary.pack_id,))
    except ValueError as error:
        return replace(summary, disabled_reason=str(error))
    return summary


def _count_non_blank_lines(path: Path) -> tuple[int, bytes | None]:
    count = 0
    first_line: bytes | None = None
    with path.open("rb") as stream:
        for raw_line in (line for line in stream if line.strip()):
            count += 1
            first_line = raw_line if first_line is None else first_line
    return count, first_line


def _scan_nodes_file(nodes_path: Path) -> _NodeScan:
    try:
        nodes_path.lstat()
        total_bytes = nodes_path.stat().st_size
        count, first_line = _count_non_blank_lines(nodes_path)
    except FileNotFoundError:
        if not nodes_path.is_symlink():
            return _NodeScan(count=0, total_bytes=0, first_kind=None)
        return _NodeScan(
            count=0,
            total_bytes=0,
            first_kind=None,
            error=f"unreadable nodes.jsonl: broken symlink {nodes_path}",
        )
    except OSError as error:
        return _NodeScan(
            count=0, total_bytes=0, first_kind=None, error=f"unreadable nodes.jsonl: {error}"
        )
    if first_line is None:
        return _NodeScan(count=0, total_bytes=total_bytes, first_kind=None)
    return _parse_first_node(first_line, count=count, total_bytes=total_bytes)


def _parse_first_node(first_line: bytes, *, count: int, total_bytes: int) -> _NodeScan:
    try:
        decoded: object = json.loads(first_line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        return _NodeScan(
            count=count,
            total_bytes=total_bytes,
            first_kind=None,
            error=f"malformed nodes.jsonl: {error}",
        )
    if not isinstance(decoded, dict):
        return _NodeScan(
            count=count,
            total_bytes=total_bytes,
            first_kind=None,
            error="malformed nodes.jsonl: expected JSON object on line 1",
        )
    if "kind" not in decoded:
        return _NodeScan(count=count, total_bytes=total_bytes, first_kind="mathematical_area")
    raw_kind: object = decoded["kind"]
    if not isinstance(raw_kind, str):
        return _NodeScan(
            count=count,
            total_bytes=total_bytes,
            first_kind=None,
            error="malformed nodes.jsonl: expected string 'kind' on line 1",
        )
    if raw_kind not in _VALID_NODE_KINDS:
        return _NodeScan(
            count=count,
            total_bytes=total_bytes,
            first_kind=None,
            error=f"malformed nodes.jsonl: invalid 'kind' {raw_kind!r} on line 1",
        )
    return _NodeScan(count=count, total_bytes=total_bytes, first_kind=raw_kind)


def _count_edges_file(edges_path: Path) -> _EdgeScan:
    try:
        edges_path.lstat()
        total_bytes = edges_path.stat().st_size
        count, _ = _count_non_blank_lines(edges_path)
    except FileNotFoundError:
        if not edges_path.is_symlink():
            return _EdgeScan(count=0, total_bytes=0)
        return _EdgeScan(
            count=0, total_bytes=0, error=f"unreadable edges.jsonl: broken symlink {edges_path}"
        )
    except OSError as error:
        return _EdgeScan(count=0, total_bytes=0, error=f"unreadable edges.jsonl: {error}")
    return _EdgeScan(count=count, total_bytes=total_bytes)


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


def _inspect_pack_dir(pack_dir: Path) -> SeedPackSummary:
    pack_id = pack_dir.name
    manifest_path = pack_dir / "manifest.json"
    if not manifest_path.is_file():
        return _disabled_summary(pack_dir, "missing manifest.json")
    try:
        manifest = SeedManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
        if manifest.pack_id != pack_id:
            return _disabled_summary(
                pack_dir,
                f"manifest pack_id {manifest.pack_id!r} does not match directory {pack_id!r}",
            )
        parse_spdx_terms(manifest.license)
    except (OSError, UnicodeDecodeError, ValidationError, ValueError) as error:
        return _disabled_summary(pack_dir, f"invalid manifest.json: {error}")

    node_scan = _scan_nodes_file(pack_dir / "nodes.jsonl")
    edge_scan = _count_edges_file(pack_dir / "edges.jsonl")
    errors = [err for err in (node_scan.error, edge_scan.error) if err is not None]
    return SeedPackSummary(
        pack_id=pack_id,
        pack_dir=pack_dir,
        license=manifest.license,
        depends_on=manifest.depends_on,
        group=_classify_group(node_scan, edge_scan.count),
        node_count=node_scan.count,
        edge_count=edge_scan.count,
        total_bytes=node_scan.total_bytes + edge_scan.total_bytes,
        disabled_reason="; ".join(errors) if errors else None,
    )


def _disabled_summary(pack_dir: Path, reason: str) -> SeedPackSummary:
    return SeedPackSummary(
        pack_id=pack_dir.name,
        pack_dir=pack_dir,
        license="",
        depends_on=(),
        group="other",
        node_count=0,
        edge_count=0,
        total_bytes=0,
        disabled_reason=reason,
    )
