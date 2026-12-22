"""Discover dependencies and edge-only mappings without loading entire seed packs.

Discovery validates each manifest and the first node's kind, then checks for
edges. The loader validates every record in the selected packs before use.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
from pathlib import Path

from pydantic import BaseModel, ValidationError

from discovery_net.seeding.loader import parse_spdx_terms
from discovery_net.seeding.models import SeedManifest, SeedNodeKind


class _NodeHeader(BaseModel):
    """Validate the first node's kind without materializing its files or Lean spec."""

    kind: SeedNodeKind = "mathematical_area"


@dataclass(frozen=True, slots=True)
class SeedPackSummary:
    """Facts needed to resolve one pack's dependencies and automatic mappings."""

    pack_id: str
    depends_on: tuple[str, ...] = ()
    is_mapping: bool = False
    disabled_reason: str | None = None


@dataclass(frozen=True, slots=True)
class SeedCatalog:
    """Discovered seed packs under one directory with closure queries."""

    packs_root: Path
    packs: tuple[SeedPackSummary, ...]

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
    return SeedCatalog(packs_root=packs_root, packs=scanned)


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


def _first_record(path: Path) -> bytes | None:
    """Read the first nonblank line of an optional file, rejecting broken symlinks."""
    try:
        with path.open("rb") as stream:
            return next((line for line in stream if line.strip()), None)
    except FileNotFoundError:
        if path.is_symlink():
            raise
        return None


def _inspect_pack_dir(pack_dir: Path) -> SeedPackSummary:
    pack_id = pack_dir.name
    manifest_path = pack_dir / "manifest.json"
    if not manifest_path.is_file():
        return SeedPackSummary(pack_id, disabled_reason="missing manifest.json")
    try:
        manifest = SeedManifest.model_validate_json(manifest_path.read_text(encoding="utf-8"))
        if manifest.pack_id != pack_id:
            return SeedPackSummary(
                pack_id,
                disabled_reason=(
                    f"manifest pack_id {manifest.pack_id!r} does not match directory {pack_id!r}"
                ),
            )
        parse_spdx_terms(manifest.license)
    except (OSError, ValueError) as error:
        return SeedPackSummary(pack_id, disabled_reason=f"invalid manifest.json: {error}")

    try:
        node = _first_record(pack_dir / "nodes.jsonl")
        if node is not None:
            _NodeHeader.model_validate_json(node)
        edge = _first_record(pack_dir / "edges.jsonl")
    except OSError as error:
        return SeedPackSummary(pack_id, disabled_reason=f"unreadable seed data: {error}")
    except ValidationError as error:
        return SeedPackSummary(pack_id, disabled_reason=f"malformed nodes.jsonl: {error}")
    return SeedPackSummary(
        pack_id=pack_id,
        depends_on=manifest.depends_on,
        is_mapping=node is None and edge is not None,
    )
