"""Snapshot store: one JSONL file per handle, one line per snapshot, in chronological order."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Iterable

from .models import Snapshot


def path_for(root: Path, handle: str) -> Path:
    return root / f"{handle}.jsonl"


def read(root: Path, handle: str) -> list[dict]:
    path = path_for(root, handle)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


def _instant(value: str) -> datetime:
    """Chronological sort key. Time zones differ between sources, so strings don't sort by time."""
    return datetime.fromisoformat(value)


def ingest(root: Path, snapshots: Iterable[Snapshot], write: bool = False) -> dict:
    """Insert the snapshots that bring new information, each at its place in time.

    - Refused: flagged `trackers_not_analyzed`. Its empty tracker list means "not searched"
      and would read as trackers removed, then added back. Checked here because every write
      goes through this function.
    - Replayed: same source, fingerprint and `observed_at` as a stored line.
    - Unchanged: same source and fingerprint as the snapshot just before it in time. Comparing
      with the whole file would hide a permission that was removed, then restored.

    A stored line is never deleted, even when an earlier insertion makes it redundant:
    published deltas rely on it. Only its `previous_observed_at` can change.
    """
    stats = {"appended": 0, "replayed": 0, "unchanged": 0, "refused": 0, "handles": 0}

    grouped: dict[str, list[Snapshot]] = {}
    for snap in snapshots:
        if "trackers_not_analyzed" in (snap.quality_flags or []):
            stats["refused"] += 1
            continue
        grouped.setdefault(snap.handle, []).append(snap)

    for handle, incoming in grouped.items():
        merged = read(root, handle)
        added = _merge(merged, incoming, stats)
        if not added:
            continue
        stats["appended"] += added
        stats["handles"] += 1

        # Relinked over the whole series: an insertion changes its successor's predecessor.
        for n, row in enumerate(merged):
            row["previous_observed_at"] = merged[n - 1]["observed_at"] if n else None

        if write:
            root.mkdir(parents=True, exist_ok=True)
            lines = [json.dumps(row, ensure_ascii=False, sort_keys=True) for row in merged]
            path_for(root, handle).write_text("\n".join(lines) + "\n", "utf-8")

    return stats


def _merge(rows: list[dict], incoming: list[Snapshot], stats: dict) -> int:
    """Insert the new snapshots into `rows` in place and return how many went in."""
    keys = {(row["source"], row["fingerprint"], row["observed_at"]) for row in rows}
    added = 0
    for snap in sorted(incoming, key=lambda s: _instant(s.observed_at)):
        key = (snap.source, snap.fingerprint, snap.observed_at)
        if key in keys:
            stats["replayed"] += 1
            continue
        at = _position(rows, snap.observed_at)
        previous = rows[at - 1] if at else None
        if previous and previous["fingerprint"] == snap.fingerprint \
                and previous["source"] == snap.source:
            stats["unchanged"] += 1
            continue
        keys.add(key)
        rows.insert(at, snap.to_dict())
        added += 1
    return added


def _position(rows: list[dict], observed_at: str) -> int:
    """Insertion index; on equal dates, arrival order decides and the newcomer goes last."""
    when = _instant(observed_at)
    for n, row in enumerate(rows):
        if _instant(row["observed_at"]) > when:
            return n
    return len(rows)
