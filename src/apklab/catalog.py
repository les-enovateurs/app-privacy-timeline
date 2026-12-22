"""Exodus signature catalog: tracker names and version identifier."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterable

CATALOG_RELPATH = "public/data/compare/trackers.json"


def load_names(site_repo: Path) -> dict[int, str]:
    """Tracker id -> name, from the site's current catalog."""
    entries = json.loads((site_repo / CATALOG_RELPATH).read_text("utf-8"))
    return {int(e["id"]): e["name"] for e in entries}


def catalog_version(site_repo: Path, date: str) -> str:
    """Catalog version identifier, `YYYY-MM-DD/<count>/sha256:<short>`.

    The git backfill leaves it null: the catalog in force when Exodus scanned is unknown.
    """
    raw = (site_repo / CATALOG_RELPATH).read_bytes()
    entries = json.loads(raw.decode("utf-8"))
    return f"{date}/{len(entries)}/sha256:{hashlib.sha256(raw).hexdigest()[:12]}"


def name_trackers(ids: Iterable[int], names: dict[int, str]) -> list[dict]:
    """Raw ids -> [{id, name}], sorted and deduplicated.

    Names come from the *current* catalog, not the scan's. An id missing from it gets a null
    name, not an error: the id is the join key.
    """
    return [{"id": i, "name": names.get(i)} for i in sorted({int(i) for i in ids})]
