"""Private dataset: one document per app, joined from the versioned corpus documents.

It joins `endpoints.json`, `keys.json` and `candidates.json` as they are and recomputes
nothing: `evidence/` is not versioned, and a second computation could contradict the
published figures. Rows are kept whole, with their corpus-wide prevalence.

The dataset stays private; `publish` decides what reaches the site.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterable

# Lets a consumer reject a document whose shape has changed.
DATASET_VERSION = 1

MANIFEST_NAME = "manifest.json"
APPS_RELDIR = "apps"


def handles_of(row: dict) -> set[str]:
    """Handles cited by a corpus row, listed as plain strings or as `{"handle": ...}` objects."""
    return {app["handle"] if isinstance(app, dict) else app
            for app in row.get("apps") or []}


def slice_for(handle: str, rows: Iterable[dict]) -> list[dict]:
    """The rows of a corpus document that cite one app, unreduced."""
    return [row for row in rows if handle in handles_of(row)]


def app_document(entry, series: list[dict], deltas: list[dict], *,
                 hosts: list[dict], accounts: list[dict],
                 candidates: list[dict]) -> dict:
    """One app's document: its history and its share of the corpus documents.

    `series` must already be in chronological order. `latest` keeps its quality flags, so that
    a reader can tell an empty tracker list from trackers that were not searched.
    """
    static_analyses = [s for s in series if s["source"] == "apk-static"]
    return {
        "dataset_version": DATASET_VERSION,
        "slug": entry.slug,
        "handle": entry.handle,
        "app_name": entry.app_name,
        "aliases": list(entry.aliases),
        "counts": {
            "snapshots": len(series),
            "static_analyses": len(static_analyses),
            "deltas": len(deltas),
            "endpoints": len(hosts),
            "accounts": len(accounts),
            "candidates": len(candidates),
        },
        "latest": series[-1] if series else None,
        "snapshots": series,
        "deltas": deltas,
        "endpoints": hosts,
        "accounts": accounts,
        "candidates": candidates,
    }


def digest(path: Path) -> dict[str, Any]:
    """Fingerprint and size of a corpus document, or its explicit absence."""
    if not path.exists():
        return {"file": path.name, "present": False}
    raw = path.read_bytes()
    return {"file": path.name, "present": True, "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()}


def manifest(*, generated_at: str, sources: list[dict], apps: list[dict],
             skipped: list[dict]) -> dict:
    """The dataset index, authoritative over the content of `apps/`.

    Nothing is ever deleted from `apps/`: a file missing from this index is stale. Apps without
    a snapshot are listed in `skipped` rather than silently dropped.
    """
    return {
        "dataset_version": DATASET_VERSION,
        "generated_at": generated_at,
        # Stated in the data itself, for anyone who would copy it elsewhere.
        "visibility": "private",
        "app_count": len(apps),
        "skipped_count": len(skipped),
        "totals": {
            key: sum(app["counts"][key] for app in apps)
            for key in ("snapshots", "static_analyses", "deltas",
                        "endpoints", "accounts", "candidates")
        },
        "sources": sources,
        "apps": apps,
        "skipped": skipped,
    }


def index_entry(doc: dict, relpath: str) -> dict:
    """The manifest line describing one app document."""
    return {"slug": doc["slug"], "handle": doc["handle"], "file": relpath,
            "version": (doc["latest"] or {}).get("version_name"),
            "counts": doc["counts"]}


def dumps(doc: dict) -> str:
    """Stable serialization: the same state always gives the same bytes."""
    return json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1) + "\n"
