"""Tracker signature catalog, and detection in a list of class names.

Replaces `exodus-core`, which only installs on Linux, and keeps its contract: each
tracker's `code_signature` is a regex searched in the dex class names. That contract is
what makes our results comparable with Exodus reports.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

# Fetched once, then versioned in this repository: a tracker count means nothing without the
# frozen catalog that produced it.
CATALOG_URL = "https://reports.exodus-privacy.eu.org/api/trackers"


@dataclass(frozen=True)
class Tracker:
    id: int
    name: str
    code_signature: str


class CatalogError(Exception):
    pass


def parse_catalog(payload: dict) -> list[Tracker]:
    """An /api/trackers payload -> usable trackers.

    The payload is `{"trackers": {"1": {...}, ...}}`, keyed by id. Trackers without a code
    signature (Exodus knows some by network signature only) can never be found in a dex, so
    they are dropped.
    """
    trackers = payload.get("trackers")
    if not isinstance(trackers, dict):
        raise CatalogError("unexpected payload: no 'trackers' dictionary")
    out = []
    for key, entry in trackers.items():
        signature = (entry.get("code_signature") or "").strip()
        if not signature:
            continue
        out.append(Tracker(int(entry.get("id", key)), entry.get("name") or "", signature))
    return sorted(out, key=lambda t: t.id)


def catalog_version(raw: bytes, date: str) -> str:
    """`YYYY-MM-DD/<count>/sha256:<short>`, the format of the site's name catalog.

    The date is when the list was fetched: Exodus does not version it.
    """
    payload = json.loads(raw.decode("utf-8"))
    return (f"{date}/{len(payload.get('trackers') or {})}/"
            f"sha256:{hashlib.sha256(raw).hexdigest()[:12]}")


def load(path: Path, corrections: Path | None = None) -> tuple[list[Tracker], str]:
    """A local catalog -> its trackers and its version identifier.

    Local corrections **change the identifier**: an analysis made with a corrected catalog is
    not comparable with one made without.
    """
    doc = json.loads(path.read_text("utf-8"))
    trackers = parse_catalog(doc)
    version = doc.get("catalog_version") or "inconnu"
    if corrections and corrections.exists():
        raw = corrections.read_bytes()
        trackers, applied, orphans = apply_corrections(
            trackers, json.loads(raw.decode("utf-8")))
        if applied:
            version += f"+corr:{applied}/sha256:{hashlib.sha256(raw).hexdigest()[:12]}"
        if orphans:
            LAST_ORPHANS[:] = orphans
    return trackers, version


# Orphan corrections from the last `load` that had any; the CLI prints them as a warning.
LAST_ORPHANS: list[int] = []


def apply_corrections(trackers: list[Tracker],
                      doc: dict) -> tuple[list[Tracker], int, list[int]]:
    """Fix Exodus signatures that no longer match an SDK, usually because it was renamed.

    Returns the trackers, the number of corrections applied, and the orphan ids.

    - A correction only adds: it must contain the upstream signature verbatim, or it could
      silently remove detections. Removing some requires `narrows: true` and the binaries
      where the false positive was seen.
    - An id missing from the catalog is recorded and skipped: the upstream list changes, and
      a stale correction must be visible without breaking every command.
    - Each correction says why it exists and where the new name was observed, so that it can
      be dropped once Exodus catches up.
    """
    by_id = {t.id: t for t in trackers}
    corrected = dict(by_id)
    orphans: list[int] = []
    for entry in doc.get("corrections") or []:
        tracker = by_id.get(int(entry["id"]))
        if tracker is None:
            orphans.append(int(entry["id"]))
            continue
        if not (entry.get("why") and entry.get("observed_in")):
            raise CatalogError(f"correction without a reason or an observation: {entry['id']}")
        signature = entry["code_signature"]
        # A narrowing removes detections, so it must say so and name the false positives
        # it removes; anything else that drops the upstream signature is refused.
        if entry.get("narrows"):
            if not entry.get("false_positive_in"):
                raise CatalogError(
                    f"the narrowing of tracker {tracker.id} ({tracker.name}) names no false "
                    f"positive: a narrowing must be justified by a binary")
        elif tracker.code_signature not in signature:
            raise CatalogError(
                f"the correction of tracker {tracker.id} ({tracker.name}) does not contain "
                f"the upstream signature: a correction adds, it does not replace")
        corrected[tracker.id] = Tracker(tracker.id, tracker.name, signature)
    applied = len(doc.get("corrections") or []) - len(orphans)
    return sorted(corrected.values(), key=lambda t: t.id), applied, orphans


@dataclass
class Retraction:
    trackers: set[int]
    exclude: bool = False
    unreadable: bool = False


Retractions = dict[tuple[str, str], Retraction]


def load_retractions(path: Path) -> Retractions:
    """Stored facts that a binary check proved wrong, by (handle, version).

    Snapshots are append-only facts about what the tool saw, so a mistake is withdrawn
    when the series is read, never by rewriting the store. Three kinds, each naming why
    and when it was checked: a tracker `id` the binary does not contain; `exclude`, a
    binary that is not the app (a web wrapper); `unreadable`, an app whose code is
    encrypted, so its empty tracker list means "not looked at", never "none".
    """
    if not path.exists():
        return {}
    out: Retractions = {}
    for entry in json.loads(path.read_text("utf-8")).get("retractions") or []:
        if not (entry.get("why") and entry.get("checked_at") and entry.get("versions")):
            raise CatalogError(f"retraction without a reason, date or version: {entry.get('id')}")
        if "id" not in entry and not (entry.get("exclude") or entry.get("unreadable")):
            raise CatalogError(f"retraction without a target: {entry['handle']}")
        for version in entry["versions"]:
            item = out.setdefault((entry["handle"], version), Retraction(set()))
            if "id" in entry:
                item.trackers.add(int(entry["id"]))
            item.exclude = item.exclude or bool(entry.get("exclude"))
            item.unreadable = item.unreadable or bool(entry.get("unreadable"))
    return out


def retract(rows: list[dict], retractions: Retractions) -> list[dict]:
    """The snapshots with their retractions applied; the input is left untouched."""
    out = []
    for row in rows:
        item = retractions.get((row.get("handle"), row.get("version_name")))
        if item is None:
            out.append(row)
            continue
        if item.exclude:
            continue
        row = {**row, "trackers": [t for t in row["trackers"] if t["id"] not in item.trackers]}
        if item.unreadable:
            row["trackers"] = []
            row["quality_flags"] = sorted(set(row.get("quality_flags") or [])
                                          | {"trackers_not_analyzed"})
        out.append(row)
    return out


def retracted_ids(handle: str, retractions: Retractions) -> set[int]:
    """Every tracker retracted from any version of this app."""
    return set().union(*(item.trackers for (h, _), item in retractions.items() if h == handle))


@dataclass
class Detection:
    tracker_ids: list[int]
    broken: list[tuple[int, str]]


def detect(class_names: Iterable[str], trackers: Iterable[Tracker]) -> Detection:
    """Trackers whose signature appears in the class names.

    Signatures match anywhere in a full name, as in Exodus, not only as a prefix. An invalid
    regex is recorded and skipped: one broken third-party entry must neither fail the
    analysis nor vanish silently.
    """
    haystack = "\n".join(sorted(set(class_names)))
    found: list[int] = []
    broken: list[tuple[int, str]] = []
    for tracker in trackers:
        try:
            if re.search(tracker.code_signature, haystack):
                found.append(tracker.id)
        except re.error as exc:
            broken.append((tracker.id, str(exc)))
    return Detection(sorted(found), broken)
