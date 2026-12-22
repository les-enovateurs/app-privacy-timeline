"""Projection of the store onto the site's app records. Pure: dicts in, dicts out.

The site's git history is also a source of the store, so any difference in format or order
would look like a new fact there. Only what really changed may be rewritten.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from .diff import misses_splits

# The only fields written here. The others belong to the site and cannot be rebuilt.
OWNED = ("version", "report_date", "permissions", "trackers")

# Reordering these lists is not a change: sorting them would bury real ones in the diff.
SETS = ("permissions", "trackers")


def site_date(value: str) -> str:
    """Convert an ISO instant to the site's format: UTC, milliseconds, `Z` suffix."""
    at = datetime.fromisoformat(value).astimezone(timezone.utc)
    return f"{at:%Y-%m-%dT%H:%M:%S}.{at.microsecond // 1000:03d}Z"


def fields_for(snap: dict) -> dict:
    """The owned fields, taken from a snapshot.

    A static analysis has no `report_date`, so its observation date is used. Trackers are bare
    ids: the site takes their names from its own `trackers.json`.
    """
    return {
        "version": snap["version_name"],
        "report_date": site_date(snap.get("report_date") or snap["observed_at"]),
        "permissions": sorted(set(snap["permissions"])),
        "trackers": sorted({t["id"] for t in snap["trackers"]}),
    }


def _version_tuple(value: str | None) -> tuple[int, ...]:
    """The version as numbers, so that 5.12.0 sorts after 5.9.0."""
    return tuple(int(n) for n in re.findall(r"\d+", value or ""))


def authoritative(series: list[dict]) -> dict:
    """The snapshot of the **most recent version**, not the last one collected.

    An old version downloaded today comes last in a series ordered by observation date. Ties
    go to the latest observation, then to the last position.
    """
    return max(enumerate(series),
               key=lambda pair: (_version_tuple(pair[1].get("version_name")),
                                 pair[1].get("observed_at") or "", pair[0]))[1]


def projection(series: list[dict]) -> tuple[dict | None, str | None]:
    """The fields to project for a chronological series, or the reason for refusing.

    A snapshot flagged `trackers_not_analyzed` refuses the whole app: its empty list means "not
    searched", never "none". Falling back to an older snapshot would mix two versions under one
    date. An empty list without that flag is a fact and is projected.
    """
    if not series:
        return None, "no_snapshot"
    snap = authoritative(series)
    if "trackers_not_analyzed" in (snap.get("quality_flags") or []):
        return None, "trackers_not_analyzed"
    return fields_for(snap), None


def hold_removals(existing: dict | None, fields: dict, series: list[dict],
                  retracted: set[int] = frozenset()) -> tuple[dict, list[int]]:
    """Keep a tracker on the record unless its absence is comparable to its last known presence.

    A tracker found in the binary is a fact, but one we did not find may still be there, in a
    split we were not served or under a name no signature covers. A removal is therefore
    published only if the last snapshot carrying the tracker used the same catalog, and the
    same split coverage, as the published one. Returns the fields and the ids held back.
    """
    published = set(fields["trackers"])
    # A retracted tracker was never in the app: a binary check proved the detection
    # false, so the absence is not a removal to hold back.
    known = {int(t) for t in (existing or {}).get("trackers") or []} - retracted
    removed = known - published
    if not removed:
        return fields, []

    current = authoritative(series) if series else {}
    held = [tracker for tracker in sorted(removed)
            if not _comparable(_last_carrier(series, tracker), current)]
    if not held:
        return fields, []
    return {**fields, "trackers": sorted(published | set(held))}, held


def _comparable(carrier: dict | None, current: dict) -> bool:
    """Whether both snapshots searched the same known catalog with the same split coverage."""
    catalog = current.get("catalog_version")
    return (carrier is not None and catalog is not None
            and carrier.get("catalog_version") == catalog
            and misses_splits(carrier) == misses_splits(current))


def _last_carrier(series: list[dict], tracker: int) -> dict | None:
    """The latest snapshot carrying this tracker, or None if it never came from the store."""
    for snap in reversed(series):
        if any(t["id"] == tracker for t in snap["trackers"]):
            return snap
    return None


def site_ahead(existing: dict | None, fields: dict) -> bool:
    """Whether the site's record is newer than what we are about to write.

    Overwriting it would silently move the site back to outdated facts.
    """
    site_report_date = (existing or {}).get("report_date")
    if not site_report_date or not fields.get("report_date"):
        return False
    return _instant(site_report_date) > _instant(fields["report_date"])


def apply_to(existing: dict | None, app_name: str, handle: str, fields: dict) -> dict:
    """The record as it should be: owned fields updated, everything else untouched.

    Existing key order is kept so the review diff stays readable. `app_name` is only written on
    creation: the site may have renamed the app since.
    """
    doc = dict(existing) if existing else {"app_name": app_name, "handle": handle}
    for key in OWNED:
        if key in SETS and set(doc.get(key) or []) == set(fields[key]):
            continue
        doc[key] = fields[key]
    return doc


def changes(existing: dict | None, fields: dict) -> dict:
    """What the projection would change, for the run report and for review."""
    before = existing or {}
    perms, trackers = set(before.get("permissions") or []), set(before.get("trackers") or [])
    return {
        "version": _moved(before.get("version"), fields["version"]),
        "report_date": _moved(before.get("report_date"), fields["report_date"]),
        "permissions": {"added": sorted(set(fields["permissions"]) - perms),
                        "removed": sorted(perms - set(fields["permissions"]))},
        "trackers": {"added": sorted(set(fields["trackers"]) - trackers),
                     "removed": sorted(trackers - set(fields["trackers"]))},
    }


def dumps(doc: dict) -> str:
    """The site's own format: indent of 2, unescaped unicode, **no trailing newline**.

    It keeps review diffs to one line per permission.
    """
    return json.dumps(doc, ensure_ascii=False, indent=2)


def _moved(before, after):
    return None if before == after else [before, after]


def _instant(value: str) -> datetime:
    return datetime.fromisoformat(value)
