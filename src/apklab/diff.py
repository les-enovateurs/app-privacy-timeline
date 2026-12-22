"""Diff engine: changes between consecutive snapshots, under four rules (see the comments).

A delta that cannot be trusted is never dropped here: it carries flags that let its
consumer refuse it.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from . import signatures, store
from .analyze import reference_densities


def _version_tuple(value: str | None) -> tuple[int, ...] | None:
    parts = tuple(int(p) for p in re.findall(r"\d+", value or ""))
    return parts or None


def _sort_key(snap: dict) -> tuple:
    """By instant, not by string: `observed_at` values carry different UTC offsets."""
    return (datetime.fromisoformat(snap["observed_at"]), snap.get("report_date") or "")


def _densities(parts: list[dict]) -> set[str]:
    return {p["qualifier"] for p in parts if p["kind"] == "density"}


def _reference_delta(prev: dict, cur: dict, regressed: bool) -> dict:
    """Reference-phone size change. Blind to ABI and density changes: that's its purpose."""
    before, after = prev.get("reference_bytes"), cur.get("reference_bytes")
    flags = ["version_regressed"] if regressed else []
    if before is None or after is None:
        flags.append("reference_missing")
    elif (reference_densities(prev.get("size_parts") or [])
          != reference_densities(cur.get("size_parts") or [])):
        flags.append("reference_density_changed")
    return {"reference_bytes_delta": None if before is None or after is None else after - before,
            "flags": flags, "exploitable": not flags}


def misses_splits(snap: dict) -> bool:
    """Google Play serves the base APK alone; feature splits carry their own trackers."""
    return snap.get("size_scope") == "base-only"


def _tracker_flags(prev: dict, cur: dict) -> list[str]:
    """Rule 2: trackers compare only under the same catalog, and null means unknown."""
    flags: list[str] = []
    prev_cat, cur_cat = prev.get("catalog_version"), cur.get("catalog_version")
    if prev_cat is None or cur_cat is None:
        flags.append("catalog_unknown")
    elif prev_cat != cur_cat:
        flags.append("analyzer_shift")
    if misses_splits(prev) != misses_splits(cur):
        flags.append("partial_binary")
    return flags


def _size_flags(prev: dict, cur: dict, regressed: bool) -> list[str]:
    # Repeated from `series_flags` so a consumer reading only this block cannot take a
    # rollback for a size reduction.
    flags = ["version_regressed"] if regressed else []
    # Same scope isn't same binary: APKPure picks the ABI and density splits per pass.
    prev_abis, cur_abis = prev.get("native_abis"), cur.get("native_abis")
    if prev_abis is None or cur_abis is None:
        flags.append("abi_unknown")
    elif set(prev_abis) != set(cur_abis):
        flags.append("abi_changed")
    prev_parts, cur_parts = prev.get("size_parts"), cur.get("size_parts")
    if (prev_parts is None) != (cur_parts is None):
        flags.append("density_unknown")
    elif prev_parts is not None and _densities(prev_parts) != _densities(cur_parts):
        flags.append("density_changed")
    return flags


def _size_delta(prev: dict, cur: dict, regressed: bool) -> dict | None:
    """Rule 4: sizes compare only between two static analyses of the same scope."""
    if not (prev["source"] == cur["source"] == "apk-static"
            and prev.get("size_scope") is not None
            and prev.get("size_scope") == cur.get("size_scope")):
        return None
    flags = _size_flags(prev, cur, regressed)
    size = {"size_scope": cur["size_scope"], "flags": flags, "exploitable": not flags}
    for key in ("total_bytes", "dex_bytes", "res_bytes", "assets_bytes", "native_bytes"):
        size[f"{key}_delta"] = (cur.get(key) or 0) - (prev.get(key) or 0)
    if prev.get("size_parts") is not None or cur.get("size_parts") is not None:
        size["reference"] = _reference_delta(prev, cur, regressed)
    return size


def _series_flags(prev: dict, cur: dict, regressed: bool) -> list[str]:
    flags = ["version_regressed"] if regressed else []
    if cur.get("previous_observed_at") not in (None, prev["observed_at"]):
        flags.append("chain_broken")
    if prev["source"] != cur["source"]:
        flags.append("source_changed")
    elif prev.get("acquisition") != cur.get("acquisition"):
        # Same source, other binary supplier: a size change may not be a fact about the app.
        # `elif` because `acquisition` moves with almost every source change.
        flags.append("acquisition_changed")
    return flags


def build_delta(prev: dict, cur: dict) -> dict:
    prev_perms, cur_perms = set(prev["permissions"]), set(cur["permissions"])
    prev_trackers = {t["id"]: t.get("name") for t in prev["trackers"]}
    cur_trackers = {t["id"]: t.get("name") for t in cur["trackers"]}

    perms_added = sorted(cur_perms - prev_perms)
    perms_removed = sorted(prev_perms - cur_perms)
    trackers_added = sorted(set(cur_trackers) - set(prev_trackers))
    trackers_removed = sorted(set(prev_trackers) - set(cur_trackers))

    prev_version = _version_tuple(prev["version_name"])
    cur_version = _version_tuple(cur["version_name"])
    regressed = bool(prev_version and cur_version and cur_version < prev_version)

    tracker_flags = _tracker_flags(prev, cur)
    size = _size_delta(prev, cur, regressed)

    return {
        "handle": cur["handle"],
        "slug": cur["slug"],
        # Rule 1: a window, never a date. Runs are irregular; an exact day would be made up.
        "window": {"from": prev["observed_at"], "to": cur["observed_at"]},
        "from_version": prev["version_name"],
        "to_version": cur["version_name"],
        "from_source": prev["source"],
        "to_source": cur["source"],
        "from_report_date": prev.get("report_date"),
        "to_report_date": cur.get("report_date"),
        # Rule 3: read from the manifest, not a catalog, so usable across a source change.
        "permissions": {"added": perms_added, "removed": perms_removed, "exploitable": True},
        "trackers": {
            "added": [{"id": i, "name": cur_trackers[i]} for i in trackers_added],
            "removed": [{"id": i, "name": prev_trackers[i]} for i in trackers_removed],
            "flags": tracker_flags,
            "exploitable": not tracker_flags,
        },
        "size": size,
        "series_flags": _series_flags(prev, cur, regressed),
        "has_change": bool(perms_added or perms_removed
                           or trackers_added or trackers_removed or size),
    }


def series(root: Path, handle: str, retractions: signatures.Retractions) -> list[dict]:
    """A series as it is read for publishing: oldest first, retracted trackers removed."""
    return sorted(signatures.retract(store.read(root, handle), retractions), key=_sort_key)


def deltas_for(root: Path, handle: str,
               retractions: signatures.Retractions | None = None) -> list[dict]:
    """Deltas between consecutive snapshots of a series, oldest first."""
    points = series(root, handle, retractions or {})
    return [build_delta(a, b) for a, b in zip(points, points[1:])]
