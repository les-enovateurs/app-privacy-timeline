"""Public projection of the private dataset: what reaches the site, and nothing else.

- Allowlist, never denylist: a field that is not named here is not published, so a new
  store field stays private by default.
- Analysis is static: it finds names in a binary and sees no request. Each block is reduced
  to what that supports.
- A delta that `diff` marks as not exploitable is not published.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterable

from . import endpoints as endpoints_mod
from .export import dumps
from .project import _version_tuple

# Independent of the private dataset version. The site rejects a version it does not know.
PUBLIC_DATASET_VERSION = 1

MANIFEST_NAME = "manifest.json"
APPS_RELDIR = "apps"

# Measurements from a static analysis: they describe a binary, not a behaviour.
STATIC_FIELDS = (
    "version_name", "report_date", "observed_at", "apk_sha256",
    "total_bytes", "dex_bytes", "res_bytes", "assets_bytes", "native_bytes",
    "size_scope", "dex_method_count", "min_sdk", "native_abis",
    # The site shows these in place of an Exodus report older than our analysis. A
    # tracker count means nothing without the catalogue it was searched against.
    "permissions", "trackers", "catalog_version", "acquisition",
)

# Sizes only: the site already has its own history of permissions and trackers.
SIZE_HISTORY_FIELDS = (
    "version_name", "observed_at", "total_bytes", "dex_bytes", "res_bytes",
    "assets_bytes", "native_bytes", "dex_method_count", "size_scope", "reference_bytes",
)

# `apps` is left out: `app_count` is enough, and the list would copy the corpus everywhere.
HOST_FIELDS = ("host", "app_count", "owner_packages", "owner_package_count")


def _version_order(snap: dict) -> tuple:
    return _version_tuple(snap.get("version_name")), snap.get("observed_at") or ""


def _static_snapshot(snapshots: list[dict]) -> dict | None:
    """The static analysis of the **most recent version**, not the last one collected.

    An old version downloaded today comes last in a series ordered by observation date.
    Exodus reports are skipped: they carry no size, and a null would read as zero bytes.
    """
    static_analyses = [s for s in snapshots if s.get("source") == "apk-static"]
    if not static_analyses:
        return None
    newest = max(static_analyses, key=_version_order)
    out = {k: newest.get(k) for k in STATIC_FIELDS if newest.get(k) is not None}
    # An empty list here would read "no tracker" when the fact is "not searched".
    if "trackers_not_analyzed" in (newest.get("quality_flags") or []):
        out.pop("trackers", None)
    return out


def _size_history(snapshots: list[dict]) -> list[dict]:
    """Measured sizes, one point per version, from the oldest version to the newest.

    The last observation of a version wins. A snapshot without a size is not a point: a chart
    would show it as a collapse.

    APKPure serves a single-ABI APK one day and a four-ABI XAPK the next. `variant_change`
    marks a point whose ABI set or `size_scope` differs from the previous one, since the two
    sizes do not compare; `abi_count` alone would miss arm64 → armeabi-v7a.
    """
    measured = [s for s in snapshots
                if s.get("source") == "apk-static" and s.get("total_bytes")]
    by_version: dict[str, dict] = {}
    for snap in sorted(measured, key=lambda s: s.get("observed_at") or ""):
        by_version[snap.get("version_name") or ""] = snap

    series: list[dict] = []
    previous: dict | None = None
    previous_abis: set[str] = set()
    for snap in sorted(by_version.values(), key=_version_order):
        point = {k: snap.get(k) for k in SIZE_HISTORY_FIELDS if snap.get(k) is not None}
        abis = set(snap.get("native_abis") or [])
        point["abi_count"] = len(abis)
        if previous is not None and (abis != previous_abis
                                     or point.get("size_scope") != previous.get("size_scope")):
            point["variant_change"] = True
        series.append(point)
        previous, previous_abis = point, abis
    return series


def _public_delta(delta: dict) -> dict | None:
    """A delta reduced to its exploitable blocks, or None when nothing is left.

    Permissions come from the APK manifest, not from a catalog, so they survive a change of
    source. A series that goes back to an older version is dropped whole: the source served an
    older APK, the app did not remove anything. A size that did not move is not a change.
    """
    if "version_regressed" in (delta.get("series_flags") or []):
        return None

    out: dict[str, Any] = {}
    perms = delta.get("permissions") or {}
    if perms.get("added") or perms.get("removed"):
        out["permissions"] = {"added": list(perms.get("added") or []),
                              "removed": list(perms.get("removed") or [])}

    trackers = delta.get("trackers") or {}
    if trackers.get("exploitable") and (trackers.get("added") or trackers.get("removed")):
        out["trackers"] = {
            "added": [{"id": t["id"], "name": t.get("name")} for t in trackers["added"]],
            "removed": [{"id": t["id"], "name": t.get("name")} for t in trackers["removed"]],
        }

    size = delta.get("size")
    if size and size.get("exploitable"):
        size_deltas = {k: size[k] for k in size if k.endswith("_delta")}
        if any(size_deltas.values()):
            out["size"] = {**size_deltas, "size_scope": size.get("size_scope")}

    reference = (size or {}).get("reference") or {}
    if reference.get("exploitable") and reference.get("reference_bytes_delta"):
        out["size_reference"] = {"reference_bytes_delta": reference["reference_bytes_delta"],
                                 "size_scope": size.get("size_scope")}

    if not out:
        return None
    # A window, never a date: runs are irregular, so the exact day is unknown.
    out["window"] = {"from": delta["window"]["from"], "to": delta["window"]["to"]}
    out["from_version"] = delta.get("from_version")
    out["to_version"] = delta.get("to_version")
    return out


def _linear(deltas: list[dict]) -> list[dict]:
    """Keep one delta per starting version: the one that reaches furthest.

    Two sources can start from the same point and reach different versions while carrying the
    same change; publishing both would report it twice. Deltas are kept or dropped, never merged.
    """
    def reach(delta: dict) -> tuple:
        return delta["window"]["to"], delta.get("to_version") or ""

    furthest: dict[str, dict] = {}
    for delta in deltas:
        start = delta.get("from_version") or delta["window"]["from"]
        kept = furthest.get(start)
        if kept is None or reach(delta) > reach(kept):
            furthest[start] = delta
    return sorted(furthest.values(), key=lambda delta: delta["window"]["to"])


def _public_endpoints(hosts: Iterable[dict]) -> dict:
    """Third-party hosts found in the binary, and how many hosts were filtered out.

    Found, not contacted: `basis` travels with the data so that no reader misses it.
    """
    hosts = list(hosts)
    third_party = endpoints_mod.third_party(hosts)
    return {
        "basis": "strings-in-binary",
        "third_party_count": len(third_party),
        "hosts": [{k: h[k] for k in HOST_FIELDS if k in h} for h in third_party],
        "excluded_count": len(hosts) - len(third_party),
    }


def _public_accounts(accounts: Iterable[dict]) -> dict:
    """Accounts counted per SDK, never named: one could identify a publisher's subcontractor."""
    tally: dict[str, int] = {}
    for account in accounts:
        tally[account["id"]] = tally.get(account["id"], 0) + 1
    return {"by_sdk": dict(sorted(tally.items()))}


def _public_candidates(candidates: Iterable[dict]) -> dict:
    """Counts per status, never a package name.

    A pending candidate has not been reviewed, and naming a rejected one would read as a
    withdrawn accusation.
    """
    by_status: dict[str, int] = {}
    for cand in candidates:
        by_status[cand["status"]] = by_status.get(cand["status"], 0) + 1
    return {"examined": sum(by_status.values()), "by_status": dict(sorted(by_status.items()))}


def public_document(doc: dict) -> dict:
    """The public projection of a document built by `export.app_document`."""
    latest = doc.get("latest") or {}
    return {
        "dataset_version": PUBLIC_DATASET_VERSION,
        "slug": doc["slug"],
        "handle": doc["handle"],
        "app_name": doc["app_name"],
        "latest": {"version_name": latest.get("version_name"),
                   "report_date": latest.get("report_date"),
                   "source": latest.get("source")},
        "static": _static_snapshot(doc.get("snapshots") or []),
        "size_history": _size_history(doc.get("snapshots") or []),
        "deltas": _linear([d for d in (_public_delta(x) for x in doc.get("deltas") or []) if d]),
        "endpoints": _public_endpoints(doc.get("endpoints") or []),
        "sdk_accounts": _public_accounts(doc.get("accounts") or []),
        "tracker_candidates": _public_candidates(doc.get("candidates") or []),
    }


def index_entry(doc: dict, relpath: str, text: str) -> dict:
    """The manifest line describing one published document.

    The site checks every `sha256` and rejects the whole batch if a single one differs.
    """
    return {"slug": doc["slug"], "handle": doc["handle"], "app_name": doc["app_name"],
            "version": doc["latest"]["version_name"], "file": relpath,
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}


def manifest(*, generated_at: str, apps: list[dict], catalog_version: str | None) -> dict:
    """The public index.

    `catalog_version` is published because a tracker count means nothing without it. Skipped
    apps are not: they describe the collection, not the apps.
    """
    return {
        "dataset_version": PUBLIC_DATASET_VERSION,
        "visibility": "public",
        "generated_at": generated_at,
        "catalog_version": catalog_version,
        "app_count": len(apps),
        "apps": apps,
    }


def read_manifest(path: Path) -> dict | None:
    """The manifest already in place, or None if it is missing or unreadable."""
    try:
        return json.loads(path.read_text("utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
