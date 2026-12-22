"""Rebuild exodus-git snapshots from the site's git history. Pure: gitlog runs git."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Iterable

from .catalog import name_trackers
from .corpus import CorpusEntry
from .models import Snapshot


@dataclass
class RevisionBlob:
    sha: str
    authored_at: str
    path: str
    raw: bytes


@dataclass
class Issue:
    sha: str
    reason: str
    detail: str


def _quality_flags(doc: dict) -> list[str]:
    flags: list[str] = []
    if not doc.get("version"):
        flags.append("missing_version_name")
    if not doc.get("report_date"):
        flags.append("missing_report_date")
    if not doc.get("trackers"):
        flags.append("empty_trackers")
    return flags


def snapshots_for(entry: CorpusEntry,
                  revs: Iterable[RevisionBlob],
                  tracker_names: dict[int, str]) -> tuple[list[Snapshot], list[Issue]]:
    """One app's exodus-git snapshots, in the order of the revisions, and every rejection.

    A revision with another app's handle is rejected: its permissions would corrupt the
    series. The site also recommits unchanged records, so a (version, report_date) pair
    counts once.

    catalog_version stays null: git does not say which catalogue Exodus used, so tracker
    deltas from this source are catalog_unknown. Permission deltas are usable.
    """
    snaps: list[Snapshot] = []
    issues: list[Issue] = []
    seen: set[tuple] = set()

    for rev in revs:
        try:
            doc = json.loads(rev.raw)
        except json.JSONDecodeError as exc:
            issues.append(Issue(rev.sha, "invalid_json", str(exc)))
            continue
        if not isinstance(doc, dict):
            issues.append(Issue(rev.sha, "not_an_object", type(doc).__name__))
            continue
        if doc.get("handle") != entry.handle:
            issues.append(Issue(rev.sha, "handle_mismatch",
                                f"{doc.get('handle')!r} instead of {entry.handle!r}"))
            continue

        key = (doc.get("version"), doc.get("report_date"))
        if key in seen:
            issues.append(Issue(rev.sha, "duplicate_point", repr(key)))
            continue
        seen.add(key)

        snaps.append(Snapshot(
            handle=entry.handle,
            slug=entry.slug,
            app_name=entry.app_name,
            version_name=doc.get("version"),
            source="exodus-git",
            analyzer="exodus",
            catalog_version=None,
            observed_at=rev.authored_at,
            previous_observed_at=snaps[-1].observed_at if snaps else None,
            report_date=doc.get("report_date"),
            permissions=sorted(doc.get("permissions") or []),
            trackers=name_trackers(doc.get("trackers") or [], tracker_names),
            quality_flags=_quality_flags(doc),
            provenance_ref=rev.sha,
        ))

    return snaps, issues
