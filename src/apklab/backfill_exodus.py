"""Rebuild exodus-web snapshots from published report pages. Pure: exodusweb does the network."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone

from .catalog import name_trackers
from .corpus import CorpusEntry
from .models import Snapshot

MONTHS_FR = {
    "janvier": 1, "février": 2, "mars": 3, "avril": 4, "mai": 5, "juin": 6,
    "juillet": 7, "août": 8, "septembre": 9, "octobre": 10, "novembre": 11,
    "décembre": 12,
}

# Exodus store label -> schema acquisition value. An unknown label gives null, never a guess.
ACQUISITION_BY_STORE = {
    "google play": "google-play",
    "google": "google-play",
    "apkpure": "apkpure",
}

# List page: <a href="/fr/reports/775051/" class="stretched-link report-link">.
_ANCHOR = re.compile(r'href="/fr/reports/(\d+)/"[^>]*\bclass="[^"]*\breport-link\b')
_VERSION_LINE = re.compile(r'<div class="small"><b>\s*Version\s+(.*?)\s*</b>\s*</div>')
_NEXT_PAGE = re.compile(r'href="\?page=(\d+)"\s*>\s*Suivant\s*<')

# Report page, technical details dialog: <li><b>Label&nbsp;:</b> <samp>value</samp></li>.
_MODAL_ROW = re.compile(r"<li><b>(.*?)(?:&nbsp;)?\s*:</b>\s*<samp>(.*?)</samp></li>")
_CREATED = re.compile(r"Rapport créé le\s+(\d{1,2}\s+\S+\s+\d{4}\s+\d{2}:\d{2})")
_UPDATED = re.compile(r"mis à jour le\s+(\d{1,2}\s+\S+\s+\d{4}\s+\d{2}:\d{2})")
_STORE = re.compile(r"Source(?:&nbsp;)?\s*:\s*(.*?)<br>", re.DOTALL)
_TRACKER_ID = re.compile(r"/fr/trackers/(\d+)/")
_PERMISSION = re.compile(r'<span [^>]*title="([^"]+)"')
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class ParseError(Exception):
    """The HTML lacks something every report must have."""


@dataclass
class ReportRef:
    """One row of the report list: what is known before opening the report."""
    report_id: int
    version_name: str | None
    store: str | None


@dataclass
class Report:
    report_id: int
    handle: str | None
    version_name: str | None
    version_code: int | None
    apk_sha256: str | None
    created_at: str | None
    updated_at: str | None
    store: str | None
    permissions: list[str]
    tracker_ids: list[int]


@dataclass
class Issue:
    ref: str
    reason: str
    detail: str


def parse_french_datetime(text: str) -> str | None:
    """`31 août 2026 07:31` -> `2026-08-31T07:31:00+00:00`, or None if unreadable.

    The displayed time is assumed to be UTC, as the site's own scraper does, so that dates
    from both sources stay comparable.
    """
    match = re.match(r"(\d{1,2})\s+(\S+)\s+(\d{4})\s+(\d{2}):(\d{2})", text.strip())
    if not match:
        return None
    day, month_fr, year, hour, minute = match.groups()
    month = MONTHS_FR.get(month_fr.lower())
    if not month:
        return None
    return datetime(int(year), month, int(day), int(hour), int(minute),
                    tzinfo=timezone.utc).isoformat()


def parse_list(html: str) -> tuple[list[ReportRef], int | None]:
    """A search result page -> its reports and the next page number.

    Each report's block runs from its link to the next one. A single regex could skip a
    report without a version and give it the next report's.
    """
    refs: list[ReportRef] = []
    anchors = list(_ANCHOR.finditer(html))
    for n, anchor in enumerate(anchors):
        end = anchors[n + 1].start() if n + 1 < len(anchors) else len(html)
        block = html[anchor.end():end]
        version = store = None
        line = _VERSION_LINE.search(block)
        if line:
            version, store = _split_version(line.group(1))
        refs.append(ReportRef(int(anchor.group(1)), version, store))

    next_page = _NEXT_PAGE.search(html)
    return refs, int(next_page.group(1)) if next_page else None


def _split_version(text: str) -> tuple[str | None, str | None]:
    """`577.0.0.50.72 - google` -> `("577.0.0.50.72", "google")`.

    A suffix containing a space is not a store: "2.1 - beta 3" must stay whole.
    """
    head, sep, tail = text.rpartition(" - ")
    if sep and head and " " not in tail:
        return head.strip() or None, tail.strip().lower() or None
    return text.strip() or None, None


def dedupe_by_version(refs: list[ReportRef]) -> tuple[list[ReportRef], list[Issue]]:
    """Keep the oldest report of each version.

    Exodus often rescans a version, and the first scan dates its appearance best. Report
    ids grow over time, so the lowest id is the first scan. Reports without a readable
    version cannot be compared and are all kept.
    """
    kept: dict[str, ReportRef] = {}
    unversioned: list[ReportRef] = []
    issues: list[Issue] = []

    for ref in refs:
        if ref.version_name is None:
            unversioned.append(ref)
            continue
        seen = kept.get(ref.version_name)
        if seen is None:
            kept[ref.version_name] = ref
            continue
        older, dropped = ((ref, seen) if ref.report_id < seen.report_id
                          else (seen, ref))
        kept[ref.version_name] = older
        issues.append(Issue(str(dropped.report_id), "duplicate_version",
                            f"version {dropped.version_name} already covered by "
                            f"report {older.report_id}"))

    ordered = sorted([*kept.values(), *unversioned], key=lambda r: r.report_id)
    return ordered, issues


def parse_report(html: str, report_id: int) -> Report:
    """A report page -> the facts it states.

    Trackers and permissions are read only within their own sections: the navigation bar
    also links to trackers, and other icons carry tooltips.
    """
    fields = {_clean(k): _clean(v) for k, v in _MODAL_ROW.findall(html)}
    created = _CREATED.search(html)
    updated = _UPDATED.search(html)
    store_label = _STORE.search(html)

    trackers_at = html.find('id="trackers"')
    permissions_at = html.find('id="permissions"')
    if permissions_at < 0:
        raise ParseError(f"report {report_id}: no permissions section")

    tracker_ids = sorted({int(i) for i in
                          _TRACKER_ID.findall(html[max(trackers_at, 0):permissions_at])})
    permissions = sorted(set(_PERMISSION.findall(html[permissions_at:])))

    checksum = fields.get("Somme de contrôle")
    version_code = fields.get("Code de version")
    store_name = _clean(store_label.group(1)) if store_label else None

    return Report(
        report_id=report_id,
        handle=fields.get("Identifiant"),
        version_name=fields.get("Version"),
        version_code=int(version_code) if version_code and version_code.isdigit() else None,
        apk_sha256=checksum if checksum and _SHA256.match(checksum) else None,
        created_at=parse_french_datetime(created.group(1)) if created else None,
        updated_at=parse_french_datetime(updated.group(1)) if updated else None,
        store=store_name.lower() if store_name else None,
        permissions=permissions,
        tracker_ids=tracker_ids,
    )


def _clean(text: str) -> str:
    return re.sub(r"\s+", " ", text.replace("&nbsp;", " ")).strip()


def _quality_flags(report: Report, ref: ReportRef | None,
                   version_name: str | None) -> list[str]:
    flags: list[str] = []
    if not version_name:
        flags.append("missing_version_name")
    if not report.tracker_ids:
        flags.append("empty_trackers")
    if report.updated_at:
        # Trackers come from the catalogue on the rescan date, not the creation date, so a
        # tracker change may be due to the catalogue alone.
        flags.append("report_updated")
    if ref and ref.version_name and report.version_name \
            and ref.version_name != report.version_name:
        flags.append("version_mismatch")
    return flags


def snapshot_for(entry: CorpusEntry,
                 report: Report,
                 tracker_names: dict[int, str],
                 ref: ReportRef | None = None) -> tuple[Snapshot | None, Issue | None]:
    """A report -> an exodus-web snapshot, or the recorded reason for rejecting it.

    catalog_version stays null: the page does not say which catalogue detected its
    trackers, so tracker deltas from this source are catalog_unknown. The app name comes
    from the corpus because the page title can be an unresolved reference (@7F1400C5).
    """
    if report.handle and report.handle != entry.handle:
        return None, Issue(str(report.report_id), "handle_mismatch",
                           f"{report.handle!r} instead of {entry.handle!r}")
    if not report.created_at:
        return None, Issue(str(report.report_id), "missing_report_date",
                           "unreadable creation date")

    version_name = report.version_name or (ref.version_name if ref else None)
    store = report.store or (ref.store if ref else None)

    return Snapshot(
        handle=entry.handle,
        slug=entry.slug,
        app_name=entry.app_name,
        version_name=version_name,
        version_code=report.version_code,
        source="exodus-web",
        acquisition=ACQUISITION_BY_STORE.get(store or ""),
        apk_sha256=report.apk_sha256,
        analyzer="exodus",
        catalog_version=None,
        observed_at=report.created_at,
        report_date=report.created_at,
        report_updated_at=report.updated_at,
        permissions=report.permissions,
        trackers=name_trackers(report.tracker_ids, tracker_names),
        quality_flags=_quality_flags(report, ref, version_name),
        provenance_ref=str(report.report_id),
    ), None
