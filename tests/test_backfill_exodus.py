"""Parsing Exodus reports.

The fixtures are real, unedited pages: hand-written HTML would not reveal a template
change at Exodus, which is what breaks this module.
"""

from pathlib import Path

import pytest

from apklab import backfill_exodus as bx
from apklab.corpus import CorpusEntry

FIXTURES = Path(__file__).parent / "fixtures" / "exodus"
FACEBOOK = CorpusEntry(slug="facebook", handle="com.facebook.katana", app_name="Facebook")
NAMES = {65: "Facebook Ads", 66: "Facebook Analytics", 99: "Unknown"}


def fixture(name: str) -> str:
    return (FIXTURES / name).read_text("utf-8")


# ------------------------------------------------------------------------- list

def test_list_returns_the_25_reports_and_the_next_page():
    refs, next_page = bx.parse_list(fixture("search_facebook_p1.html"))
    assert len(refs) == 25
    assert next_page == 2
    assert refs[0] == bx.ReportRef(777787, "577.0.0.50.72", "google")


def test_empty_list_returns_nothing_and_no_next_page():
    """A handle Exodus never scanned gets a normal page with no report: not an error."""
    refs, next_page = bx.parse_list(fixture("search_unknown.html"))
    assert refs == []
    assert next_page is None


def test_version_without_a_store_stays_whole():
    html = ('<a href="/fr/reports/1/" class="stretched-link report-link"></a>'
            '<div class="small"><b>Version 2.1 - beta 3</b></div>')
    refs, _ = bx.parse_list(html)
    assert refs == [bx.ReportRef(1, "2.1 - beta 3", None)]


def test_report_without_a_version_does_not_take_the_next_one():
    html = ('<a href="/fr/reports/1/" class="stretched-link report-link"></a>'
            '<a href="/fr/reports/2/" class="stretched-link report-link"></a>'
            '<div class="small"><b>Version 9.9 - google</b></div>')
    refs, _ = bx.parse_list(html)
    assert refs[0].version_name is None
    assert refs[1].version_name == "9.9"


# ------------------------------------------------------------------------- dedupe

def test_dedupe_keeps_one_report_per_version():
    refs, _ = bx.parse_list(fixture("search_facebook_p1.html"))
    kept, issues = bx.dedupe_by_version(refs)

    versions = [ref.version_name for ref in kept]
    assert len(versions) == len(set(versions))
    assert len(kept) + len(issues) == len(refs)
    assert all(issue.reason == "duplicate_version" for issue in issues)


def test_dedupe_keeps_the_oldest_report_of_a_version():
    """The first scan is the one that dates the version's appearance."""
    refs = [bx.ReportRef(900, "1.0", "google"), bx.ReportRef(100, "1.0", "google")]
    kept, issues = bx.dedupe_by_version(refs)
    assert [ref.report_id for ref in kept] == [100]
    assert issues[0].ref == "900"


def test_dedupe_keeps_reports_without_a_version():
    refs = [bx.ReportRef(1, None, None), bx.ReportRef(2, None, None)]
    kept, issues = bx.dedupe_by_version(refs)
    assert [ref.report_id for ref in kept] == [1, 2]
    assert issues == []


# ------------------------------------------------------------------------ report

def test_report_returns_the_technical_details():
    report = bx.parse_report(fixture("report_775051.html"), 775051)
    assert report.handle == "com.facebook.katana"
    assert report.version_name == "576.0.0.42.73"
    assert report.version_code == 474227001
    assert report.apk_sha256 == \
        "2023f36cf0c81e69ae35c3ad6a120cbd449c0de4c4f346ec5b47ed96546af28e"
    assert report.created_at == "2026-08-31T07:31:00+00:00"
    assert report.updated_at is None
    assert report.store == "google play"


def test_report_counts_match_the_page_badges():
    """Scanning the whole page would find a tenth tracker, linked from the navigation bar."""
    report = bx.parse_report(fixture("report_775051.html"), 775051)
    assert len(report.tracker_ids) == 9
    assert len(report.permissions) == 92
    assert 65 in report.tracker_ids
    assert "android.permission.ACCESS_ADSERVICES_AD_ID" in report.permissions


def test_report_keeps_non_android_permissions():
    report = bx.parse_report(fixture("report_775051.html"), 775051)
    assert "com.sonyericsson.home.permission.BROADCAST_BADGE" in report.permissions


def test_report_reads_the_rescan_date():
    report = bx.parse_report(fixture("report_100000.html"), 100000)
    assert report.created_at == "2019-10-28T20:31:00+00:00"
    assert report.updated_at == "2024-07-19T01:00:00+00:00"


def test_report_without_a_permissions_section_is_an_error():
    with pytest.raises(bx.ParseError):
        bx.parse_report("<html><body>nothing</body></html>", 1)


@pytest.mark.parametrize("text, expected", [
    ("31 août 2026 07:31", "2026-08-31T07:31:00+00:00"),
    ("1 décembre 2020 00:05", "2020-12-01T00:05:00+00:00"),
    ("7 mai 2026 10:53", "2026-05-07T10:53:00+00:00"),
    ("hier", None),
    ("31 brumaire 2026 07:31", None),
])
def test_french_dates(text, expected):
    assert bx.parse_french_datetime(text) == expected


# ---------------------------------------------------------------------- snapshot

def test_snapshot_carries_its_provenance_and_the_analysed_binary():
    report = bx.parse_report(fixture("report_775051.html"), 775051)
    snap, issue = bx.snapshot_for(FACEBOOK, report, NAMES)

    assert issue is None
    assert snap.source == "exodus-web"
    assert snap.provenance_ref == "775051"
    assert snap.acquisition == "google-play"
    assert snap.apk_sha256.startswith("2023f36c")
    assert snap.observed_at == snap.report_date == "2026-08-31T07:31:00+00:00"
    assert snap.version_code == 474227001


def test_snapshot_takes_its_app_name_from_the_corpus():
    """This page's title is "Open in app"."""
    report = bx.parse_report(fixture("report_775051.html"), 775051)
    snap, _ = bx.snapshot_for(FACEBOOK, report, NAMES)
    assert snap.app_name == "Facebook"


def test_snapshot_names_known_trackers_and_leaves_the_others_null():
    report = bx.parse_report(fixture("report_775051.html"), 775051)
    snap, _ = bx.snapshot_for(FACEBOOK, report, NAMES)
    names_by_id = {t["id"]: t["name"] for t in snap.trackers}
    assert names_by_id[65] == "Facebook Ads"
    assert names_by_id[392] is None


def test_snapshot_has_no_catalogue_version():
    """The page lists its trackers, not the catalogue that detected them."""
    report = bx.parse_report(fixture("report_100000.html"), 100000)
    entry = CorpusEntry(slug="garmin", handle="com.garmin.android.apps.phonelink",
                        app_name="Garmin")
    snap, _ = bx.snapshot_for(entry, report, NAMES)
    assert snap.catalog_version is None
    assert "report_updated" in snap.quality_flags


def test_snapshot_rejects_another_package():
    report = bx.parse_report(fixture("report_775051.html"), 775051)
    other = CorpusEntry(slug="fnac", handle="com.fnac.android", app_name="Fnac")
    snap, issue = bx.snapshot_for(other, report, NAMES)
    assert snap is None
    assert issue.reason == "handle_mismatch"


def test_snapshot_rejects_an_unreadable_date():
    """Without a date the snapshot has no place in the series."""
    report = bx.parse_report(fixture("report_775051.html"), 775051)
    report.created_at = None
    snap, issue = bx.snapshot_for(FACEBOOK, report, NAMES)
    assert snap is None
    assert issue.reason == "missing_report_date"


def test_snapshot_flags_a_version_that_differs_between_list_and_report():
    report = bx.parse_report(fixture("report_775051.html"), 775051)
    ref = bx.ReportRef(775051, "999.0", "google")
    snap, _ = bx.snapshot_for(FACEBOOK, report, NAMES, ref)
    assert snap.version_name == "576.0.0.42.73"
    assert "version_mismatch" in snap.quality_flags


def test_snapshot_without_any_version_is_flagged():
    report = bx.parse_report(fixture("report_775051.html"), 775051)
    report.version_name = None
    snap, _ = bx.snapshot_for(FACEBOOK, report, NAMES, bx.ReportRef(775051, None, None))
    assert snap.version_name is None
    assert "missing_version_name" in snap.quality_flags


def test_unknown_store_gives_no_acquisition():
    report = bx.parse_report(fixture("report_775051.html"), 775051)
    report.store = "unknown store"
    snap, _ = bx.snapshot_for(FACEBOOK, report, NAMES)
    assert snap.acquisition is None
