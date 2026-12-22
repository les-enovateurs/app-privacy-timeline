"""Rebuilding snapshots from git revisions, and the four reasons to reject one."""

import json

from apklab.backfill_git import RevisionBlob, snapshots_for
from apklab.corpus import CorpusEntry

from conftest import TRACKER_NAMES, site_page

ENTRY = CorpusEntry(slug="carrefour", handle="com.carrefour", app_name="Carrefour")


def rev(sha: str, when: str, doc) -> RevisionBlob:
    raw = doc if isinstance(doc, bytes) else json.dumps(doc).encode("utf-8")
    return RevisionBlob(sha=sha, authored_at=when, path="public/data/compare/carrefour.json",
                        raw=raw)


def build(*revs):
    return snapshots_for(ENTRY, list(revs), TRACKER_NAMES)


def test_another_handle_is_rejected():
    """Otherwise Carrefour's series would start with Fnac's permissions."""
    snaps, issues = build(
        rev("aaa", "2025-01-01T00:00:00+00:00",
            site_page("com.fnac", "5.5", "2025-01-01T00:00:00Z", ["FNAC"], [1])),
        rev("bbb", "2025-02-01T00:00:00+00:00",
            site_page("com.carrefour", "21.6", "2025-01-15T00:00:00Z", ["A"], [1])),
    )

    assert [s.version_name for s in snaps] == ["21.6"]
    assert [(i.sha, i.reason) for i in issues] == [("aaa", "handle_mismatch")]


def test_a_blob_that_is_not_an_object_is_rejected():
    snaps, issues = build(rev("aaa", "2025-01-01T00:00:00+00:00", [{"handle": "com.carrefour"}]))
    assert snaps == []
    assert [i.reason for i in issues] == ["not_an_object"]


def test_invalid_json_is_rejected():
    snaps, issues = build(rev("aaa", "2025-01-01T00:00:00+00:00", b"{not json"))
    assert snaps == []
    assert [i.reason for i in issues] == ["invalid_json"]


def test_a_point_already_seen_is_rejected():
    """The site recommits unchanged records."""
    doc = site_page("com.carrefour", "21.6", "2025-01-15T00:00:00Z", ["A"], [1])
    snaps, issues = build(rev("aaa", "2025-01-01T00:00:00+00:00", doc),
                          rev("bbb", "2025-02-01T00:00:00+00:00", doc))
    assert len(snaps) == 1
    assert [i.reason for i in issues] == ["duplicate_point"]


def test_a_rescan_of_the_same_version_is_a_distinct_point():
    snaps, _ = build(
        rev("aaa", "2025-01-01T00:00:00+00:00",
            site_page("com.carrefour", "21.6", "2025-01-15T00:00:00Z", ["A"], [1])),
        rev("bbb", "2025-02-01T00:00:00+00:00",
            site_page("com.carrefour", "21.6", "2025-02-15T00:00:00Z", ["A", "B"], [1])),
    )
    assert len(snaps) == 2


def test_each_snapshot_links_to_the_previous_date():
    snaps, _ = build(
        rev("aaa", "2025-01-01T00:00:00+00:00",
            site_page("com.carrefour", "1.0", "2025-01-01T00:00:00Z", ["A"], [])),
        rev("bbb", "2025-02-01T00:00:00+00:00",
            site_page("com.carrefour", "1.1", "2025-02-01T00:00:00Z", ["A"], [])),
    )
    assert snaps[0].previous_observed_at is None
    assert snaps[1].previous_observed_at == snaps[0].observed_at


def test_provenance_and_source():
    """Every line must stay checkable by hand against the site's git history."""
    snaps, _ = build(rev("abc123", "2025-01-01T00:00:00+00:00",
                         site_page("com.carrefour", "1.0", "2025-01-01T00:00:00Z", [], [])))
    assert snaps[0].source == "exodus-git"
    assert snaps[0].provenance_ref == "abc123"
    assert snaps[0].observed_at == "2025-01-01T00:00:00+00:00"


def test_catalog_version_stays_null():
    """Null means unknown: git does not say which catalogue Exodus used."""
    snaps, _ = build(rev("aaa", "2025-01-01T00:00:00+00:00",
                         site_page("com.carrefour", "1.0", "2025-01-01T00:00:00Z", [], [1])))
    assert snaps[0].catalog_version is None


def test_trackers_are_named_and_permissions_sorted():
    snaps, _ = build(rev("aaa", "2025-01-01T00:00:00+00:00",
                         site_page("com.carrefour", "1.0", "2025-01-01T00:00:00Z",
                               ["B", "A"], [2, 1, 1])))
    assert snaps[0].permissions == ["A", "B"]
    assert snaps[0].trackers == [{"id": 1, "name": "T1"}, {"id": 2, "name": "T2"}]


def test_a_tracker_missing_from_the_catalogue_keeps_its_id():
    snaps, _ = build(rev("aaa", "2025-01-01T00:00:00+00:00",
                         site_page("com.carrefour", "1.0", "2025-01-01T00:00:00Z", [], [9999])))
    assert snaps[0].trackers == [{"id": 9999, "name": None}]


def test_missing_fields_are_flagged_on_the_snapshot():
    snaps, _ = build(rev("aaa", "2025-01-01T00:00:00+00:00",
                         site_page("com.carrefour", None, None, ["A"], [])))
    assert sorted(snaps[0].quality_flags) == ["empty_trackers", "missing_report_date",
                                              "missing_version_name"]
