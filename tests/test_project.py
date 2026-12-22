"""The projection is pure and must only rewrite what changed.

Any difference in format or order would look like a new fact on the site.
"""

import json

from apklab import project


def snap(**kw) -> dict:
    """A store snapshot, reduced to the fields the projection reads."""
    return {"version_name": "1.2.3", "source": "exodus-git",
            "observed_at": "2026-04-18T18:17:00+02:00", "report_date": None,
            "permissions": ["android.permission.INTERNET"],
            "trackers": [{"id": 49, "name": "Google Firebase Analytics"}],
            "quality_flags": [], **kw}


# ------------------------------------------------------------------ site_date

def test_site_date_converts_to_utc():
    assert project.site_date("2026-04-18T18:17:00+02:00") == "2026-04-18T16:17:00.000Z"


def test_site_date_is_stable_on_the_site_format():
    assert project.site_date("2026-04-18T16:17:00.000Z") == "2026-04-18T16:17:00.000Z"


# ----------------------------------------------------------------- fields_for

def test_report_date_falls_back_to_observed_at():
    """A static analysis has no report date."""
    fields = project.fields_for(snap(source="apk-static", report_date=None))
    assert fields["report_date"] == "2026-04-18T16:17:00.000Z"


def test_a_report_date_wins_over_the_observation_date():
    fields = project.fields_for(snap(report_date="2019-10-28T20:31:00.000Z"))
    assert fields["report_date"] == "2019-10-28T20:31:00.000Z"


def test_trackers_come_out_as_bare_ids():
    """The site takes the names from its own trackers.json."""
    fields = project.fields_for(snap(trackers=[{"id": 49, "name": "X"},
                                               {"id": 12, "name": "Y"}]))
    assert fields["trackers"] == [12, 49]


# ----------------------------------------------------------------- projection

def test_an_empty_series_projects_nothing():
    assert project.projection([]) == (None, "no_snapshot")


def test_a_last_point_without_tracker_analysis_is_refused():
    """Its empty list means "not searched", never "none"."""
    series = [snap(), snap(source="apk-static", trackers=[],
                          quality_flags=["empty_trackers", "trackers_not_analyzed"])]
    assert project.projection(series) == (None, "trackers_not_analyzed")


def test_an_old_version_collected_later_is_not_authoritative():
    """`run --depth` collects old versions after newer ones."""
    series = [snap(version_name="1.124.0", observed_at="2026-06-17T07:58:13+02:00"),
             snap(version_name="1.107.0", observed_at="2026-09-11T09:52:46+00:00",
                  source="apk-static",
                  permissions=["android.permission.READ_CONTACTS"])]
    fields, refusal = project.projection(series)

    assert refusal is None
    assert fields["version"] == "1.124.0"
    assert fields["permissions"] == ["android.permission.INTERNET"]


def test_an_incomplete_newest_version_is_always_refused():
    """Even when a complete older version was collected after it."""
    series = [snap(version_name="1.124.0", source="apk-static", trackers=[],
                  quality_flags=["trackers_not_analyzed"]),
             snap(version_name="1.107.0", source="apk-static",
                  observed_at="2026-09-11T09:52:46+00:00")]
    assert project.projection(series) == (None, "trackers_not_analyzed")


def test_the_last_of_two_analyses_of_one_version_wins():
    series = [snap(source="apk-static", permissions=["android.permission.CAMERA"]),
             snap(source="apk-static", permissions=["android.permission.NFC"])]
    fields, _ = project.projection(series)
    assert fields["permissions"] == ["android.permission.NFC"]


def test_an_empty_list_without_the_flag_is_a_fact_and_is_projected():
    """Exodus searched and found nothing."""
    fields, refusal = project.projection([snap(trackers=[],
                                             quality_flags=["empty_trackers"])])
    assert refusal is None
    assert fields["trackers"] == []


def test_the_newest_version_is_authoritative():
    series = [snap(version_name="1.0.0"), snap(version_name="2.0.0")]
    assert project.projection(series)[0]["version"] == "2.0.0"


# ------------------------------------------------------------------ apply_to

SITE_PAGE = {"app_name": "Carrefour", "handle": "com.carrefour.fid.android",
         "version": "23.0.0", "report_date": "2026-04-18T16:17:00.000Z",
         "permissions": ["android.permission.INTERNET"],
         "trackers": [12, 49], "slug_playstore": "com.carrefour.fid.android"}


def test_the_fields_of_the_site_survive():
    fields = project.fields_for(snap())
    doc = project.apply_to(SITE_PAGE, "Carrefour", "com.carrefour.fid.android", fields)
    assert doc["slug_playstore"] == "com.carrefour.fid.android"


def test_existing_key_order_is_kept():
    """Reordering would rewrite the whole file in the review diff."""
    unordered = {"handle": "com.x", "app_name": "X", "trackers": [1],
                "permissions": [], "version": "1", "report_date": None}
    doc = project.apply_to(unordered, "X", "com.x", project.fields_for(snap()))
    assert list(doc.keys()) == list(unordered.keys())


def test_reordering_is_not_a_change():
    record = dict(SITE_PAGE, trackers=[49, 12])
    fields = project.fields_for(snap(trackers=[{"id": 12, "name": "a"},
                                               {"id": 49, "name": "b"}]))
    doc = project.apply_to(record, "Carrefour", "com.carrefour.fid.android", fields)
    assert doc["trackers"] == [49, 12]


def test_a_changed_set_is_rewritten_sorted():
    fields = project.fields_for(snap(trackers=[{"id": 49, "name": "b"},
                                               {"id": 3, "name": "c"}]))
    doc = project.apply_to(SITE_PAGE, "Carrefour", "com.carrefour.fid.android", fields)
    assert doc["trackers"] == [3, 49]


def test_app_name_is_only_written_on_creation():
    """Writing it again would undo a rename made on the site."""
    doc = project.apply_to(dict(SITE_PAGE, app_name="Carrefour Drive"), "Carrefour",
                           "com.carrefour.fid.android", project.fields_for(snap()))
    assert doc["app_name"] == "Carrefour Drive"

    created = project.apply_to(None, "Carrefour", "com.carrefour.fid.android",
                            project.fields_for(snap()))
    assert created["app_name"] == "Carrefour"
    assert created["handle"] == "com.carrefour.fid.android"


# ----------------------------------------------------------------- site_ahead

def test_a_newer_site_record_is_reported():
    fields = project.fields_for(snap(report_date="2025-09-13T10:00:00.000Z"))
    assert project.site_ahead(SITE_PAGE, fields) is True


def test_an_older_site_record_does_not_block():
    fields = project.fields_for(snap(report_date="2026-06-01T10:00:00.000Z"))
    assert project.site_ahead(SITE_PAGE, fields) is False


def test_a_missing_or_undated_record_does_not_block():
    fields = project.fields_for(snap())
    assert project.site_ahead(None, fields) is False
    assert project.site_ahead({"report_date": None}, fields) is False


# --------------------------------------------------------------------- dumps

def test_dumps_reproduces_the_site_format():
    """Indent of 2, unescaped unicode, no trailing newline."""
    text = project.dumps({"app_name": "Café", "permissions": ["A", "B"]})

    assert text.startswith('{\n  "app_name": "Café"')
    assert not text.endswith("\n")
    assert json.loads(text)["app_name"] == "Café"


def test_dumps_round_trips_a_site_record_byte_for_byte():
    original = json.dumps(SITE_PAGE, ensure_ascii=False, indent=2)
    assert project.dumps(json.loads(original)) == original


# ------------------------------------------------------------------- changes

def test_changes_reports_what_moves():
    fields = project.fields_for(snap(version_name="24.0.0",
                                     permissions=["android.permission.CAMERA"]))
    moved = project.changes(SITE_PAGE, fields)

    assert moved["version"] == ["23.0.0", "24.0.0"]
    assert moved["permissions"]["added"] == ["android.permission.CAMERA"]
    assert moved["permissions"]["removed"] == ["android.permission.INTERNET"]
    assert moved["trackers"]["removed"] == [12]


def test_changes_on_a_created_record():
    moved = project.changes(None, project.fields_for(snap()))
    assert moved["version"] == [None, "1.2.3"]
    assert moved["permissions"]["removed"] == []


# --- unconfirmed tracker removals ---------------------------------------

def static_snapshot(version, trackers, catalog="2026-09-09/432/sha256:aaa", when=None):
    return {"source": "apk-static", "version_name": version,
            "observed_at": when or "2026-09-10T00:00:00+00:00",
            "catalog_version": catalog, "permissions": [],
            "trackers": [{"id": i, "name": f"T{i}"} for i in trackers],
            "quality_flags": []}


def test_an_added_tracker_is_published_at_once():
    """A tracker found in the binary is a fact."""
    fields = {"trackers": [1, 2, 3], "version": "2.0"}
    projected, held = project.hold_removals({"trackers": [1, 2]}, fields,
                                            [static_snapshot("2.0", [1, 2, 3])])
    assert projected["trackers"] == [1, 2, 3] and held == []


def test_a_removal_seen_by_a_single_analysis_is_held():
    fields = {"trackers": [1, 2], "version": "2.0"}
    projected, held = project.hold_removals({"trackers": [1, 2, 9]}, fields,
                                            [static_snapshot("2.0", [1, 2])])
    assert projected["trackers"] == [1, 2, 9] and held == [9]


def test_a_removal_is_published_if_its_last_presence_is_comparable():
    """Both analyses searched the same catalog."""
    fields = {"trackers": [1], "version": "2.0"}
    series = [static_snapshot("1.9", [1, 9], when="2026-09-01T00:00:00+00:00"),
             static_snapshot("2.0", [1])]
    projected, held = project.hold_removals({"trackers": [1, 9]}, fields, series)
    assert projected["trackers"] == [1] and held == []


def test_a_removal_is_held_when_the_presence_comes_from_exodus():
    """The catalog of the Exodus report is unknown, so the two do not compare."""
    fields = {"trackers": [1], "version": "2.0"}
    series = [{"source": "exodus-web", "version_name": "1.9", "catalog_version": None,
              "observed_at": "2026-09-01T00:00:00+00:00", "permissions": [],
              "trackers": [{"id": 1, "name": "T1"}, {"id": 9, "name": "T9"}],
              "quality_flags": []},
             static_snapshot("2.0", [1])]
    projected, held = project.hold_removals({"trackers": [1, 9]}, fields, series)
    assert projected["trackers"] == [1, 9] and held == [9]


def test_a_removal_seen_only_on_a_base_apk_is_held():
    fields = {"trackers": [1], "version": "2.0"}
    series = [{**static_snapshot("1.9", [1, 9], when="2026-09-01T00:00:00+00:00"),
              "size_scope": "merged-xapk"},
             {**static_snapshot("2.0", [1]), "size_scope": "base-only"}]
    projected, held = project.hold_removals({"trackers": [1, 9]}, fields, series)
    assert projected["trackers"] == [1, 9] and held == [9]


def test_two_agreeing_analyses_do_not_confirm_a_removal():
    """The site's tracker was never in our series: analyzers disagree, nothing was removed."""
    fields = {"trackers": [1], "version": "2.0"}
    series = [static_snapshot("1.9", [1], when="2026-09-01T00:00:00+00:00"),
             static_snapshot("2.0", [1])]
    projected, held = project.hold_removals({"trackers": [1, 9]}, fields, series)
    assert projected["trackers"] == [1, 9] and held == [9]


def test_a_tracker_from_a_different_catalog_is_held():
    """It may have left the catalog, not the app."""
    fields = {"trackers": [1], "version": "2.0"}
    series = [static_snapshot("1.9", [1, 9], catalog="2026-06-01/430/sha256:bbb",
                      when="2026-09-01T00:00:00+00:00"),
             static_snapshot("2.0", [1])]
    projected, held = project.hold_removals({"trackers": [1, 9]}, fields, series)
    assert projected["trackers"] == [1, 9] and held == [9]


def test_a_record_without_trackers_holds_nothing():
    fields = {"trackers": [1], "version": "2.0"}
    projected, held = project.hold_removals(None, fields, [static_snapshot("2.0", [1])])
    assert projected["trackers"] == [1] and held == []


def test_a_retracted_tracker_leaves_the_record():
    """A retracted tracker was never in the app: its absence is not a removal to hold."""
    fields = {"trackers": [1], "version": "2.0"}
    projected, held = project.hold_removals({"trackers": [1, 9]}, fields,
                                            [static_snapshot("2.0", [1])], retracted={9})
    assert projected["trackers"] == [1] and held == []
