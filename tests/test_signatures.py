"""Signature catalog and detection: the contract taken over from exodus-core."""

import json

import pytest

from apklab import signatures


def catalog(*entries) -> dict:
    return {"trackers": {str(e["id"]): e for e in entries}}


def tracker(id_, name, code_signature):
    return {"id": id_, "name": name, "code_signature": code_signature}


def test_the_catalog_is_indexed_by_key_not_by_field():
    """/api/trackers returns {"trackers": {"1": {...}}}: the id is the key."""
    trackers = signatures.parse_catalog(catalog(tracker(1, "Teemo", "com.databerries.")))
    assert trackers == [signatures.Tracker(1, "Teemo", "com.databerries.")]


def test_a_tracker_without_code_signature_is_dropped():
    """Exodus knows some by network signature only: they can never be found in a dex."""
    trackers = signatures.parse_catalog(catalog(tracker(1, "Network only", ""),
                                                  tracker(2, "Code", "com.foo.")))
    assert [t.id for t in trackers] == [2]


def test_an_unexpected_payload_raises():
    with pytest.raises(signatures.CatalogError):
        signatures.parse_catalog({"result": []})


def test_catalog_version_has_date_count_and_hash():
    raw = json.dumps(catalog(tracker(1, "T", "a."))).encode("utf-8")
    version = signatures.catalog_version(raw, "2026-09-09")
    assert version.startswith("2026-09-09/1/sha256:")
    assert len(version.rsplit(":", 1)[1]) == 12


def test_two_different_catalogs_have_two_versions():
    a = json.dumps(catalog(tracker(1, "T", "a."))).encode("utf-8")
    b = json.dumps(catalog(tracker(1, "T", "a."), tracker(2, "U", "b."))).encode("utf-8")
    assert signatures.catalog_version(a, "2026-09-09") != \
        signatures.catalog_version(b, "2026-09-09")


def test_load_returns_the_trackers_and_the_frozen_version(tmp_path):
    """Kept in one file, so an analysis cannot claim a catalog it did not run with."""
    doc = catalog(tracker(1, "T", "com.foo."))
    doc["catalog_version"] = "2026-09-09/1/sha256:abc123abc123"
    path = tmp_path / "trackers.json"
    path.write_text(json.dumps(doc), "utf-8")

    trackers, version = signatures.load(path)
    assert [t.name for t in trackers] == ["T"]
    assert version == "2026-09-09/1/sha256:abc123abc123"


# ------------------------------------------------------------------ detection

CLASSES = ["com.example.app.Main", "com.google.android.gms.ads.AdView",
           "androidx.core.View", "com.databerries.LocationService"]
TRACKERS = signatures.parse_catalog(catalog(
    tracker(1, "Teemo", "com.databerries."),
    tracker(52, "Google AdMob", "com.google.android.gms.ads."),
    tracker(99, "Missing", "com.missing.sdk."),
))


def test_detection_returns_the_trackers_present():
    assert signatures.detect(CLASSES, TRACKERS).tracker_ids == [1, 52]


def test_a_signature_matches_inside_a_full_name():
    """As in Exodus, a signature is not only a prefix."""
    trackers = signatures.parse_catalog(catalog(tracker(7, "T", "android.gms.ads")))
    assert signatures.detect(CLASSES, trackers).tracker_ids == [7]


def test_no_class_means_no_tracker():
    assert signatures.detect([], TRACKERS).tracker_ids == []


def test_an_invalid_signature_is_recorded_and_skipped():
    """One broken third-party entry must neither fail the analysis nor vanish silently."""
    trackers = signatures.parse_catalog(catalog(tracker(3, "Broken", "com.foo.[("),
                                                  tracker(1, "Teemo", "com.databerries.")))
    detection = signatures.detect(CLASSES, trackers)
    assert detection.tracker_ids == [1]
    assert [id_ for id_, _ in detection.broken] == [3]


# --- local catalog corrections ------------------------------------------------

CORRECTION = {"corrections": [{
    "id": 1, "name": "T1", "upstream_signature": "com.oldsdk",
    "code_signature": r"com.oldsdk|com\.newsdk\.",
    "why": "SDK renamed", "observed_in": ["com.app.x 1.0"]}]}


def catalog_file(tmp_path, signature="com.oldsdk"):
    path = tmp_path / "trackers.json"
    path.write_text(json.dumps({
        "catalog_version": "2026-09-09/1/sha256:abc123abc123",
        "trackers": {"1": {"id": 1, "name": "T1", "code_signature": signature}}}), "utf-8")
    return path


def corrections(tmp_path, doc=None):
    path = tmp_path / "corrections.json"
    path.write_text(json.dumps(doc if doc is not None else CORRECTION), "utf-8")
    return path


def test_a_correction_extends_the_signature(tmp_path):
    """Exodus looks for Braze as `com.appboy`; the SDK is now `com.braze`."""
    trackers, version = signatures.load(catalog_file(tmp_path), corrections(tmp_path))
    assert signatures.detect(["com.newsdk.Sdk"], trackers).tracker_ids == [1]
    assert signatures.detect(["com.oldsdk.Sdk"], trackers).tracker_ids == [1]


def test_a_correction_changes_the_catalog_version(tmp_path):
    """An analysis made with a corrected catalog is not comparable with one made without."""
    _, plain = signatures.load(catalog_file(tmp_path))
    _, corrected = signatures.load(catalog_file(tmp_path), corrections(tmp_path))
    assert plain != corrected and corrected.startswith(plain) and "+corr:1/" in corrected


def test_a_correction_cannot_remove_a_detection(tmp_path):
    """It would be a false negative nobody sees."""
    replacing = {"corrections": [{**CORRECTION["corrections"][0],
                                  "code_signature": r"com\.newsdk\."}]}
    with pytest.raises(signatures.CatalogError, match="does not contain"):
        signatures.load(catalog_file(tmp_path), corrections(tmp_path, replacing))


def test_a_correction_without_a_reason_is_refused(tmp_path):
    """Without a reason, nobody knows which one to drop once Exodus has caught up."""
    unexplained = {"corrections": [{"id": 1, "code_signature": "com.oldsdk|com.newsdk"}]}
    with pytest.raises(signatures.CatalogError, match="correction without a reason"):
        signatures.load(catalog_file(tmp_path), corrections(tmp_path, unexplained))


def test_an_orphan_correction_is_recorded_and_skipped(tmp_path):
    """The upstream catalog changes: a stale correction must be visible without breaking
    every command.
    """
    orphan = {"corrections": [{**CORRECTION["corrections"][0], "id": 999}]}
    trackers, version = signatures.load(catalog_file(tmp_path),
                                        corrections(tmp_path, orphan))
    assert signatures.LAST_ORPHANS == [999]
    assert "+corr" not in version and len(trackers) == 1


def test_without_a_corrections_file_nothing_changes(tmp_path):
    trackers, version = signatures.load(catalog_file(tmp_path), tmp_path / "missing.json")
    assert "+corr" not in version and len(trackers) == 1


def test_a_declared_narrowing_replaces_the_upstream_signature(tmp_path):
    """Pangle searched for `com.bytedance` and counted ByteDance's hook libraries as ads."""
    narrowing = {"corrections": [{
        "id": 1, "name": "T1", "narrows": True, "upstream_signature": "com.oldsdk",
        "code_signature": r"com\.oldsdk\.ads", "why": "signature too broad",
        "observed_in": ["com.app.x 1.0"], "false_positive_in": ["com.app.y 1.0"]}]}
    trackers, _ = signatures.load(catalog_file(tmp_path), corrections(tmp_path, narrowing))
    assert signatures.detect(["com.oldsdk.hook.Hook"], trackers).tracker_ids == []
    assert signatures.detect(["com.oldsdk.ads.Banner"], trackers).tracker_ids == [1]


def test_a_narrowing_without_a_false_positive_is_refused(tmp_path):
    narrowing = {"corrections": [{**CORRECTION["corrections"][0], "narrows": True,
                                  "code_signature": r"com\.newsdk\."}]}
    with pytest.raises(signatures.CatalogError, match="names no false positive"):
        signatures.load(catalog_file(tmp_path), corrections(tmp_path, narrowing))


RETRACTION = {"retractions": [{"id": 9, "handle": "app", "versions": ["1.0"],
                               "why": "classes not in the binary", "checked_at": "2026-12-12"}]}


def test_a_retraction_removes_the_tracker_from_that_version_only(tmp_path):
    retractions = signatures.load_retractions(corrections(tmp_path, RETRACTION))
    rows = [{"handle": "app", "version_name": v, "trackers": [{"id": 9}, {"id": 2}]}
            for v in ("1.0", "2.0")]
    out = signatures.retract(rows, retractions)
    assert [[t["id"] for t in r["trackers"]] for r in out] == [[2], [9, 2]]
    assert rows[0]["trackers"] == [{"id": 9}, {"id": 2}]
    assert signatures.retracted_ids("app", retractions) == {9}


def test_a_retraction_without_a_reason_is_refused(tmp_path):
    unexplained = {"retractions": [{"id": 9, "handle": "app", "versions": ["1.0"]}]}
    with pytest.raises(signatures.CatalogError, match="retraction without a reason"):
        signatures.load_retractions(corrections(tmp_path, unexplained))


def test_an_excluded_binary_leaves_the_series(tmp_path):
    """Pinterest's ChromeOS build is a 0.2 MB web wrapper, not the app."""
    doc = {"retractions": [{"handle": "app", "versions": ["9.0"], "exclude": True,
                            "why": "web launcher", "checked_at": "2026-12-12"}]}
    retractions = signatures.load_retractions(corrections(tmp_path, doc))
    rows = [{"handle": "app", "version_name": v, "trackers": []} for v in ("1.0", "9.0")]
    assert [r["version_name"] for r in signatures.retract(rows, retractions)] == ["1.0"]


def test_an_unreadable_binary_is_not_published_as_tracker_free(tmp_path):
    """KidiConnect's code is encrypted: an empty list there means not looked at."""
    doc = {"retractions": [{"handle": "app", "versions": ["1.0"], "unreadable": True,
                            "why": "encrypted code", "checked_at": "2026-12-12"}]}
    retractions = signatures.load_retractions(corrections(tmp_path, doc))
    row, = signatures.retract([{"handle": "app", "version_name": "1.0", "trackers": []}],
                              retractions)
    assert "trackers_not_analyzed" in row["quality_flags"]
