"""The dataset join: rows are selected per app and kept whole."""

import json

from apklab import export
from apklab.corpus import CorpusEntry


def entry(slug="x", handle="com.app.x", app_name="X", aliases=()):
    return CorpusEntry(slug=slug, handle=handle, app_name=app_name,
                       aliases=list(aliases))


def snap(version="1.0", source="apk-static", observed_at="2026-09-10T00:00:00+00:00"):
    return {"handle": "com.app.x", "slug": "x", "version_name": version,
            "source": source, "observed_at": observed_at, "permissions": [],
            "trackers": [], "quality_flags": []}


def test_plain_handles_and_handle_objects_are_read_alike():
    """`endpoints.json` lists handles, `candidates.json` lists objects."""
    assert export.handles_of({"apps": ["com.a", "com.b"]}) == {"com.a", "com.b"}
    assert export.handles_of({"apps": [{"handle": "com.a", "class_count": 3}]}) == {"com.a"}
    assert export.handles_of({}) == set()


def test_slice_for_keeps_only_the_rows_of_the_app():
    rows = [{"host": "api.tiers.com", "apps": ["com.app.x", "com.app.y"]},
            {"host": "api.autre.com", "apps": ["com.app.y"]}]
    assert [r["host"] for r in export.slice_for("com.app.x", rows)] == ["api.tiers.com"]


def test_a_slice_keeps_the_corpus_prevalence():
    rows = [{"host": "api.tiers.com", "apps": ["com.app.x", "com.app.y"], "app_count": 2}]
    rows_of_app = export.slice_for("com.app.x", rows)
    assert rows_of_app[0]["app_count"] == 2
    assert rows_of_app[0]["apps"] == ["com.app.x", "com.app.y"]


def test_the_document_counts_what_it_holds():
    series = [snap("1.0", source="exodus-git"), snap("2.0")]
    doc = export.app_document(entry(), series, [{"has_change": True}],
                              hosts=[{"host": "api.tiers.com"}],
                              accounts=[{"id": "firebase-project"}],
                              candidates=[{"package": "com.tiers.sdk"}])
    assert doc["counts"] == {"snapshots": 2, "static_analyses": 1, "deltas": 1,
                             "endpoints": 1, "accounts": 1, "candidates": 1}
    assert doc["dataset_version"] == export.DATASET_VERSION
    assert doc["latest"]["version_name"] == "2.0"


def test_latest_keeps_its_quality_flags():
    """`project` refuses such a snapshot; here the reader must be able to see the flag."""
    flagged = {**snap("2.0"), "quality_flags": ["trackers_not_analyzed"]}
    doc = export.app_document(entry(), [flagged], [], hosts=[], accounts=[],
                              candidates=[])
    assert doc["latest"]["quality_flags"] == ["trackers_not_analyzed"]


def test_an_app_without_snapshot_has_a_null_latest():
    doc = export.app_document(entry(), [], [], hosts=[], accounts=[], candidates=[])
    assert doc["latest"] is None
    assert doc["counts"]["snapshots"] == 0


def test_the_manifest_adds_up_the_documents():
    docs = [export.app_document(entry(slug="x", handle="com.app.x"), [snap()], [],
                                hosts=[{"host": "a"}], accounts=[], candidates=[]),
            export.app_document(entry(slug="y", handle="com.app.y"), [snap()], [],
                                hosts=[{"host": "b"}], accounts=[{"id": "k"}],
                                candidates=[])]
    index = [export.index_entry(d, f"apps/{d['slug']}.json") for d in docs]
    man = export.manifest(generated_at="2026-09-10T00:00:00+00:00", sources=[],
                          apps=index, skipped=[{"slug": "z", "reason": "no_snapshot"}])
    assert man["app_count"] == 2
    assert man["skipped_count"] == 1
    assert man["totals"]["endpoints"] == 2
    assert man["totals"]["accounts"] == 1
    assert man["visibility"] == "private"


def test_the_manifest_names_the_file_of_each_app():
    doc = export.app_document(entry(), [snap("3.1")], [], hosts=[], accounts=[],
                              candidates=[])
    line = export.index_entry(doc, "apps/x.json")
    assert line == {"slug": "x", "handle": "com.app.x", "file": "apps/x.json",
                     "version": "3.1", "counts": doc["counts"]}


def test_the_digest_declares_a_missing_document(tmp_path):
    assert export.digest(tmp_path / "keys.json") == {"file": "keys.json",
                                                     "present": False}


def test_the_digest_of_an_existing_document_has_its_size(tmp_path):
    path = tmp_path / "keys.json"
    path.write_text('{"accounts": []}', "utf-8")
    found = export.digest(path)
    assert found["present"] and found["bytes"] == 16
    assert len(found["sha256"]) == 64


def test_two_exports_of_the_same_state_give_the_same_bytes():
    doc = export.app_document(entry(), [snap()], [], hosts=[], accounts=[],
                              candidates=[])
    second = export.app_document(entry(), [snap()], [], hosts=[], accounts=[],
                                candidates=[])
    assert export.dumps(doc) == export.dumps(second)
    assert json.loads(export.dumps(doc))["slug"] == "x"
