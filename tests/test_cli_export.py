"""The export command end to end.

What matters most: the dataset is private, so the output never leaves the private
repository by accident.
"""

import json

import pytest

from apklab import cli, corpus, export, store
from apklab.models import Snapshot


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "ROOT", tmp_path)
    monkeypatch.setattr(cli, "CORPUS_PATH", tmp_path / "corpus.json")
    monkeypatch.setattr(cli, "SNAPSHOT_ROOT", tmp_path / "snapshots")
    monkeypatch.setattr(cli, "RUNS_ROOT", tmp_path / "runs")
    monkeypatch.setattr(cli, "ENDPOINTS_PATH", tmp_path / "endpoints.json")
    monkeypatch.setattr(cli, "KEYS_PATH", tmp_path / "keys.json")
    monkeypatch.setattr(cli, "CANDIDATES_PATH", tmp_path / "candidates.json")
    monkeypatch.setattr(cli, "DIST_ROOT", tmp_path / "dist")

    corpus.write([corpus.CorpusEntry(slug="x", handle="com.app.x", app_name="X")],
                 tmp_path / "corpus.json")
    (tmp_path / "endpoints.json").write_text(json.dumps({"hosts": [
        {"host": "api.thirdparty.com", "apps": ["com.app.x", "com.app.y"], "app_count": 2,
         "class": "endpoint", "first_party": False},
        {"host": "api.other.com", "apps": ["com.app.y"], "app_count": 1,
         "class": "endpoint", "first_party": False}]}), "utf-8")
    (tmp_path / "keys.json").write_text(json.dumps({"accounts": [
        {"id": "firebase-project", "apps": ["com.app.x"], "app_count": 1,
         "value": "project-x", "secret": False, "shared": False}]}), "utf-8")
    (tmp_path / "candidates.json").write_text(json.dumps({"candidates": [
        {"package": "com.thirdparty.sdk", "status": "pending",
         "apps": [{"handle": "com.app.x", "class_count": 12}], "app_count": 1}]}),
        "utf-8")
    return tmp_path


def store_snapshot(lab, version="1.0", observed_at="2026-09-10T00:00:00+00:00",
                   permissions=("android.permission.INTERNET",)):
    store.ingest(lab / "snapshots", [Snapshot(
        handle="com.app.x", slug="x", app_name="X", version_name=version,
        source="apk-static", acquisition="apkpure", observed_at=observed_at,
        permissions=list(permissions), trackers=[{"id": 1, "name": "A tracker"}],
        catalog_version="cat:1", size_scope="single-apk", total_bytes=1024)],
        write=True)


def run(lab, *args) -> int:
    return cli.main(["--site-repo", str(lab), "export", "--app", "x", *args])


def test_a_dry_run_writes_nothing(lab, capsys):
    store_snapshot(lab)
    assert run(lab) == 0
    assert not (lab / "dist").exists()
    assert "dry-run" in capsys.readouterr().err


def test_write_creates_the_document_and_the_manifest(lab, capsys):
    store_snapshot(lab)
    assert run(lab, "--write") == 0

    doc = json.loads((lab / "dist" / "apps" / "x.json").read_text("utf-8"))
    assert doc["handle"] == "com.app.x"
    assert doc["latest"]["version_name"] == "1.0"
    assert [h["host"] for h in doc["endpoints"]] == ["api.thirdparty.com"]
    assert [a["id"] for a in doc["accounts"]] == ["firebase-project"]
    assert [c["package"] for c in doc["candidates"]] == ["com.thirdparty.sdk"]

    man = json.loads((lab / "dist" / "manifest.json").read_text("utf-8"))
    assert man["app_count"] == 1
    assert man["visibility"] == "private"
    assert man["apps"][0]["file"] == "apps/x.json"


def test_the_manifest_carries_the_hash_of_its_sources(lab):
    store_snapshot(lab)
    assert run(lab, "--write") == 0
    man = json.loads((lab / "dist" / "manifest.json").read_text("utf-8"))
    files = {s["file"]: s for s in man["sources"]}
    assert set(files) == {"endpoints.json", "keys.json", "candidates.json"}
    assert all(s["present"] and len(s["sha256"]) == 64 for s in files.values())


def test_an_output_outside_the_repository_is_refused(lab, tmp_path, capsys):
    store_snapshot(lab)
    outside = tmp_path.parent / "reboot-public"
    assert run(lab, "--out", str(outside), "--write") == 1
    assert "outside the private repository" in capsys.readouterr().err
    assert not outside.exists()


def test_allow_outside_permits_an_output_outside_the_repository(lab, tmp_path):
    store_snapshot(lab)
    outside = tmp_path.parent / "reboot-public"
    assert run(lab, "--out", str(outside), "--allow-outside", "--write") == 0
    assert (outside / "apps" / "x.json").exists()


def test_a_missing_corpus_document_stops_the_command(lab, capsys):
    store_snapshot(lab)
    (lab / "keys.json").unlink()
    assert run(lab, "--write") == 1
    err = capsys.readouterr().err
    assert "keys.json" in err and "join" in err
    assert not (lab / "dist").exists()


def test_an_unchanged_document_is_not_rewritten(lab, capsys):
    store_snapshot(lab)
    assert run(lab, "--write") == 0
    before = (lab / "dist" / "apps" / "x.json").stat().st_mtime_ns
    assert run(lab, "--write") == 0
    after = (lab / "dist" / "apps" / "x.json").stat().st_mtime_ns
    assert before == after
    assert "1 unchanged" in capsys.readouterr().err


def test_a_new_permission_rewrites_the_document(lab, capsys):
    store_snapshot(lab)
    assert run(lab, "--write") == 0
    store_snapshot(lab, version="2.0", observed_at="2026-09-11T00:00:00+00:00",
                   permissions=["android.permission.INTERNET",
                                "android.permission.CAMERA"])
    assert run(lab, "--write") == 0
    doc = json.loads((lab / "dist" / "apps" / "x.json").read_text("utf-8"))
    assert doc["counts"]["snapshots"] == 2
    assert doc["counts"]["deltas"] == 1
    assert doc["deltas"][0]["permissions"]["added"] == ["android.permission.CAMERA"]


def test_an_application_without_snapshot_is_declared_not_omitted(lab, capsys):
    """Dropping it silently would misstate the size of the corpus."""
    assert run(lab, "--write") == 0
    man = json.loads((lab / "dist" / "manifest.json").read_text("utf-8"))
    assert man["app_count"] == 0
    assert man["skipped"] == [{"slug": "x", "handle": "com.app.x",
                               "reason": "no_snapshot"}]
    assert not (lab / "dist" / "apps").exists()


def test_the_run_report_is_written(lab):
    store_snapshot(lab)
    assert run(lab, "--write") == 0
    reports = list((lab / "runs").glob("*.json"))
    assert len(reports) == 1
    report = json.loads(reports[0].read_text("utf-8"))
    assert report["command"] == "export"
    assert report["totals"]["written"] == 1


def test_the_scope_is_always_explicit(lab, capsys):
    with pytest.raises(SystemExit):
        cli.main(["--site-repo", str(lab), "export"])
    assert "--app" in capsys.readouterr().err


def test_the_manifest_is_printed_on_stdout(lab, capsys):
    store_snapshot(lab)
    assert run(lab) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["dataset_version"] == export.DATASET_VERSION
    assert doc["apps"][0]["slug"] == "x"


def test_a_one_app_run_keeps_the_other_apps_in_the_manifest(lab):
    store_snapshot(lab)
    run(lab, "--write")
    path = lab / "dist" / "manifest.json"
    manifest = json.loads(path.read_text("utf-8"))
    other = dict(manifest["apps"][0], slug="a", handle="com.app.a")
    path.write_text(json.dumps(dict(manifest, apps=[other, *manifest["apps"]])), "utf-8")

    assert run(lab, "--write") == 0

    after = json.loads(path.read_text("utf-8"))
    assert [app["slug"] for app in after["apps"]] == ["a", "x"]
    assert after["app_count"] == 2
