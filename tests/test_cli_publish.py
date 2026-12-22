"""The publish command end to end.

What matters most: the projection never lands in a versioned repository. `export` refuses
to leave the private repository; `publish` leaves it by design.
"""

import hashlib
import json

import pytest

from apklab import cli, corpus, publish, store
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
    monkeypatch.setattr(cli, "PUBLIC_ROOT", tmp_path / "dist-public")

    corpus.write([corpus.CorpusEntry(slug="x", handle="com.app.x", app_name="X")],
                 tmp_path / "corpus.json")
    (tmp_path / "endpoints.json").write_text(json.dumps({"hosts": [
        {"host": "api.thirdparty.com", "apps": ["com.app.x", "com.app.y"], "app_count": 2,
         "class": "endpoint", "first_party": False, "owner_packages": ["com.thirdparty.sdk"],
         "owner_package_count": 1},
        {"host": "www.w3.org", "apps": ["com.app.x"], "app_count": 1,
         "class": "doc", "first_party": False, "owner_packages": [],
         "owner_package_count": 0}]}), "utf-8")
    (tmp_path / "keys.json").write_text(json.dumps({"accounts": [
        {"id": "firebase", "apps": ["com.app.x"], "app_count": 1,
         "value_prefix": "my-hea", "value_sha256": "59dccc63a2d4",
         "secret": False, "shared": False}]}), "utf-8")
    (tmp_path / "candidates.json").write_text(json.dumps({"candidates": [
        {"package": "com.vendor.sdk", "status": "pending",
         "apps": [{"handle": "com.app.x", "class_count": 12}], "app_count": 1}]}),
        "utf-8")
    return tmp_path


def store_snapshot(lab, version="1.0", observed_at="2026-09-10T00:00:00+00:00",
                   source="apk-static", permissions=("android.permission.INTERNET",)):
    store.ingest(lab / "snapshots", [Snapshot(
        handle="com.app.x", slug="x", app_name="X", version_name=version,
        source=source, acquisition="apkpure", observed_at=observed_at,
        permissions=list(permissions), trackers=[{"id": 1, "name": "A tracker"}],
        catalog_version="cat:1", size_scope="single-apk", total_bytes=1024)],
        write=True)


def run(lab, *args) -> int:
    return cli.main(["--site-repo", str(lab), "publish", "--app", "x", *args])


def read_output(lab, name="apps/x.json") -> dict:
    return json.loads((lab / "dist-public" / name).read_text("utf-8"))


# ----------------------------------------------------------------- git guard

def test_an_output_inside_another_git_repository_is_refused(lab, tmp_path, capsys):
    site = tmp_path / "fake-site"
    (site / ".git").mkdir(parents=True)
    target = site / "public" / "data" / "apk-lab"
    store_snapshot(lab)
    assert run(lab, "--write", "--out", str(target)) == 1
    assert "another git repository" in capsys.readouterr().err
    assert not target.exists()


def test_a_directory_outside_git_is_accepted(lab, tmp_path):
    """The real target: a file drop on the deployment server."""
    store_snapshot(lab)
    file_drop = tmp_path / "srv" / "apk-lab"
    assert run(lab, "--write", "--out", str(file_drop)) == 0
    assert (file_drop / "manifest.json").exists()


# ------------------------------------------------------------ what is written

def test_a_dry_run_writes_nothing(lab, capsys):
    store_snapshot(lab)
    assert run(lab) == 0
    assert not (lab / "dist-public").exists()
    assert "dry-run" in capsys.readouterr().err


def test_the_published_document_carries_only_the_reduction(lab):
    store_snapshot(lab)
    assert run(lab, "--write") == 0
    doc = read_output(lab)
    assert doc["endpoints"]["third_party_count"] == 1
    assert [h["host"] for h in doc["endpoints"]["hosts"]] == ["api.thirdparty.com"]
    assert doc["endpoints"]["excluded_count"] == 1
    # SDK accounts per family, never their value nor its hash.
    assert doc["sdk_accounts"] == {"by_sdk": {"firebase": 1}}
    # Candidates as counts, no package name.
    assert doc["tracker_candidates"] == {"examined": 1, "by_status": {"pending": 1}}
    text = (lab / "dist-public" / "apps" / "x.json").read_text("utf-8")
    for forbidden in ("com.vendor.sdk", "my-hea", "59dccc63a2d4", "www.w3.org"):
        assert forbidden not in text


def test_the_manifest_indexes_and_hashes_each_document(lab):
    store_snapshot(lab)
    run(lab, "--write")
    m = json.loads((lab / "dist-public" / "manifest.json").read_text("utf-8"))
    assert m["app_count"] == 1
    assert m["visibility"] == "public"
    assert m["catalog_version"] == "cat:1"
    expected = hashlib.sha256(
        (lab / "dist-public" / "apps" / "x.json").read_bytes()).hexdigest()
    assert m["apps"][0]["sha256"] == expected


def test_an_application_with_nothing_to_say_is_not_published(lab, capsys):
    """An empty document would suggest an analysis that does not exist."""
    endpoints_path = lab / "endpoints.json"
    endpoints_path.write_text(json.dumps({"hosts": []}), "utf-8")
    store_snapshot(lab, source="exodus-web")
    assert run(lab, "--write") == 0
    assert not (lab / "dist-public" / "apps" / "x.json").exists()
    m = json.loads((lab / "dist-public" / "manifest.json").read_text("utf-8"))
    assert m["app_count"] == 0
    assert "with nothing to say" in capsys.readouterr().err


def test_an_unchanged_document_is_not_rewritten(lab, capsys):
    """Otherwise every pass would trigger a build of the site."""
    store_snapshot(lab)
    run(lab, "--write")
    capsys.readouterr()
    run(lab, "--write")
    assert "1 unchanged" in capsys.readouterr().err


def test_a_missing_corpus_document_stops_the_command(lab, capsys):
    """An empty slice would read as "this application contacts nobody"."""
    (lab / "endpoints.json").unlink()
    store_snapshot(lab)
    assert run(lab, "--write") == 1
    assert "endpoints.json" in capsys.readouterr().err


def test_a_one_app_run_keeps_the_other_apps_in_the_manifest(lab):
    store_snapshot(lab)
    run(lab, "--write")
    path = lab / "dist-public" / "manifest.json"
    manifest = json.loads(path.read_text("utf-8"))
    other = dict(manifest["apps"][0], slug="a", handle="com.app.a")
    path.write_text(json.dumps(dict(manifest, apps=[other, *manifest["apps"]])), "utf-8")

    assert run(lab, "--write") == 0

    after = json.loads(path.read_text("utf-8"))
    assert [app["slug"] for app in after["apps"]] == ["a", "x"]
    assert after["app_count"] == 2
