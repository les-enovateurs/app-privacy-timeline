"""The analyze command end to end, on the real fixture APK."""

import json
from pathlib import Path

import pytest

from apklab import cli, corpus, store
from apklab.corpus import CorpusEntry
from apklab.models import Snapshot

APK = str(Path(__file__).parent / "fixtures" / "apk"
          / "org.fdroid.fdroid.privileged_2130.apk")
HANDLE = "org.fdroid.fdroid.privileged"
PERMISSIONS = ["android.permission.DELETE_PACKAGES", "android.permission.INSTALL_PACKAGES"]


@pytest.fixture
def lab(tmp_path, monkeypatch):
    corpus.write([CorpusEntry(slug="fdroid-privileged", handle=HANDLE,
                              app_name="F-Droid Privileged")], tmp_path / "corpus.json")
    monkeypatch.setattr(cli, "CORPUS_PATH", tmp_path / "corpus.json")
    monkeypatch.setattr(cli, "SNAPSHOT_ROOT", tmp_path / "snapshots")
    # Otherwise a test using --write would pollute the real `evidence/` directory.
    monkeypatch.setattr(cli, "EVIDENCE_ROOT", tmp_path / "evidence")
    monkeypatch.setattr(cli, "RUNS_ROOT", tmp_path / "runs")
    monkeypatch.setattr(cli, "SIGNATURES_PATH", tmp_path / "signatures.json")
    return tmp_path


def write_signatures(lab, code_signature="android.content.pm.IPackage"):
    (lab / "signatures.json").write_text(json.dumps({
        "catalog_version": "2026-09-09/1/sha256:abc123abc123",
        "trackers": {"1": {"id": 1, "name": "T1", "code_signature": code_signature}},
    }), "utf-8")


def run(site, *args) -> int:
    return cli.main(["--site-repo", str(site), "analyze", APK,
                     "--slug", "fdroid-privileged", *args])


def seed_exodus(lab, version="0.2.13", permissions=PERMISSIONS):
    store.ingest(lab / "snapshots", [Snapshot(
        handle=HANDLE, slug="fdroid-privileged", app_name="F-Droid Privileged",
        version_name=version, source="exodus-web", analyzer="exodus",
        observed_at="2026-01-01T00:00:00+00:00", report_date="2026-01-01T00:00:00+00:00",
        permissions=permissions, trackers=[], provenance_ref="123456")], write=True)


def test_without_a_catalog_the_command_refuses(lab, site, capsys):
    """An empty tracker list would mean "not searched" and read as "none found"."""
    assert run(site) == 1
    assert "signature catalog missing" in capsys.readouterr().err


def test_explicitly_skipping_the_catalog_flags_the_snapshot(lab, site, capsys):
    assert run(site, "--without-signatures") == 0
    snap = json.loads(capsys.readouterr().out.strip())
    assert "trackers_not_analyzed" in snap["quality_flags"]
    assert snap["catalog_version"] is None


def test_full_analysis(lab, site, capsys):
    write_signatures(lab)
    assert run(site) == 0
    snap = json.loads(capsys.readouterr().out.strip())

    assert snap["source"] == "apk-static"
    assert snap["version_name"] == "0.2.13"
    assert snap["permissions"] == PERMISSIONS
    assert snap["trackers"] == [{"id": 1, "name": "T1"}]
    assert snap["catalog_version"] == "2026-09-09/1/sha256:abc123abc123"
    assert snap["total_bytes"] == 45943
    assert snap["dex_method_count"] == 185


def test_a_dry_run_writes_nothing(lab, site, capsys):
    write_signatures(lab)
    run(site)
    assert not (lab / "snapshots").exists()


def test_write_stores_the_snapshot(lab, site, capsys):
    write_signatures(lab)
    run(site, "--write")
    rows = store.read(lab / "snapshots", HANDLE)
    assert len(rows) == 1
    assert rows[0]["source"] == "apk-static"


def test_comparing_without_a_reference_says_so(lab, site, capsys):
    write_signatures(lab)
    run(site, "--compare")
    assert "cannot compare" in capsys.readouterr().err


def test_identical_permissions_are_reported(lab, site, capsys):
    """Both sides read permissions from the manifest, so they must match."""
    write_signatures(lab)
    seed_exodus(lab)
    run(site, "--compare")
    out = capsys.readouterr().out
    assert "comparison with exodus-web (123456)" in out
    assert "permissions identical" in out


def test_different_permissions_stand_out(lab, site, capsys):
    """A difference means the analyzer is wrong."""
    write_signatures(lab)
    seed_exodus(lab, permissions=[*PERMISSIONS, "android.permission.RECORD_AUDIO"])
    run(site, "--compare")
    out = capsys.readouterr().out
    assert "DIFFERENT" in out
    assert "RECORD_AUDIO" in out


def test_a_local_xapk_is_merged(lab, site, capsys, two_part_xapk, monkeypatch):
    """APKPure only serves XAPK files, so a local binary is often one."""
    monkeypatch.setattr(cli, "CACHE_ROOT", lab / "cache")
    write_signatures(lab)
    assert cli.main(["--site-repo", str(site), "analyze", str(two_part_xapk),
                     "--slug", "fdroid-privileged"]) == 0
    snap = json.loads(capsys.readouterr().out.strip())

    assert snap["size_scope"] == "merged-xapk"
    assert snap["native_abis"] == ["arm64-v8a"]
    assert "merged_xapk" in snap["quality_flags"]
    assert list((lab / "cache").rglob("*.apk")) == []


def test_missing_file_is_an_error(lab, site, capsys):
    write_signatures(lab)
    assert cli.main(["--site-repo", str(site), "analyze", "/no/such/file.apk",
                     "--slug", "fdroid-privileged"]) == 1
    assert "file not found" in capsys.readouterr().err


def test_slug_outside_the_corpus_is_an_error(lab, site, capsys):
    write_signatures(lab)
    with pytest.raises(SystemExit):
        cli.main(["--site-repo", str(site), "analyze", APK, "--slug", "unknown"])
