"""The candidates command end to end, and the evidence written by analyze."""

import json
from pathlib import Path

import pytest

from apklab import cli, corpus, evidence
from apklab.corpus import CorpusEntry

APK = str(Path(__file__).parent / "fixtures" / "apk"
          / "org.fdroid.fdroid.privileged_2130.apk")
HANDLE = "org.fdroid.fdroid.privileged"


@pytest.fixture
def lab(tmp_path, monkeypatch):
    corpus.write([CorpusEntry(slug="fdroid-privileged", handle=HANDLE,
                              app_name="F-Droid Privileged")], tmp_path / "corpus.json")
    monkeypatch.setattr(cli, "CORPUS_PATH", tmp_path / "corpus.json")
    monkeypatch.setattr(cli, "SNAPSHOT_ROOT", tmp_path / "snapshots")
    monkeypatch.setattr(cli, "SIGNATURES_PATH", tmp_path / "signatures.json")
    monkeypatch.setattr(cli, "ALLOWLIST_PATH", tmp_path / "allowlist.txt")
    monkeypatch.setattr(cli, "EVIDENCE_ROOT", tmp_path / "evidence")
    monkeypatch.setattr(cli, "CANDIDATES_PATH", tmp_path / "candidates.json")
    monkeypatch.setattr(cli, "ROOT", tmp_path)
    (tmp_path / "signatures.json").write_text(json.dumps({
        "catalog_version": "2026-09-09/1/sha256:abc123abc123",
        "trackers": {"1": {"id": 1, "name": "Known",
                           "code_signature": r"com\.known\.sdk"}}}), "utf-8")
    return tmp_path


def write_evidence(lab, handle, packages, domains=(), version="1.0"):
    evidence.write(lab / "evidence", evidence.build(
        handle=handle, version_name=version, apk_sha256="ab",
        observed_at="2026-09-10T00:00:00+00:00", analyzer_version="androguard 4.1.4",
        class_names=[f"{p}.Class" for p in packages], domains=list(domains)))


def run(lab, *args) -> int:
    """Runs with the noise floor and minimum prevalence lowered to 1."""
    return cli.main(["--site-repo", str(lab), "candidates",
                     "--min-classes", "1", "--min-apps", "1", *args])


def test_missing_evidence_is_an_error(lab, capsys):
    assert run(lab) == 1
    assert "no evidence" in capsys.readouterr().err


def test_without_a_catalog_the_command_refuses(lab, capsys):
    """Every known tracker would come out as a candidate."""
    (lab / "signatures.json").unlink()
    write_evidence(lab, "com.app.x", ["com.unknown.sdk"])
    assert run(lab) == 1
    assert "signature catalog missing" in capsys.readouterr().err


def test_a_dry_run_writes_nothing(lab, capsys):
    write_evidence(lab, "com.app.x", ["com.unknown.sdk"])
    assert run(lab) == 0
    assert not (lab / "candidates.json").exists()
    assert "dry-run" in capsys.readouterr().err


def test_write_produces_a_filtered_pending_document(lab, capsys):
    write_evidence(lab, "com.app.x", ["com.unknown.sdk", "com.known.sdk", "androidx.core"],
                   domains=["api.unknown.com"])
    write_evidence(lab, "com.app.y", ["com.unknown.sdk"])
    (lab / "allowlist.txt").write_text("androidx\n", "utf-8")

    assert run(lab, "--write") == 0
    doc = json.loads((lab / "candidates.json").read_text("utf-8"))
    assert [c["package"] for c in doc["candidates"]] == ["com.unknown.sdk"]
    candidate = doc["candidates"][0]
    assert candidate["status"] == "pending" and candidate["app_count"] == 2
    assert candidate["endpoints"] == ["api.unknown.com"]
    assert doc["catalog_version"] == "2026-09-09/1/sha256:abc123abc123"


def test_a_second_pass_keeps_the_human_decision(lab):
    write_evidence(lab, "com.app.x", ["com.unknown.sdk"])
    assert run(lab, "--write") == 0
    doc = json.loads((lab / "candidates.json").read_text("utf-8"))
    doc["candidates"][0]["status"] = "rejected"
    doc["candidates"][0]["note"] = "checked by hand: rendering library"
    (lab / "candidates.json").write_text(json.dumps(doc), "utf-8")

    assert run(lab, "--write") == 0
    after = json.loads((lab / "candidates.json").read_text("utf-8"))["candidates"][0]
    assert after["status"] == "rejected" and after["note"] == "checked by hand: rendering library"


def test_the_default_minimum_prevalence_is_two(lab, capsys):
    classes = [f"com.unknown.sdk.C{n}" for n in range(9)]
    write_evidence(lab, "com.app.x", classes)
    assert cli.main(["--site-repo", str(lab), "candidates"]) == 0
    assert json.loads(capsys.readouterr().out)["candidates"] == []

    write_evidence(lab, "com.app.y", classes)
    assert cli.main(["--site-repo", str(lab), "candidates"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert [c["package"] for c in doc["candidates"]] == ["com.unknown.sdk"]


def test_the_noise_floor_is_on_by_default(lab, capsys):
    write_evidence(lab, "com.app.x", ["com.unknown.sdk"])
    assert cli.main(["--site-repo", str(lab), "candidates"]) == 0
    assert json.loads(capsys.readouterr().out)["candidates"] == []


def test_min_apps_filters(lab, capsys):
    write_evidence(lab, "com.app.x", ["com.unknown.sdk"])
    assert run(lab, "--min-apps", "2") == 0
    assert json.loads(capsys.readouterr().out)["candidates"] == []


def test_analyze_write_stores_evidence(lab, site, capsys):
    """Without it, `candidates` would have nothing to read."""
    assert cli.main(["--site-repo", str(site), "analyze", APK,
                     "--slug", "fdroid-privileged", "--write"]) == 0
    path = lab / "evidence" / HANDLE / "0.2.13.json"
    doc = json.loads(path.read_text("utf-8"))
    assert doc["handle"] == HANDLE and doc["version_name"] == "0.2.13"
    assert any(p["package"].startswith("org.fdroid") for p in doc["packages"])
    assert "evidence:" in capsys.readouterr().err


def test_analyze_without_write_stores_no_evidence(lab, site):
    assert cli.main(["--site-repo", str(site), "analyze", APK,
                     "--slug", "fdroid-privileged"]) == 0
    assert not (lab / "evidence").exists()


def test_the_ranking_hides_reviewed_packages(lab, capsys):
    write_evidence(lab, "com.app.x", ["com.unknown.sdk", "com.plumbing.sdk"])
    write_evidence(lab, "com.app.y", ["com.unknown.sdk", "com.plumbing.sdk"])
    assert run(lab, "--write") == 0
    capsys.readouterr()

    doc = json.loads((lab / "candidates.json").read_text("utf-8"))
    for candidate in doc["candidates"]:
        if candidate["package"] == "com.plumbing.sdk":
            candidate["status"] = "rejected"
    (lab / "candidates.json").write_text(json.dumps(doc, ensure_ascii=False), "utf-8")

    assert run(lab, "--by", "package") == 0
    err = capsys.readouterr().err
    assert "1 pending, 1 hidden" in err
    assert "com.unknown.sdk" in err
    assert "com.plumbing.sdk" not in err


def test_status_all_shows_the_whole_ranking(lab, capsys):
    write_evidence(lab, "com.app.x", ["com.unknown.sdk"])
    write_evidence(lab, "com.app.y", ["com.unknown.sdk"])
    assert run(lab, "--write") == 0
    doc = json.loads((lab / "candidates.json").read_text("utf-8"))
    doc["candidates"][0]["status"] = "rejected"
    (lab / "candidates.json").write_text(json.dumps(doc, ensure_ascii=False), "utf-8")
    capsys.readouterr()

    assert run(lab, "--status", "all", "--by", "package") == 0
    err = capsys.readouterr().err
    assert "com.unknown.sdk" in err
    assert "hidden" not in err


def test_the_ranking_is_grouped_by_vendor(lab, capsys):
    """One vendor, one line, however many subpackages it ships."""
    packages = ["com.vendor.sdk", "com.vendor.core", "com.vendor.internal"]
    write_evidence(lab, "com.app.x", packages)
    write_evidence(lab, "com.app.y", packages)
    assert run(lab) == 0
    err = capsys.readouterr().err
    assert "1 vendor(s)" in err
    assert "com.vendor " in err and "3 pkg" in err
    assert "com.vendor.sdk" not in err
