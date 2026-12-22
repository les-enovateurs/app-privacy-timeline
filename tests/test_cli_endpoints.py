"""The endpoints command end to end. It reads only stored evidence."""

import json

import pytest

from apklab import cli, evidence


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "EVIDENCE_ROOT", tmp_path / "evidence")
    monkeypatch.setattr(cli, "HOST_CLASSES_PATH", tmp_path / "host-classes.txt")
    monkeypatch.setattr(cli, "ENDPOINTS_PATH", tmp_path / "endpoints.json")
    monkeypatch.setattr(cli, "ROOT", tmp_path)
    return tmp_path


def write_evidence(lab, handle, domains, packages=("com.thirdparty.sdk",), version="1.0"):
    evidence.write(lab / "evidence", evidence.build(
        handle=handle, version_name=version, apk_sha256="ab",
        observed_at="2026-09-10T00:00:00+00:00", analyzer_version="androguard 4.1.4",
        class_names=[f"{p}.Classe" for p in packages], domains=list(domains)))


def run(lab, *args) -> int:
    return cli.main(["--site-repo", str(lab), "endpoints", *args])


def test_missing_evidence_is_an_error(lab, capsys):
    assert run(lab) == 1
    assert "no evidence" in capsys.readouterr().err


def test_a_dry_run_writes_nothing(lab, capsys):
    write_evidence(lab, "com.app.x", ["api.thirdparty.com"])
    assert run(lab) == 0
    assert not (lab / "endpoints.json").exists()
    assert "dry-run" in capsys.readouterr().err


def test_write_keeps_rejected_hosts_with_their_class(lab, capsys):
    write_evidence(lab, "com.app.x", ["api.thirdparty.com", "user.id", "www.example.com"])
    assert run(lab, "--write") == 0
    doc = json.loads((lab / "endpoints.json").read_text("utf-8"))
    assert doc["app_count"] == 1
    assert doc["counts"] == {"endpoint": 1, "doc": 0, "placeholder": 1, "code": 1,
                             "invalid": 0, "infra": 0}
    classes = {h["host"]: h["class"] for h in doc["hosts"]}
    assert classes == {"api.thirdparty.com": "endpoint", "user.id": "code",
                       "www.example.com": "placeholder"}


def test_the_manual_classification_is_used(lab, capsys):
    """Without the table, `adj.st` would be classified as `code`."""
    (lab / "host-classes.txt").write_text("endpoint adj.st\ndoc schemas.thirdparty.com\n",
                                          "utf-8")
    write_evidence(lab, "com.app.x", ["adj.st", "schemas.thirdparty.com"])
    assert run(lab, "--write") == 0
    doc = json.loads((lab / "endpoints.json").read_text("utf-8"))
    assert {h["host"]: h["class"] for h in doc["hosts"]} == {
        "adj.st": "endpoint", "schemas.thirdparty.com": "doc"}
    assert "1 publishable third-party endpoint(s)" in capsys.readouterr().err


def test_only_filters_the_hosts_but_not_the_counts(lab, capsys):
    """The counts cover every host, so filtering never hides how many were excluded."""
    write_evidence(lab, "com.app.x", ["api.thirdparty.com", "user.id"])
    assert run(lab, "--only", "code", "--write") == 0
    doc = json.loads((lab / "endpoints.json").read_text("utf-8"))
    assert [h["host"] for h in doc["hosts"]] == ["user.id"]
    assert doc["counts"]["endpoint"] == 1


def test_prevalence_counts_applications(lab, capsys):
    write_evidence(lab, "com.app.x", ["api.thirdparty.com"])
    write_evidence(lab, "com.app.y", ["api.thirdparty.com"])
    assert run(lab, "--write") == 0
    doc = json.loads((lab / "endpoints.json").read_text("utf-8"))
    host = doc["hosts"][0]
    assert host["app_count"] == 2
    assert host["apps"] == ["com.app.x", "com.app.y"]
    assert host["owner_packages"] == ["com.thirdparty.sdk"]
