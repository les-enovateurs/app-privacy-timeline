"""The keys command end to end. It never sees a full key."""

import json

import pytest

from apklab import cli, evidence, keys


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "EVIDENCE_ROOT", tmp_path / "evidence")
    monkeypatch.setattr(cli, "KEYS_PATH", tmp_path / "keys.json")
    monkeypatch.setattr(cli, "ROOT", tmp_path)
    return tmp_path


def write_evidence(lab, handle, pairs, version="1.0"):
    evidence.write(lab / "evidence", evidence.build(
        handle=handle, version_name=version, apk_sha256="ab",
        observed_at="2026-09-10T00:00:00+00:00", analyzer_version="androguard 4.1.4",
        class_names=["com.thirdparty.sdk.Class"], domains=[],
        credentials=keys.scan(pairs)))


def run(lab, *args) -> int:
    return cli.main(["--site-repo", str(lab), "keys", *args])


def test_missing_evidence_is_an_error(lab, capsys):
    assert run(lab) == 1
    assert "no evidence" in capsys.readouterr().err


def test_a_dry_run_writes_nothing(lab, capsys):
    write_evidence(lab, "com.app.x", [("resource-string", "project_id", "project-x")])
    assert run(lab) == 0
    assert not (lab / "keys.json").exists()
    assert "dry-run" in capsys.readouterr().err


def test_a_secret_is_never_written_in_full(lab, capsys):
    write_evidence(lab, "com.app.x", [("manifest-meta-data",
                                       "com.google.android.geo.API_KEY",
                                       "AIzaSy" + "z" * 33)])
    assert run(lab, "--write") == 0
    doc = json.loads((lab / "keys.json").read_text("utf-8"))
    account = doc["accounts"][0]
    assert "value" not in account
    assert account["value_prefix"] == "AIzaSy"
    assert "AIzaSy" + "z" * 33 not in (lab / "keys.json").read_text("utf-8")


def test_a_shared_identifier_is_marked(lab, capsys):
    """Unrelated vendors do not share an account: it is a library's default value."""
    pairs = [("resource-string", "gcm_defaultSenderId", "123456789012")]
    write_evidence(lab, "com.app.x", pairs)
    write_evidence(lab, "com.app.y", pairs)
    assert run(lab, "--write") == 0
    doc = json.loads((lab / "keys.json").read_text("utf-8"))
    account = doc["accounts"][0]
    assert account["app_count"] == 2
    assert account["apps"] == ["com.app.x", "com.app.y"]
    assert account["shared"] is True
    assert "1 shared" in capsys.readouterr().err


def test_an_identifier_of_a_single_application_is_not_shared(lab, capsys):
    write_evidence(lab, "com.app.x", [("resource-string", "project_id", "project-x")])
    write_evidence(lab, "com.app.y", [("resource-string", "project_id", "project-y")])
    assert run(lab, "--write") == 0
    doc = json.loads((lab / "keys.json").read_text("utf-8"))
    assert [c["shared"] for c in doc["accounts"]] == [False, False]
    assert {c["value"] for c in doc["accounts"]} == {"project-x", "project-y"}


def test_only_shared_filters_the_output(lab, capsys):
    shared_pair = [("resource-string", "gcm_defaultSenderId", "123456789012")]
    write_evidence(lab, "com.app.x", shared_pair + [("resource-string", "project_id", "px")])
    write_evidence(lab, "com.app.y", shared_pair)
    assert run(lab, "--only-shared", "--write") == 0
    doc = json.loads((lab / "keys.json").read_text("utf-8"))
    assert [c["id"] for c in doc["accounts"]] == ["firebase-sender"]


def test_a_resource_reference_is_not_an_account(lab, capsys):
    """The manifest value is an unresolved reference, not a key we have read."""
    write_evidence(lab, "com.app.x", [("manifest-meta-data",
                                       "com.google.android.geo.API_KEY", "@7F140385")])
    assert run(lab, "--write") == 0
    doc = json.loads((lab / "keys.json").read_text("utf-8"))
    assert doc["accounts"] == []
