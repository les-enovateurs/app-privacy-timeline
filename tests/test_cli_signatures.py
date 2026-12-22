"""`signatures fetch` stores the catalog. No network in the tests."""

import json

import pytest

from apklab import cli, exodusweb, signatures

CATALOG = {"trackers": {
    "1": {"id": 1, "name": "Teemo", "code_signature": "com.databerries."},
    "2": {"id": 2, "name": "Network only", "code_signature": ""},
}}


class FakeClient:
    def __init__(self, cache_dir, delay=0.0):
        self.urls = []

    def get(self, url):
        self.urls.append(url)
        return json.dumps(CATALOG)


class BrokenClient(FakeClient):
    def get(self, url):
        raise exodusweb.HttpError("HTTP 429 on " + url)


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "SIGNATURES_PATH", tmp_path / "signatures" / "trackers.json")
    monkeypatch.setattr(cli, "CACHE_ROOT", tmp_path / "cache")
    monkeypatch.setattr(exodusweb, "Client", FakeClient)
    return tmp_path


def test_a_dry_run_reports_without_writing(lab, capsys):
    assert cli.main(["signatures", "fetch"]) == 0
    assert "1 tracker(s) with a code signature" in capsys.readouterr().out
    assert not (lab / "signatures" / "trackers.json").exists()


def test_write_stores_the_list_with_its_version(lab, capsys):
    """A tracker count means nothing without the catalog that produced it."""
    assert cli.main(["signatures", "fetch", "--write"]) == 0
    doc = json.loads((lab / "signatures" / "trackers.json").read_text("utf-8"))

    assert doc["trackers"]["1"]["name"] == "Teemo"
    assert doc["catalog_version"].endswith(f"/2/sha256:{doc['catalog_version'][-12:]}")

    trackers, version = signatures.load(lab / "signatures" / "trackers.json")
    assert [t.id for t in trackers] == [1]
    assert version == doc["catalog_version"]


def test_a_network_error_leaves_no_partial_catalog(lab, monkeypatch, capsys):
    monkeypatch.setattr(exodusweb, "Client", BrokenClient)
    assert cli.main(["signatures", "fetch", "--write"]) == 1
    assert not (lab / "signatures" / "trackers.json").exists()


def test_requested_url(lab, capsys):
    cli.main(["signatures", "fetch"])
    assert signatures.CATALOG_URL.endswith("/api/trackers")
