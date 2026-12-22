"""The backfill-exodus command end to end, without network.

A fake HTTP client serves edited copies of a real page. Parsing is covered by
test_backfill_exodus; this checks pagination, deduplication, caching and writing.
"""

import json
from pathlib import Path

import pytest

from apklab import cli, corpus, exodusweb
from apklab.corpus import CorpusEntry

FIXTURES = Path(__file__).parent / "fixtures" / "exodus"
HANDLE = "com.facebook.katana"
DETAIL = (FIXTURES / "report_775051.html").read_text("utf-8")


def detail_for(report_id: int, version: str, created: str) -> str:
    """The real report with another version and date."""
    return (DETAIL
            .replace("576.0.0.42.73", version)
            .replace("31 août 2026 07:31", created))


def list_page(refs: list[tuple[int, str]], next_page: int | None) -> str:
    blocks = "".join(
        f'<a href="/fr/reports/{report_id}/" class="stretched-link report-link"></a>'
        f'<div class="small"><b>Version {version} - google</b></div>'
        for report_id, version in refs)
    next_link = f'<a class="page-link" href="?page={next_page}">Suivant</a>' if next_page else ""
    return blocks + next_link


# Two pages, most recent first like Exodus, with a rescan of version 2.0 (reports 30 and
# 20) that deduplication must reduce to one report.
PAGES = {
    1: list_page([(30, "2.0"), (20, "2.0"), (10, "1.0")], next_page=2),
    2: list_page([(5, "0.9")], next_page=None),
}
DETAILS = {
    20: detail_for(20, "2.0", "1 mars 2026 10:00"),
    10: detail_for(10, "1.0", "1 février 2026 10:00"),
    5: detail_for(5, "0.9", "1 janvier 2026 10:00"),
}


class FakeClient:
    """Records its calls."""

    instances: list["FakeClient"] = []

    def __init__(self, cache_dir, delay=0.0):
        self.cache_dir = cache_dir
        self.stats = {"requests": 0, "cached": 0, "retries": 0}
        self.fetched: list[int] = []
        self.pages: list[int] = []
        FakeClient.instances.append(self)

    def list_page(self, handle, page=1):
        assert handle == HANDLE
        self.pages.append(page)
        self.stats["requests"] += 1
        return PAGES[page]

    def report(self, report_id):
        self.fetched.append(report_id)
        self.stats["requests"] += 1
        return DETAILS[report_id]


@pytest.fixture
def lab(tmp_path, site, monkeypatch):
    """A disposable work directory: a one-application corpus, no store, no runs."""
    corpus.write([CorpusEntry(slug="facebook", handle=HANDLE, app_name="Facebook")],
                 tmp_path / "corpus.json")
    monkeypatch.setattr(cli, "CORPUS_PATH", tmp_path / "corpus.json")
    monkeypatch.setattr(cli, "SNAPSHOT_ROOT", tmp_path / "snapshots")
    monkeypatch.setattr(cli, "RUNS_ROOT", tmp_path / "runs")
    monkeypatch.setattr(cli, "CACHE_ROOT", tmp_path / "cache")
    monkeypatch.setattr(exodusweb, "Client", FakeClient)
    FakeClient.instances.clear()
    return tmp_path


def run(site, *args) -> int:
    return cli.main(["--site-repo", str(site), "backfill-exodus", "--app", "facebook", *args])


def series(lab) -> list[dict]:
    path = lab / "snapshots" / f"{HANDLE}.jsonl"
    return [json.loads(line) for line in path.read_text("utf-8").splitlines()]


def test_a_full_run_follows_pagination_and_deduplicates(lab, site, capsys):
    assert run(site, "--write") == 0
    client = FakeClient.instances[0]

    assert client.pages == [1, 2]
    # 30 and 20 carry the same version: only the older one is requested.
    assert client.fetched == [5, 10, 20]


def test_snapshots_are_written_in_chronological_order(lab, site, capsys):
    run(site, "--write")
    rows = series(lab)
    assert [r["version_name"] for r in rows] == ["0.9", "1.0", "2.0"]
    assert [r["provenance_ref"] for r in rows] == ["5", "10", "20"]
    assert all(r["source"] == "exodus-web" for r in rows)
    assert rows[0]["previous_observed_at"] is None
    assert rows[2]["previous_observed_at"] == rows[1]["observed_at"]


def test_a_second_run_requests_no_report_again(lab, site, capsys):
    """Stored reports are skipped even with an empty cache, e.g. on another machine."""
    run(site, "--write")
    run(site, "--write")

    assert FakeClient.instances[1].fetched == []
    assert len(series(lab)) == 3


def test_a_dry_run_writes_neither_snapshot_nor_run_report(lab, site, capsys):
    assert run(site) == 0
    assert not (lab / "snapshots").exists()
    assert not (lab / "runs").exists()
    assert len(capsys.readouterr().out.strip().splitlines()) == 3


def test_the_run_report_lists_discarded_duplicates(lab, site, capsys):
    run(site, "--write")
    report = json.loads(next((lab / "runs").glob("*.json")).read_text("utf-8"))
    app = report["apps"][0]

    assert app["status"] == "ok"
    assert app["snapshots"] == 3
    assert [r["reason"] for r in app["rejected"]] == ["duplicate_version"]
    assert report["totals"]["http"]["requests"] == 5


def test_max_versions_takes_the_most_recent(lab, site, capsys):
    """A partial run must bring the present; later runs fill in the past."""
    run(site, "--write", "--max-versions", "1")
    assert FakeClient.instances[0].fetched == [20]
    assert [r["version_name"] for r in series(lab)] == ["2.0"]
