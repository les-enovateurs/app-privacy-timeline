"""The project command end to end, on a fake site.

test_project covers the decisions; this checks what the command does to files that belong
to another repository.
"""

import json

import pytest

from apklab import cli, corpus, project, store
from apklab.corpus import CorpusEntry
from apklab.models import Snapshot

SLUG = "carrefour"
HANDLE = "com.carrefour.fid.android"

SITE_FILE = {"app_name": "Carrefour", "handle": HANDLE, "version": "23.0.0",
         "report_date": "2026-04-18T16:17:00.000Z",
         "permissions": ["android.permission.INTERNET"],
         "trackers": [49, 12], "slug_playstore": HANDLE}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    corpus.write([CorpusEntry(slug=SLUG, handle=HANDLE, app_name="Carrefour")],
                 tmp_path / "corpus.json")
    monkeypatch.setattr(cli, "CORPUS_PATH", tmp_path / "corpus.json")
    monkeypatch.setattr(cli, "SNAPSHOT_ROOT", tmp_path / "snapshots")
    monkeypatch.setattr(cli, "RUNS_ROOT", tmp_path / "runs")
    (tmp_path / "public" / "data" / "compare").mkdir(parents=True)
    return tmp_path


def compare(lab):
    return lab / "public" / "data" / "compare"


def write_site_file(lab, slug: str, doc: dict) -> "object":
    """Written in the exact format of the site: indent 2, no final newline."""
    path = compare(lab) / f"{slug}.json"
    path.write_text(project.dumps(doc), "utf-8")
    return path


def store_snapshot(lab, **kw):
    defaults = dict(handle=HANDLE, slug=SLUG, app_name="Carrefour",
                    version_name="23.0.0", source="exodus-git",
                    observed_at="2026-04-18T18:17:00+02:00",
                    report_date="2026-04-18T16:17:00.000Z",
                    permissions=["android.permission.INTERNET"],
                    trackers=[{"id": 12, "name": "A"}, {"id": 49, "name": "B"}])
    store.ingest(lab / "snapshots", [Snapshot(**{**defaults, **kw})], write=True)


def run_project(lab, *args) -> int:
    return cli.main(["--site-repo", str(lab), "project", *args])


def last_report(lab) -> dict:
    return json.loads(sorted((lab / "runs").glob("*.json"))[-1].read_text("utf-8"))


# ---------------------------------------------------------------- round trip

def test_an_up_to_date_file_is_left_untouched(lab, capsys):
    path = write_site_file(lab, SLUG, SITE_FILE)
    before = path.read_bytes()
    store_snapshot(lab)

    assert run_project(lab, "--all", "--write") == 0

    assert path.read_bytes() == before
    assert "1 unchanged" in capsys.readouterr().err


def test_a_reordering_does_not_rewrite_the_file(lab, capsys):
    """Site files list trackers in Exodus order; sorting them would be a diff without a fact."""
    path = write_site_file(lab, SLUG, SITE_FILE)
    before = path.read_bytes()
    store_snapshot(lab, trackers=[{"id": 49, "name": "B"}, {"id": 12, "name": "A"}])

    run_project(lab, "--all", "--write")

    assert path.read_bytes() == before


def test_a_changed_fact_is_written(lab, capsys):
    path = write_site_file(lab, SLUG, SITE_FILE)
    store_snapshot(lab, version_name="24.0.0",
                   permissions=["android.permission.CAMERA"],
                   report_date="2026-06-01T10:00:00.000Z")

    run_project(lab, "--all", "--write")
    doc = json.loads(path.read_text("utf-8"))

    assert doc["version"] == "24.0.0"
    assert doc["permissions"] == ["android.permission.CAMERA"]
    assert doc["report_date"] == "2026-06-01T10:00:00.000Z"
    assert doc["slug_playstore"] == HANDLE


def test_the_file_stays_readable_line_by_line(lab, capsys):
    """Otherwise the review diff would be a single 2 KB line."""
    path = write_site_file(lab, SLUG, SITE_FILE)
    store_snapshot(lab, version_name="24.0.0")

    run_project(lab, "--all", "--write")
    text = path.read_text("utf-8")

    assert text.startswith("{\n  ")
    assert not text.endswith("\n")


# ------------------------------------------------------------------ refusals

def test_a_site_ahead_of_the_store_is_not_overwritten(lab, capsys):
    path = write_site_file(lab, SLUG, SITE_FILE)
    before = path.read_bytes()
    store_snapshot(lab, version_name="22.0.0", report_date="2025-09-13T10:00:00.000Z")

    assert run_project(lab, "--all", "--write") == 0

    assert path.read_bytes() == before
    assert "1 site ahead" in capsys.readouterr().err
    assert last_report(lab)["apps"][0]["files"][0]["status"] == "site_ahead"


def test_force_overrides_a_site_ahead(lab, capsys):
    path = write_site_file(lab, SLUG, SITE_FILE)
    store_snapshot(lab, version_name="22.0.0", report_date="2025-09-13T10:00:00.000Z")

    run_project(lab, "--all", "--force", "--write")

    assert json.loads(path.read_text("utf-8"))["version"] == "22.0.0"


def test_a_latest_point_without_tracker_analysis_skips_the_application(lab, capsys):
    """Publishing its empty list would claim the application has no tracker."""
    path = write_site_file(lab, SLUG, SITE_FILE)
    before = path.read_bytes()
    store_snapshot(lab)
    # `store.ingest` now refuses this flag, but the store is append-only: points already
    # written stay there. Hence the line added by hand.
    line = json.dumps({**Snapshot(
        handle=HANDLE, slug=SLUG, app_name="Carrefour", version_name="23.6.0",
        source="apk-static", acquisition="apkpure",
        observed_at="2026-09-09T14:38:52+00:00", permissions=["android.permission.INTERNET"],
        trackers=[], quality_flags=["trackers_not_analyzed"]).to_dict(),
        "previous_observed_at": "2026-04-18T18:17:00+02:00"}, ensure_ascii=False,
        sort_keys=True)
    series = lab / "snapshots" / f"{HANDLE}.jsonl"
    series.write_text(series.read_text("utf-8") + line + "\n", "utf-8")

    run_project(lab, "--all", "--write")

    assert path.read_bytes() == before
    assert "1 without tracker analysis" in capsys.readouterr().err
    assert last_report(lab)["apps"][0]["status"] == "trackers_not_analyzed"


def test_an_application_without_snapshot_is_reported(lab, capsys):
    write_site_file(lab, SLUG, SITE_FILE)
    assert run_project(lab, "--all") == 0
    assert "1 without snapshot" in capsys.readouterr().err


def test_an_unreadable_file_does_not_stop_the_command(lab, capsys):
    (compare(lab) / f"{SLUG}.json").write_text("{not json", "utf-8")
    store_snapshot(lab)

    assert run_project(lab, "--all", "--write") == 0

    assert "1 error(s)" in capsys.readouterr().err
    assert last_report(lab)["apps"][0]["files"][0]["status"] == "error"


# ------------------------------------------------------------------- writing

def test_a_dry_run_writes_nothing(lab, capsys):
    path = write_site_file(lab, SLUG, SITE_FILE)
    before = path.read_bytes()
    store_snapshot(lab, version_name="24.0.0")

    assert run_project(lab, "--all") == 0

    assert path.read_bytes() == before
    assert not (lab / "runs").exists()
    err = capsys.readouterr().err
    assert "1 to change" in err
    assert "dry-run" in err


def test_a_missing_file_is_created(lab, capsys):
    store_snapshot(lab)
    run_project(lab, "--all", "--write")

    doc = json.loads((compare(lab) / f"{SLUG}.json").read_text("utf-8"))
    assert doc["app_name"] == "Carrefour"
    assert doc["handle"] == HANDLE
    assert doc["version"] == "23.0.0"


def test_both_files_of_a_shared_handle_are_written(lab, capsys):
    corpus.write([CorpusEntry(slug=SLUG, handle=HANDLE, app_name="Carrefour",
                              aliases=["carrefour-drive"])], lab / "corpus.json")
    store_snapshot(lab)

    run_project(lab, "--all", "--write")

    assert (compare(lab) / f"{SLUG}.json").exists()
    assert (compare(lab) / "carrefour-drive.json").exists()
    assert "2 file(s)" in capsys.readouterr().err


def test_out_replaces_the_default_directory(lab, capsys):
    elsewhere = lab / "elsewhere"
    elsewhere.mkdir()
    store_snapshot(lab)

    run_project(lab, "--all", "--out", str(elsewhere), "--write")

    assert (elsewhere / f"{SLUG}.json").exists()
    assert not (compare(lab) / f"{SLUG}.json").exists()


def test_a_missing_output_directory_is_an_error(lab, capsys):
    assert run_project(lab, "--all", "--out", str(lab / "nowhere")) == 1
    assert "output directory not found" in capsys.readouterr().err


def test_the_command_reminds_of_the_human_review(lab, capsys):
    write_site_file(lab, SLUG, SITE_FILE)
    store_snapshot(lab)
    run_project(lab, "--all")

    assert "git -C" in capsys.readouterr().err


def test_the_report_details_the_change(lab, capsys):
    write_site_file(lab, SLUG, SITE_FILE)
    store_snapshot(lab, version_name="24.0.0", report_date="2026-06-01T10:00:00.000Z")

    run_project(lab, "--all", "--write")
    app = last_report(lab)["apps"][0]

    assert app["status"] == "changed"
    assert app["files"][0]["changes"]["version"] == ["23.0.0", "24.0.0"]
