"""The read and local-write subcommands, end to end."""

import json

import pytest

from apklab import cli, corpus, store
from apklab.corpus import CorpusEntry
from apklab.models import Snapshot

SLUG = "carrefour"
HANDLE = "com.carrefour.fid.android"


@pytest.fixture
def lab(tmp_path, monkeypatch):
    corpus.write([CorpusEntry(slug=SLUG, handle=HANDLE, app_name="Carrefour")],
                 tmp_path / "corpus.json")
    monkeypatch.setattr(cli, "CORPUS_PATH", tmp_path / "corpus.json")
    monkeypatch.setattr(cli, "SNAPSHOT_ROOT", tmp_path / "snapshots")
    monkeypatch.setattr(cli, "DELTA_ROOT", tmp_path / "deltas")
    return tmp_path


def snapshot(version, when, permissions=("android.permission.INTERNET",),
             trackers=(12,), **kw):
    return Snapshot(handle=HANDLE, slug=SLUG, app_name="Carrefour",
                    version_name=version, source=kw.pop("source", "exodus-git"),
                    observed_at=when, report_date=when, permissions=list(permissions),
                    trackers=[{"id": i, "name": f"T{i}"} for i in trackers], **kw)


def store_snapshots(lab, *snaps):
    store.ingest(lab / "snapshots", list(snaps), write=True)


def store_two_points(lab):
    store_snapshots(lab,
                    snapshot("23.0.0", "2026-01-01T00:00:00+00:00"),
                    snapshot("23.6.0", "2026-02-01T00:00:00+00:00",
                             permissions=["android.permission.INTERNET",
                                          "android.permission.CAMERA"]))


def run(lab, *args) -> int:
    return cli.main(["--site-repo", str(lab), *args])


# --- scope, shared by every command ------------------------------------------

def test_without_a_scope_the_command_refuses(lab, capsys):
    """Never the whole corpus by default."""
    with pytest.raises(SystemExit):
        run(lab, "diff")
    assert "specify --app <slug> or --all" in capsys.readouterr().err


def test_an_unknown_slug_is_reported(lab, capsys):
    with pytest.raises(SystemExit):
        run(lab, "diff", "--app", "missing")
    assert "slug not in the corpus: missing" in capsys.readouterr().err


# --- diff --------------------------------------------------------------------

def test_diff_dry_run_prints_deltas_without_writing(lab, capsys):
    store_two_points(lab)
    assert run(lab, "diff", "--app", SLUG) == 0
    out = capsys.readouterr()
    delta = json.loads(out.out.strip())
    assert delta["permissions"]["added"] == ["android.permission.CAMERA"]
    assert not (lab / "deltas").exists()
    assert "dry-run" in out.err


def test_diff_write_creates_the_delta_file(lab):
    store_two_points(lab)
    assert run(lab, "diff", "--app", SLUG, "--write") == 0
    deltas = json.loads((lab / "deltas" / f"{HANDLE}.json").read_text("utf-8"))
    assert len(deltas) == 1 and deltas[0]["to_version"] == "23.6.0"


def test_diff_rewrites_the_whole_file(lab):
    """A point inserted mid-series changes the windows of its neighbours."""
    store_two_points(lab)
    run(lab, "diff", "--app", SLUG, "--write")
    store_snapshots(lab, snapshot("23.3.0", "2026-01-15T00:00:00+00:00",
                                  permissions=["android.permission.INTERNET",
                                               "android.permission.CAMERA"]))
    run(lab, "diff", "--app", SLUG, "--write")

    deltas = json.loads((lab / "deltas" / f"{HANDLE}.json").read_text("utf-8"))
    assert [d["to_version"] for d in deltas] == ["23.3.0", "23.6.0"]


def test_diff_writes_no_file_for_a_series_without_delta(lab):
    store_snapshots(lab, snapshot("23.0.0", "2026-01-01T00:00:00+00:00"))
    assert run(lab, "diff", "--app", SLUG, "--write") == 0
    assert not (lab / "deltas" / f"{HANDLE}.json").exists()


# --- store ingest -------------------------------------------------------------

def test_store_ingest_reads_a_file_and_writes(lab):
    source = lab / "input.jsonl"
    source.write_text(json.dumps(snapshot("23.0.0", "2026-01-01T00:00:00+00:00")
                                 .to_dict()) + "\n", "utf-8")
    assert run(lab, "store", "ingest", str(source), "--write") == 0
    assert len(store.read(lab / "snapshots", HANDLE)) == 1


def test_store_ingest_dry_run_writes_nothing(lab, capsys):
    source = lab / "input.jsonl"
    source.write_text(json.dumps(snapshot("23.0.0", "2026-01-01T00:00:00+00:00")
                                 .to_dict()) + "\n", "utf-8")
    assert run(lab, "store", "ingest", str(source)) == 0
    assert store.read(lab / "snapshots", HANDLE) == []
    assert "dry-run" in capsys.readouterr().err


def test_store_ingest_refuses_a_point_without_tracker_analysis(lab, capsys):
    source = lab / "input.jsonl"
    source.write_text(json.dumps(snapshot(
        "23.0.0", "2026-01-01T00:00:00+00:00", trackers=(), source="apk-static",
        quality_flags=["trackers_not_analyzed"]).to_dict()) + "\n", "utf-8")

    assert run(lab, "store", "ingest", str(source), "--write") == 0
    assert store.read(lab / "snapshots", HANDLE) == []
    assert json.loads(capsys.readouterr().err.splitlines()[0])["refused"] == 1


# --- show ---------------------------------------------------------------------

def test_show_renders_the_series_and_its_deltas(lab, capsys):
    store_two_points(lab)
    assert run(lab, "show", "--app", SLUG) == 0
    out = capsys.readouterr().out
    assert "2 snapshot(s)" in out
    assert "23.6.0" in out and "CAMERA" in out


def test_show_without_snapshot_says_so(lab, capsys):
    assert run(lab, "show", "--app", SLUG) == 0
    assert "no snapshot" in capsys.readouterr().out


def test_show_all_prints_one_line_per_application(lab, capsys):
    store_two_points(lab)
    assert run(lab, "show", "--all") == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("application")
    assert lines[1].startswith(SLUG) and "23.6.0" in lines[1]


# --- corpus and validate -------------------------------------------------------

def test_corpus_list_prints_the_corpus(lab, capsys):
    assert run(lab, "corpus", "list") == 0
    assert HANDLE in capsys.readouterr().out


def test_validate_accepts_a_valid_series(lab, capsys):
    store_two_points(lab)
    assert run(lab, "validate") == 0
    assert "2 snapshot(s) validated, 0 error(s)" in capsys.readouterr().out


def test_validate_refuses_a_value_outside_the_schema(lab, capsys):
    """CI relies on this exit code."""
    store_two_points(lab)
    series = lab / "snapshots" / f"{HANDLE}.jsonl"
    lines = series.read_text("utf-8").splitlines()
    invalid = {**json.loads(lines[0]), "source": "made-up"}
    series.write_text("\n".join([json.dumps(invalid), *lines[1:]]) + "\n", "utf-8")

    assert run(lab, "validate") == 1
    assert "source" in capsys.readouterr().err


def test_validate_accepts_the_reference_size_fields(lab, capsys):
    """Declared or not, a strict schema refuses every new static snapshot."""
    parts = [{"name": "base.apk", "kind": "base", "qualifier": None, "bytes": 1000,
              "dex_bytes": 600, "res_bytes": 300, "assets_bytes": 0, "native_bytes": 0}]
    store_snapshots(lab,
                    snapshot("23.0.0", "2026-01-01T00:00:00+00:00"),
                    snapshot("23.6.0", "2026-02-01T00:00:00+00:00", source="apk-static",
                             size_parts=parts, native_bytes_by_abi={"arm64-v8a": 0},
                             reference_bytes=1000))
    assert run(lab, "validate") == 0, capsys.readouterr().err


def test_validate_refuses_a_part_of_an_unknown_kind(lab, capsys):
    parts = [{"name": "x.apk", "kind": "mystery", "qualifier": None, "bytes": 1,
              "dex_bytes": 0, "res_bytes": 0, "assets_bytes": 0, "native_bytes": 0}]
    store_snapshots(lab, snapshot("23.0.0", "2026-01-01T00:00:00+00:00", source="apk-static",
                                  size_parts=parts))
    assert run(lab, "validate") == 1
