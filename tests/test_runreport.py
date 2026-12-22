"""The run report: no silent failure, its own included."""

import json

from apklab import runreport

TOTALS = {"apps": 1, "snapshots": 0, "written": 0, "skipped": 0, "errors": 0}


def test_a_dry_run_writes_no_report(tmp_path):
    runs = tmp_path / "runs"
    assert runreport.finish(runreport.new("run", {}), TOTALS, runs, False) is None
    assert not runs.exists()


def test_two_runs_in_the_same_second_do_not_overwrite_each_other(tmp_path):
    """File names are stamped to the second; overwriting a report would erase the status of
    apps already processed.
    """
    first = runreport.new("run", {"app": "carrefour"})
    second = dict(first, args={"app": "fnac"}, started_at=first["started_at"])

    a = runreport.finish(first, TOTALS, tmp_path, True)
    b = runreport.finish(second, TOTALS, tmp_path, True)

    assert a != b
    assert len(list(tmp_path.glob("*.json"))) == 2
    assert json.loads(a.read_text("utf-8"))["args"]["app"] == "carrefour"
    assert json.loads(b.read_text("utf-8"))["args"]["app"] == "fnac"


def test_the_report_has_one_status_per_app(tmp_path):
    report = runreport.new("run", {})
    runreport.add_app(report, "carrefour", "com.carrefour.fid.android", "ok", version="1")
    runreport.add_app(report, "fnac", "com.fnac.android", "not_listed")

    path = runreport.finish(report, TOTALS, tmp_path, True)
    apps = json.loads(path.read_text("utf-8"))["apps"]

    assert [a["status"] for a in apps] == ["ok", "not_listed"]
    assert apps[0]["version"] == "1"
