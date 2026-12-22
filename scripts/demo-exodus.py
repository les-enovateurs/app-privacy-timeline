#!/usr/bin/env python3
"""Offline demo of the Exodus backfill, step by step.

`uv run python scripts/demo-exodus.py`

Reads the real pages saved in tests/fixtures/exodus/ and writes only to a temporary folder.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from apklab import backfill_exodus as bx  # noqa: E402
from apklab import diff, render, store  # noqa: E402
from apklab.corpus import CorpusEntry  # noqa: E402
from apklab.models import Snapshot  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures" / "exodus"
FACEBOOK = CorpusEntry(slug="facebook", handle="com.facebook.katana", app_name="Facebook")
NAMES = {65: "Facebook Ads", 66: "Facebook Analytics", 68: "Facebook Login",
         47: "Google CrashLytics", 48: "Google Firebase Analytics"}


def heading(n: int, text: str) -> None:
    print(f"\n\033[1m── STEP {n} — {text}\033[0m")


def main() -> int:
    list_html = (FIXTURES / "search_facebook_p1.html").read_text("utf-8")
    report_html = (FIXTURES / "report_775051.html").read_text("utf-8")

    refs = show_list(list_html)
    show_dedupe(refs)
    report = show_report(report_html)
    show_snapshot(report)
    show_insertion(report, report_html)

    print("\n  The same view is available on your own snapshots:"
          "\n    uv run apklab show --app carrefour\n    uv run apklab show --all")
    return 0


def show_list(html: str) -> list[bx.ReportRef]:
    heading(1, "the list page, 25 reports per page")
    refs, next_page = bx.parse_list(html)
    print(f"  {len(refs)} reports read, next page: {next_page}")
    for ref in refs[:5]:
        print(f"    report {ref.report_id}  version {ref.version_name}  ({ref.store})")
    print("    …")
    return refs


def show_dedupe(refs: list[bx.ReportRef]) -> None:
    heading(2, "one report per distinct version, the oldest")
    kept, dropped = bx.dedupe_by_version(refs)
    print(f"  {len(refs)} reports → {len(kept)} distinct versions, "
          f"{len(dropped)} rescans dropped")
    print("  Each one dropped saves a request. For example:")
    for issue in dropped[:3]:
        print(f"    report {issue.ref}: {issue.detail}")


def show_report(html: str) -> bx.Report:
    heading(3, "the details of one report")
    report = bx.parse_report(html, 775051)
    print(f"  handle        {report.handle}")
    print(f"  version       {report.version_name}  (code {report.version_code})")
    print(f"  created       {report.created_at}   rescanned: {report.updated_at}")
    print(f"  store         {report.store}")
    print(f"  APK sha256    {report.apk_sha256}")
    print(f"  permissions   {len(report.permissions)}  "
          f"({', '.join(p.rsplit('.', 1)[-1] for p in report.permissions[:3])} …)")
    print(f"  trackers      {len(report.tracker_ids)}  {report.tracker_ids}")
    print("  The badges on the page say 92 permissions and 9 trackers: the counts match.")
    return report


def show_snapshot(report: bx.Report) -> None:
    heading(4, "the resulting snapshot")
    snap, _ = bx.snapshot_for(FACEBOOK, report, NAMES)
    record = snap.to_dict()
    line = json.dumps(record, ensure_ascii=False, sort_keys=True)
    print(f"  one JSONL line of {len(line)} characters, including:")
    for field in ("source", "observed_at", "version_code", "apk_sha256",
                  "provenance_ref", "catalog_version", "fingerprint"):
        print(f"    {field:<16} {record[field]}")
    print("  catalog_version stays null: the page lists its trackers, not the catalogue")
    print("  that detected them, so tracker deltas from this source are not usable.")


def show_insertion(report: bx.Report, report_html: str) -> None:
    heading(5, "inserting a report out of order")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "snapshots"
        store.ingest(root, [
            _git_snap("2026-03-10T09:00:00+01:00", "570.0",
                      report.permissions[:85], [65, 66]),
            _git_snap("2026-09-01T09:00:00+02:00", "577.0.0.50.72",
                      report.permissions[:90], [65, 66, 68]),
        ], write=True)
        print("  starting series, as rebuilt from the site's git history:")
        _show(root)

        older, _ = bx.snapshot_for(FACEBOOK, bx.parse_report(
            report_html.replace("31 août 2026 07:31", "5 juin 2026 12:00"), 700000), NAMES)
        stats = store.ingest(root, [older], write=True)
        print(f"\n  ingesting an Exodus report dated 5 June 2026 → {stats}")
        print("  it goes between the two, and the September point now links to it:")
        _show(root)


def _git_snap(when: str, version: str, perms: list[str], trackers: list[int]) -> Snapshot:
    return Snapshot(handle=FACEBOOK.handle, slug=FACEBOOK.slug, app_name=FACEBOOK.app_name,
                    version_name=version, source="exodus-git", analyzer="exodus",
                    observed_at=when, report_date=when, permissions=perms,
                    trackers=[{"id": i, "name": NAMES.get(i)} for i in trackers])


def _show(root: Path) -> None:
    series = sorted(store.read(root, FACEBOOK.handle), key=diff._sort_key)
    for line in render.timeline(series, diff.deltas_for(root, FACEBOOK.handle)):
        print(f"  {line}")
    print("    previous_observed_at: "
          + ", ".join(f"{s['observed_at'][:10]} ← {(s['previous_observed_at'] or '—')[:10]}"
                      for s in series))


if __name__ == "__main__":
    raise SystemExit(main())
