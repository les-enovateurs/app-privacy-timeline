#!/usr/bin/env python3
"""Demo of the projection onto the site's app records, on a throwaway fake site.

`uv run python scripts/demo-project.py`

Runs a real `apklab project` on four apps in a temporary directory, and shows what it
writes, what it refuses to write, and what the review diff looks like.
"""

from __future__ import annotations

import difflib
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from apklab import cli, corpus, project, store  # noqa: E402
from apklab.corpus import CorpusEntry  # noqa: E402
from apklab.models import Snapshot  # noqa: E402

# Four apps, one per case.
UP_TO_DATE = "carrefour"          # the store and the site agree
MOVED = "fnac"                # a new version was scanned
AHEAD = "spotify"         # the site was updated since our backfill
NO_TRACKERS = "lidl"        # last point: static analysis without a catalog

HANDLES = {UP_TO_DATE: "com.carrefour.fid.android", MOVED: "com.fnac.android",
           AHEAD: "com.spotify.music", NO_TRACKERS: "com.lidl.eci.lidlplus"}


def heading(n: int, text: str) -> None:
    print(f"\n\033[1m── STEP {n} — {text}\033[0m")


def main() -> int:
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)
    workdir = Path(tempfile.mkdtemp(prefix="demo-project-"))
    compare = _install(workdir)

    heading(1, "a site record as it is today")
    record = compare / f"{UP_TO_DATE}.json"
    lines = record.read_text("utf-8").splitlines()
    print(f"  {record.name} — {len(record.read_bytes())} bytes, {len(lines)} lines")
    for line in lines[:6]:
        print(f"  {line}")
    print("  …")
    print("\n  The site's format: indent of 2, unescaped unicode, no trailing newline.")
    print("  The projection reproduces it, otherwise the review diff would show whole files")
    print("  rewritten. `slug_playstore` belongs to the site and is left untouched.")

    heading(2, "the projection, as a dry run")
    print("  $ apklab project --all\n")
    before = {slug: (compare / f"{slug}.json").read_text("utf-8") for slug in HANDLES}
    _apklab(workdir, "project", "--all")

    heading(3, "what is refused, and why")
    print(f"  {AHEAD:<12} the site has a more recent date than our last point.")
    print("               Overwriting it would silently move the site backwards.")
    print(f"  {NO_TRACKERS:<12} its last point is a static analysis without a catalog: the")
    print("               empty tracker list means \"not searched\". Publishing it would")
    print("               write \"no tracker\" on the record.")
    print(f"  {UP_TO_DATE:<12} unchanged: the store and the site agree, so the record must")
    print("               come out identical, byte for byte.")

    heading(4, "the review diff")
    print("  $ apklab project --all --write\n")
    _apklab(workdir, "project", "--all", "--write")
    print()
    for slug in HANDLES:
        after = (compare / f"{slug}.json").read_text("utf-8")
        if after == before[slug]:
            continue
        for line in difflib.unified_diff(
                before[slug].splitlines(), after.splitlines(),
                fromfile=f"a/{slug}.json", tofile=f"b/{slug}.json", lineterm=""):
            print(f"  {_color(line)}")
    print("\n  One line per permission, one date, one version: a diff a human can review.")

    heading(5, "running it again changes nothing")
    print("  $ apklab project --all\n")
    _apklab(workdir, "project", "--all")
    print("\n  Nothing left to change: the projection is idempotent.")

    print("\n  For real, in this order:")
    print("    uv run apklab project --all                       # dry run, writes nothing")
    print("    uv run apklab project --all --write")
    print("    git -C ../reboot diff -- public/data/compare      # the actual review")
    return 0


def _color(ligne: str) -> str:
    if ligne.startswith("+") and not ligne.startswith("+++"):
        return f"\033[32m{ligne}\033[0m"
    if ligne.startswith("-") and not ligne.startswith("---"):
        return f"\033[31m{ligne}\033[0m"
    return ligne


def _apklab(workspace: Path, *args: str) -> None:
    cli.main(["--site-repo", str(workspace), *args])


def site_page(slug: str, version: str, report_date: str, permissions: list[str],
          trackers: list[int]) -> dict:
    """A record in the site's format, `slug_playstore` included."""
    return {"app_name": slug.title(), "handle": HANDLES[slug], "version": version,
            "report_date": report_date, "permissions": permissions,
            "trackers": trackers, "slug_playstore": HANDLES[slug]}


def _install(workspace: Path) -> Path:
    """A fake site and a store that agree, except where a case needs them not to."""
    cli.CORPUS_PATH = workspace / "corpus.json"
    cli.SNAPSHOT_ROOT = workspace / "snapshots"
    cli.RUNS_ROOT = workspace / "runs"

    corpus.write([CorpusEntry(slug=s, handle=h, app_name=s.title())
                  for s, h in HANDLES.items()], cli.CORPUS_PATH)

    compare = workspace / corpus.COMPARE_RELDIR
    compare.mkdir(parents=True)

    perms = ["android.permission.ACCESS_FINE_LOCATION", "android.permission.INTERNET"]

    # Same facts on both sides; the site lists its trackers in Exodus order, unsorted.
    _put(compare, UP_TO_DATE, site_page(UP_TO_DATE, "23.0.0", "2026-04-18T16:17:00.000Z",
                                 perms, [49, 12]))
    _snap(UP_TO_DATE, "23.0.0", "2026-04-18T16:17:00.000Z", perms, [12, 49])

    # A newer version, with one more permission and one less tracker.
    _put(compare, MOVED, site_page(MOVED, "7.2.5", "2026-01-06T09:00:00.000Z",
                                perms, [12, 49]))
    _snap(MOVED, "7.4.0", "2026-05-20T11:30:00.000Z",
          [*perms, "android.permission.CAMERA"], [12])

    # The site was updated after our last backfill.
    _put(compare, AHEAD, site_page(AHEAD, "9.1.36.1948",
                                    "2026-04-07T08:00:00.000Z", perms, [49]))
    _snap(AHEAD, "9.1.6.1145", "2025-12-22T08:00:00.000Z", perms, [49])

    # An Exodus point, then a static analysis without a catalog.
    _put(compare, NO_TRACKERS, site_page(NO_TRACKERS, "5.30.0",
                                        "2026-02-01T10:00:00.000Z", perms, [12, 49]))
    _snap(NO_TRACKERS, "5.30.0", "2026-02-01T10:00:00.000Z", perms, [12, 49])
    store.ingest(cli.SNAPSHOT_ROOT, [Snapshot(
        handle=HANDLES[NO_TRACKERS], slug=NO_TRACKERS,
        app_name=NO_TRACKERS.title(), version_name="5.31.0", source="apk-static",
        acquisition="apkpure", observed_at="2026-09-09T14:38:52+00:00",
        permissions=perms, trackers=[],
        quality_flags=["empty_trackers", "merged_xapk", "trackers_not_analyzed"])],
        write=True)
    return compare


def _put(compare: Path, slug: str, doc: dict) -> None:
    (compare / f"{slug}.json").write_text(project.dumps(doc), "utf-8")


def _snap(slug: str, version: str, report_date: str, permissions: list[str],
          trackers: list[int]) -> None:
    store.ingest(cli.SNAPSHOT_ROOT, [Snapshot(
        handle=HANDLES[slug], slug=slug, app_name=slug.title(), version_name=version,
        source="exodus-git", observed_at=report_date, report_date=report_date,
        permissions=permissions,
        trackers=[{"id": i, "name": f"T{i}"} for i in trackers])], write=True)


if __name__ == "__main__":
    raise SystemExit(main())
