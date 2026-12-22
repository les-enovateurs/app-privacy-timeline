"""Run report. No silent failure: every app gets a status."""

from __future__ import annotations

import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path


def new(command: str, args: dict) -> dict:
    return {
        "command": command,
        "args": args,
        "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "python": sys.version.split()[0],
        "host": platform.node(),
        "apps": [],
        "totals": {},
    }


def add_app(report: dict, slug: str, handle: str, status: str, **extra) -> None:
    """Record one app's outcome; `status` is a short code such as `ok`, `no_snapshot` or `error`."""
    report["apps"].append({"slug": slug, "handle": handle, "status": status, **extra})


def finish(report: dict, totals: dict, runs_dir: Path, write: bool) -> Path | None:
    report["finished_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    report["totals"] = totals
    if not write:
        return None
    runs_dir.mkdir(parents=True, exist_ok=True)
    stamp = report["started_at"].replace(":", "").replace("-", "")
    path = runs_dir / f"{stamp}.json"
    # Two runs can start within the same second; an overwritten report is a silent failure.
    suffix = 1
    while path.exists():
        path = runs_dir / f"{stamp}-{suffix}.json"
        suffix += 1
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", "utf-8")
    return path


def summary(totals: dict) -> str:
    return (f"{totals['apps']} app(s) | "
            f"{totals['snapshots']} snapshot(s) | "
            f"{totals['written']} written | "
            f"{totals['skipped']} skipped | "
            f"{totals['errors']} error(s)")
