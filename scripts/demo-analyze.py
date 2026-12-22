#!/usr/bin/env python3
"""Demo of the static analysis on a real APK, offline.

`uv run python scripts/demo-analyze.py`

Uses the test fixture, F-Droid Privileged Extension 0.2.13 (46 KB, Apache-2.0). Shows what
the analyzer reads from the binary, then how it is checked against an Exodus report of the
same version.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from apklab import analyze, diff, render, signatures  # noqa: E402
from apklab.corpus import CorpusEntry  # noqa: E402
from apklab.models import Snapshot  # noqa: E402

APK = ROOT / "tests" / "fixtures" / "apk" / "org.fdroid.fdroid.privileged_2130.apk"
ENTRY = CorpusEntry(slug="fdroid-privileged", handle="org.fdroid.fdroid.privileged",
                    app_name="F-Droid Privileged")

# Demo catalog; one signature matches a class of this APK. Get the real one with
# `apklab signatures fetch --write`.
CATALOG = {"trackers": {
    "1": {"id": 1, "name": "Demo — installer", "code_signature": "android.content.pm.IPackage"},
    "52": {"id": 52, "name": "Google AdMob", "code_signature": "com.google.android.gms.ads."},
}}


def heading(n: int, text: str) -> None:
    print(f"\n\033[1m── STEP {n} — {text}\033[0m")


def main() -> int:
    heading(1, f"the binary: {APK.name}")
    print(f"  {APK.stat().st_size} bytes on disk, Apache-2.0 license")

    heading(2, "what androguard reads from it")
    apk = analyze.facts(APK)
    print(f"  package       {apk.handle}")
    print(f"  version       {apk.version_name}  (code {apk.version_code})")
    print(f"  SDK           min {apk.min_sdk}, target {apk.target_sdk}")
    print(f"  permissions   {len(apk.permissions)}: "
          f"{', '.join(p.rsplit('.', 1)[-1] for p in apk.permissions)}")
    print(f"  size          total {apk.total_bytes} bytes — dex {apk.dex_bytes}, "
          f"res {apk.res_bytes}, assets {apk.assets_bytes}, native {apk.native_bytes}")
    print(f"  ABI           {apk.native_abis or '—'}")
    print(f"  dex           {len(apk.class_names)} classes, "
          f"{apk.dex_method_count} methods")
    print(f"  sha256        {apk.apk_sha256}")
    print("  no existing source publishes these sizes: neither Exodus nor the site's git history.")

    heading(3, "tracker signatures searched in the class names")
    trackers = signatures.parse_catalog(CATALOG)
    detection = signatures.detect(apk.class_names, trackers)
    for tracker in trackers:
        status = "✓ found " if tracker.id in detection.tracker_ids else "· absent"
        print(f"  {status}   {tracker.name:<22} /{tracker.code_signature}/")
    print("  same contract as exodus-core, which does not install on macOS:")
    print("  one regex per tracker, searched in the dex class names.")

    heading(4, "the resulting apk-static snapshot")
    snap, _ = analyze.snapshot_for(ENTRY, apk, detection.tracker_ids,
                                   {t.id: t.name for t in trackers},
                                   "2026-09-09/2/sha256:demo00000000",
                                   "2026-09-09T12:00:00+00:00")
    for name in ("source", "acquisition", "catalog_version", "size_scope",
                  "total_bytes", "dex_method_count", "quality_flags"):
        print(f"  {name:<18} {snap.to_dict()[name]}")
    print("  catalog_version is set, unlike with Exodus sources: that is what makes")
    print("  tracker deltas between two analyses usable.")

    heading(5, "the checkpoint: comparison with the Exodus report of the same version")
    for case, permissions in (("analyzer agrees with Exodus", apk.permissions),
                             ("analyzer disagrees", apk.permissions[:1])):
        reference = _exodus_snapshot(permissions)
        delta = diff.build_delta(reference, snap.to_dict())
        differs = delta["permissions"]["added"] or delta["permissions"]["removed"]
        print(f"\n  case '{case}':")
        for line in render.delta(delta):
            print(f"  {line}")
        print("    → permissions " + ("DIFFER, the analyzer is wrong"
                                      if differs else "identical, analyzer validated"))

    print("\n  Nothing gets automated on top of an analyzer that has not been validated.")
    print("  For real: uv run apklab analyze <file.apk> --slug <x> --compare")
    return 0


def _exodus_snapshot(permissions: list[str]) -> dict:
    return json.loads(json.dumps(Snapshot(
        handle=ENTRY.handle, slug=ENTRY.slug, app_name=ENTRY.app_name,
        version_name="0.2.13", source="exodus-web", analyzer="exodus",
        observed_at="2026-08-01T10:00:00+00:00", report_date="2026-08-01T10:00:00+00:00",
        permissions=permissions, trackers=[{"id": 1, "name": "Demo — installer"}],
        provenance_ref="123456").to_dict()))


if __name__ == "__main__":
    raise SystemExit(main())
