#!/usr/bin/env python3
"""Demo: tracker candidates on a throwaway corpus.

`uv run python scripts/demo-candidates.py`

Runs the **real** commands. `analyze` processes the real fixture APK and writes its
evidence, three synthetic evidence files give prevalence a meaning, then `candidates` does
its work. The demo shows what is *removed* and why, and that a human verdict survives the
next run.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from apklab import candidates, cli, corpus, evidence  # noqa: E402
from apklab.corpus import CorpusEntry  # noqa: E402

APK = ROOT / "tests" / "fixtures" / "apk" / "org.fdroid.fdroid.privileged_2130.apk"
FIXTURE_HANDLE = "org.fdroid.fdroid.privileged"

# Three real entries from the Exodus catalogue. AdMob's signature names a class, not a
# package, which is why `known_by_exodus` also compares packages.
CATALOG = {
    "catalog_version": "2026-09-09/3/sha256:demo00000000",
    "trackers": {
        "312": {"id": 312, "name": "Google AdMob",
                "code_signature": r"com\.google\.ads\.|com\.google\.android\.gms\.ads\.AdView"},
        "2": {"id": 2, "name": "Adjust", "code_signature": r"com\.adjust\.sdk"},
        "49": {"id": 49, "name": "Google Firebase Analytics",
               "code_signature": r"com\.google\.firebase\.analytics\.FirebaseAnalytics"},
    },
}

# The repository's real allowlist: showing it at work is part of the demo.
ALLOWLIST = (ROOT / "signatures" / "allowlist.txt").read_text("utf-8")


def heading(step: int, text: str) -> None:
    print(f"\n\033[1m── STEP {step} — {text}\033[0m")


def main() -> int:
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)
    workspace = Path(tempfile.mkdtemp(prefix="demo-candidates-"))
    _set_up(workspace)

    heading(1, "evidence, written by the real analysis of a real APK")
    print(f"  $ apklab analyze {APK.name} --slug fdroid-privileged --write\n")
    cli.main(["--site-repo", str(workspace), "analyze", str(APK),
              "--slug", "fdroid-privileged", "--write"])
    doc = json.loads(
        (workspace / "evidence" / FIXTURE_HANDLE / "0.2.13.json").read_text("utf-8"))
    print(f"\n  evidence/{FIXTURE_HANDLE}/0.2.13.json")
    for entry in doc["packages"]:
        print(f"    {entry['package']:<40} {entry['classes']:>3} classes  "
              f"e.g. {entry['sample'][0]}")
    print(f"    domains: {doc['domains'] or '— (none, the app is 46 KB)'}")
    print("\n  Evidence lives next to the store, never in it: a large app's inventory")
    print("  exceeds 1 MB (14,785 packages for Grindr), and a JSONL line that long would")
    print("  make the series unreadable.")

    heading(2, "three more evidence files, so that prevalence means something")
    _write_corpus(workspace)
    for doc in evidence.load_all(workspace / "evidence"):
        print(f"  {doc['handle']:<32} {len(doc['packages']):>3} package(s), "
              f"{len(doc['domains'])} domain(s)")
    print(f"\n  allowlist: {len(candidates.load_allowlist(workspace / 'allowlist.txt'))} "
          "benign prefixes, the repository's own")

    heading(3, "what the command removes, and why")
    print("  $ apklab candidates\n")
    cli.main(["--site-repo", str(workspace), "candidates"])
    print("\n  Four subtractions:")
    print("    com.adjust.sdk               in the Exodus catalogue: the signature")
    print("                                 matches the prefix")
    print("    com.google.android.gms.ads.internal   also in the catalogue, but AdMob's")
    print("                                 signature names a class (`…ads.AdView`), so")
    print("                                 its package is compared too")
    print("    androidx.core, okhttp3.…     allowlist of benign libraries, which alone")
    print("                                 decides the false positive rate")
    print("    com.shopdemo.…               the app's own package")

    heading(4, "the candidates, written as pending")
    print("  $ apklab candidates --write\n")
    cli.main(["--site-repo", str(workspace), "candidates", "--write"])
    doc = json.loads((workspace / "candidates.json").read_text("utf-8"))
    print()
    for candidate in doc["candidates"]:
        apps = ", ".join(a["handle"] for a in candidate["apps"])
        print(f"  \033[1m{candidate['package']}\033[0m — {candidate['status']}, "
              f"{candidate['app_count']} app(s), {candidate['class_count']} classes")
        print(f"    endpoints: {', '.join(candidate['endpoints']) or '—'}")
        print(f"    found in:  {apps}")
        print(f"    classes:   {', '.join(candidate['sample_classes'][:2])}")
    print("\n  `com.trackdemo.sdk` is in three apps out of four and talks to")
    print("  `api.trackdemo.com`: the profile of an uncatalogued third-party SDK. The link")
    print("  comes from reading the package name backwards, as SDKs nearly always name")
    print("  their classes after their domain. The absence of an endpoint does not mean the")
    print("  absence of network traffic, hence \"candidate\".")

    heading(5, "a human verdict survives the next run")
    _judge(workspace, "com.renderdemo.ui", "rejected", "rendering library, checked by hand")
    print("  candidates.json edited by hand: com.renderdemo.ui -> rejected")
    print("\n  $ apklab candidates --write\n")
    cli.main(["--site-repo", str(workspace), "candidates", "--write"])
    doc = json.loads((workspace / "candidates.json").read_text("utf-8"))
    print()
    for candidate in doc["candidates"]:
        note = f' — "{candidate["note"]}"' if candidate.get("note") else ""
        print(f"  {candidate['package']:<28} {candidate['status']}{note}")
    print("\n  No candidate reaches the site without human sign-off, and no run changes a")
    print("  status set by hand; otherwise the same false positives would come back for")
    print("  review every month.")

    heading(6, "measured for real, on 2026-09-10")
    print("  Grindr 26.15.1, a 166 MB XAPK, analysed by the real command:")
    print("    83,284 classes -> 14,785 packages, 173 domains, 1.4 MB of evidence")
    print("    19 catalogued trackers detected and removed from the candidates")
    print("    top candidates: com.facetec.sdk (1,082 classes, api.facetec.com),")
    print("    com.google.android.recaptcha.internal (989), gatewayprotocol.v1 (704),")
    print("    bo.app (444, bo.app, the Braze SDK), io.bidmachine (285, api.bidmachine.io)")
    print("\n  With a single app analysed, prevalence does not mean anything yet.")
    return 0


def _set_up(workspace: Path) -> None:
    cli.CORPUS_PATH = workspace / "corpus.json"
    cli.SNAPSHOT_ROOT = workspace / "snapshots"
    cli.RUNS_ROOT = workspace / "runs"
    cli.SIGNATURES_PATH = workspace / "trackers.json"
    cli.ALLOWLIST_PATH = workspace / "allowlist.txt"
    cli.EVIDENCE_ROOT = workspace / "evidence"
    cli.CANDIDATES_PATH = workspace / "candidates.json"
    cli.ROOT = workspace
    cli.CACHE_ROOT = workspace / "cache"

    corpus.write([CorpusEntry(slug="fdroid-privileged", handle=FIXTURE_HANDLE,
                              app_name="F-Droid Privileged")], cli.CORPUS_PATH)
    (workspace / "trackers.json").write_text(json.dumps(CATALOG), "utf-8")
    (workspace / "allowlist.txt").write_text(ALLOWLIST, "utf-8")

    compare = workspace / corpus.COMPARE_RELDIR
    compare.mkdir(parents=True)
    (compare / "trackers.json").write_text(
        json.dumps([{"id": int(k), "name": v["name"]}
                    for k, v in CATALOG["trackers"].items()]), "utf-8")


def _write_corpus(workspace: Path) -> None:
    """Three apps, each covering a case of the filtering."""
    shared = ["com.trackdemo.sdk.Session", "androidx.core.app.Fragment",
              "okhttp3.internal.Http", "com.adjust.sdk.Adjust"]
    _write_evidence(workspace, "com.shopdemo.android",
                    [*shared, "com.shopdemo.android.Main", "com.shopdemo.cart.Cart",
                     "com.renderdemo.ui.View", "com.google.android.gms.ads.internal.Overlay"],
                    ["api.trackdemo.com", "www.shopdemo.fr", "app-measurement.com"])
    _write_evidence(workspace, "com.traveldemo.app",
                    [*shared, "com.traveldemo.app.Main", "com.renderdemo.ui.View"],
                    ["cdn.trackdemo.com", "api.traveldemo.com"])
    _write_evidence(workspace, "com.bankdemo.mobile",
                    ["androidx.core.app.Fragment", "com.bankdemo.mobile.Main",
                     "com.renderdemo.ui.View", "com.trackdemo.sdk.Session"],
                    ["api.bankdemo.fr", "api.trackdemo.com"])


def _write_evidence(workspace: Path, handle: str, classes: list[str],
                    domains: list[str]) -> None:
    evidence.write(workspace / "evidence", evidence.build(
        handle=handle, version_name="1.0", apk_sha256="0" * 64,
        observed_at="2026-09-10T08:00:00+00:00", analyzer_version="androguard 4.1.4",
        class_names=classes, domains=domains))


def _judge(workspace: Path, package: str, status: str, note: str) -> None:
    path = workspace / "candidates.json"
    doc = candidates.load(path)
    for candidate in doc["candidates"]:
        if candidate["package"] == package:
            candidate["status"] = status
            candidate["note"] = note
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=1), "utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
