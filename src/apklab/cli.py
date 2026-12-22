"""apklab command line. No command writes without --write."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import date, datetime, timezone
from importlib.metadata import entry_points
from pathlib import Path

from . import (analyze, backfill_exodus, backfill_git, candidates, catalog, corpus,
               diff, endpoints, evidence, exodusweb, export, gitlog, keys, project,
               publish, render, runreport, signatures, store, xapk)
from .models import Snapshot

# Data (corpus, snapshots, caches) lives in the directory the command runs from, so a
# separate data repository can use this package as a dependency. Reference files that
# ship with the code are read from the checkout.
ROOT = Path.cwd()
CODE_ROOT = Path(__file__).resolve().parents[2]
CORPUS_PATH = ROOT / "corpus.json"
SNAPSHOT_ROOT = ROOT / "snapshots"
DELTA_ROOT = ROOT / "deltas"
RUNS_ROOT = ROOT / "runs"
CACHE_ROOT = ROOT / "cache"
SIGNATURES_PATH = ROOT / "signatures" / "trackers.json"
ALLOWLIST_PATH = CODE_ROOT / "signatures" / "allowlist.txt"
HOST_CLASSES_PATH = CODE_ROOT / "signatures" / "host-classes.txt"
CORRECTIONS_PATH = CODE_ROOT / "signatures" / "corrections.json"
RETRACTIONS = signatures.load_retractions(CORRECTIONS_PATH)
EVIDENCE_ROOT = ROOT / "evidence"
CANDIDATES_PATH = ROOT / "candidates.json"
ENDPOINTS_PATH = ROOT / "endpoints.json"
KEYS_PATH = ROOT / "keys.json"
SCHEMA_PATH = CODE_ROOT / "schema" / "snapshot.schema.json"
DIST_ROOT = ROOT / "dist"
PUBLIC_ROOT = ROOT / "dist-public"
DEFAULT_SITE_REPO = Path("../reboot")


def _err(msg: str) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return 1


def _dry_run_notice() -> None:
    print("dry-run: use --write to write to disk", file=sys.stderr)


def _print_run_outcome(report_path: Path | None) -> None:
    if report_path:
        print(f"report: {report_path}", file=sys.stderr)
    else:
        _dry_run_notice()


def _select(entries, app: str | None, all_: bool):
    """Entries for --app <slug> or --all. Never the whole corpus by default."""
    if app:
        found = corpus.by_slug(entries).get(app)
        if not found:
            raise SystemExit(_err(f"slug not in the corpus: {app}"))
        return [found]
    if all_:
        return sorted(entries, key=lambda e: e.slug)
    raise SystemExit(_err("specify --app <slug> or --all"))


def _scope(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--app", help="limit to one slug")
    parser.add_argument("--all", action="store_true", help="the whole corpus")
    parser.add_argument("--write", action="store_true", help="write to disk")


# --------------------------------------------------------------------- corpus

def cmd_corpus_seed(args) -> int:
    entries, issues = corpus.seed(args.site_repo)
    if CORPUS_PATH.exists():
        entries = corpus.merge(entries, corpus.load(CORPUS_PATH))
    for issue in issues:
        print(f"  ! {issue['slug']}: {issue['reason']} — {issue['detail']}", file=sys.stderr)
    print(f"{len(entries)} application(s), {len(issues)} issue(s)")
    if args.write:
        corpus.write(entries, CORPUS_PATH)
        print(f"written: {CORPUS_PATH}")
    else:
        print("dry-run: use --write to write corpus.json")
    return 0


def cmd_corpus_list(args) -> int:
    for entry in sorted(corpus.load(CORPUS_PATH), key=lambda e: e.slug):
        alias = f"  (aliases: {', '.join(entry.aliases)})" if entry.aliases else ""
        print(f"{entry.slug:<32} {entry.handle}{alias}")
    return 0


# ------------------------------------------------------------------ backfills

def _emit_snapshots(snaps: list[Snapshot], totals: dict, write: bool) -> dict:
    """Print snapshots as JSONL, store them under --write, and return the store stats."""
    totals["snapshots"] += len(snaps)
    for snap in snaps:
        print(json.dumps(snap.to_dict(), ensure_ascii=False, sort_keys=True))
    if not (write and snaps):
        return {}
    stats = store.ingest(SNAPSHOT_ROOT, snaps, write=True)
    totals["written"] += stats.get("appended", 0)
    return stats


def _read_blobs(site_repo: Path, entry, revs, report: dict, totals: dict) -> list:
    """The file content at each revision. Unreadable ones go to the run report."""
    blobs = []
    for rev in revs:
        try:
            raw = gitlog.blob(site_repo, rev.sha, rev.path)
        except gitlog.GitError as exc:
            totals["errors"] += 1
            runreport.add_app(report, entry.slug, entry.handle, "error",
                              sha=rev.sha, detail=str(exc))
            continue
        blobs.append(backfill_git.RevisionBlob(rev.sha, rev.authored_at, rev.path, raw))
    return blobs


def cmd_backfill_git(args) -> int:
    entries = _select(corpus.load(CORPUS_PATH), args.app, args.all)
    names = catalog.load_names(args.site_repo)
    report = runreport.new("backfill-git", {"app": args.app, "all": args.all,
                                            "write": args.write,
                                            "site_repo": str(args.site_repo),
                                            "site_head": gitlog.head(args.site_repo)})
    totals = {"apps": 0, "snapshots": 0, "written": 0, "skipped": 0, "errors": 0}

    for entry in entries:
        totals["apps"] += 1
        try:
            revs = [rev for relpath in entry.compare_relpaths
                    for rev in gitlog.revisions(args.site_repo, relpath)]
        except gitlog.GitError as exc:
            totals["errors"] += 1
            runreport.add_app(report, entry.slug, entry.handle, "error", detail=str(exc))
            continue
        # The store expects chronological inserts; merged files come interleaved.
        revs.sort(key=lambda rev: rev.authored_at)
        if not revs:
            runreport.add_app(report, entry.slug, entry.handle, "no_revision")
            continue

        blobs = _read_blobs(args.site_repo, entry, revs, report, totals)
        snaps, issues = backfill_git.snapshots_for(entry, blobs, names)
        totals["skipped"] += len(issues)
        stats = _emit_snapshots(snaps, totals, args.write)

        runreport.add_app(report, entry.slug, entry.handle,
                          "ok" if snaps else "no_snapshot",
                          revisions=len(revs), snapshots=len(snaps),
                          rejected=[{"sha": i.sha, "reason": i.reason, "detail": i.detail}
                                    for i in issues],
                          store=stats)

    path = runreport.finish(report, totals, RUNS_ROOT, args.write)
    print(runreport.summary(totals), file=sys.stderr)
    _print_run_outcome(path)
    return 0


# Pagination guard. The most scanned application of the corpus has 12 pages, so reaching
# 100 means the pagination loops.
MAX_LIST_PAGES = 100


def _report_refs(client, handle: str, max_pages: int) -> list:
    """Every report row of an application, page after page.

    Follows the "next" link because the page count changes whenever Exodus publishes a
    scan. A page number that does not increase ends the loop.
    """
    limit = max_pages or MAX_LIST_PAGES
    refs, page, pages = [], 1, 0
    while page and pages < limit:
        page_refs, next_page = backfill_exodus.parse_list(client.list_page(handle, page))
        refs.extend(page_refs)
        pages += 1
        page = next_page if next_page and next_page > page else None
    return refs


def _fetch_exodus_snapshots(client, entry, names, refs, totals: dict) -> tuple[list, list]:
    """Snapshots in chronological order, and one issue per rejected report."""
    snaps, issues = [], []
    for ref in refs:
        try:
            parsed = backfill_exodus.parse_report(client.report(ref.report_id), ref.report_id)
        except exodusweb.NotFound as exc:
            issues.append(backfill_exodus.Issue(str(ref.report_id), "not_found", str(exc)))
            continue
        except exodusweb.HttpError as exc:
            totals["errors"] += 1
            issues.append(backfill_exodus.Issue(str(ref.report_id), "http_error", str(exc)))
            continue
        except backfill_exodus.ParseError as exc:
            issues.append(backfill_exodus.Issue(str(ref.report_id), "parse_error", str(exc)))
            continue
        snap, issue = backfill_exodus.snapshot_for(entry, parsed, names, ref)
        if issue:
            issues.append(issue)
            continue
        snaps.append(snap)
    snaps.sort(key=lambda s: s.observed_at)
    return snaps, issues


def cmd_backfill_exodus(args) -> int:
    entries = _select(corpus.load(CORPUS_PATH), args.app, args.all)
    names = catalog.load_names(args.site_repo)
    client = exodusweb.Client(CACHE_ROOT / "exodus", delay=args.delay)
    report = runreport.new("backfill-exodus", {"app": args.app, "all": args.all,
                                               "write": args.write,
                                               "delay": args.delay,
                                               "max_pages": args.max_pages,
                                               "max_versions": args.max_versions})
    totals = {"apps": 0, "snapshots": 0, "written": 0, "skipped": 0, "errors": 0}

    for entry in entries:
        totals["apps"] += 1
        try:
            refs = _report_refs(client, entry.handle, args.max_pages)
        except exodusweb.HttpError as exc:
            totals["errors"] += 1
            runreport.add_app(report, entry.slug, entry.handle, "error", detail=str(exc))
            continue

        if not refs:
            runreport.add_app(report, entry.slug, entry.handle, "no_report")
            continue

        refs, issues = backfill_exodus.dedupe_by_version(refs)
        if args.max_versions:
            # Most recent first: a partial run brings the present, later runs fill the past.
            refs = sorted(refs, key=lambda r: r.report_id, reverse=True)[:args.max_versions]
            refs.sort(key=lambda r: r.report_id)

        # Checked against the store, not the cache, so a backfill can resume on another
        # machine without requesting every report again.
        known = {row.get("provenance_ref") for row in store.read(SNAPSHOT_ROOT, entry.handle)
                 if row.get("source") == "exodus-web"}
        todo = [ref for ref in refs if str(ref.report_id) not in known]

        snaps, fetch_issues = _fetch_exodus_snapshots(client, entry, names, todo, totals)
        issues = [*issues, *fetch_issues]
        totals["skipped"] += len(issues)
        stats = _emit_snapshots(snaps, totals, args.write)

        runreport.add_app(report, entry.slug, entry.handle,
                          "ok" if snaps else "no_snapshot",
                          reports=len(refs), fetched=len(todo), snapshots=len(snaps),
                          rejected=[{"ref": i.ref, "reason": i.reason, "detail": i.detail}
                                    for i in issues],
                          store=stats)

    path = runreport.finish(report, {**totals, "http": client.stats}, RUNS_ROOT, args.write)
    print(runreport.summary(totals), file=sys.stderr)
    print(f"network: {client.stats['requests']} request(s), "
          f"{client.stats['cached']} from cache, "
          f"{client.stats['retries']} retry(ies)", file=sys.stderr)
    _print_run_outcome(path)
    return 0


# ---------------------------------------------------------------------- store

def cmd_store_ingest(args) -> int:
    stream = sys.stdin if args.input == "-" else open(args.input, encoding="utf-8")
    snaps = [Snapshot.from_dict(json.loads(line)) for line in stream if line.strip()]
    stats = store.ingest(SNAPSHOT_ROOT, snaps, write=args.write)
    print(json.dumps(stats, ensure_ascii=False), file=sys.stderr)
    if not args.write:
        _dry_run_notice()
    return 0


# ----------------------------------------------------------------------- diff

def cmd_diff(args) -> int:
    entries = _select(corpus.load(CORPUS_PATH), args.app, args.all)
    total = 0
    for entry in entries:
        deltas = diff.deltas_for(SNAPSHOT_ROOT, entry.handle, RETRACTIONS)
        total += len(deltas)
        for delta in deltas:
            print(json.dumps(delta, ensure_ascii=False, sort_keys=True))
        if args.write:
            _write_deltas(entry.handle, deltas)
    print(f"{len(entries)} app(s) | {total} delta(s)", file=sys.stderr)
    if not args.write:
        _dry_run_notice()
    return 0


def _write_deltas(handle: str, deltas: list[dict]) -> None:
    """Rewrite a handle's whole delta file.

    Never append: a snapshot inserted mid-series changes the windows of its neighbours.
    """
    if not deltas:
        return
    DELTA_ROOT.mkdir(parents=True, exist_ok=True)
    (DELTA_ROOT / f"{handle}.json").write_text(
        json.dumps(deltas, ensure_ascii=False, indent=2) + "\n", "utf-8")


# -------------------------------------------------------------------- analyze

def cmd_analyze(args) -> int:
    """Analyse a local APK or XAPK.

    --compare checks the result against the Exodus snapshot of the same version: if the
    permissions differ, the analyzer is wrong.
    """
    entry = _select(corpus.load(CORPUS_PATH), args.slug, False)[0]
    apk_path = Path(args.apk)
    if not apk_path.is_file():
        return _err(f"file not found: {apk_path}")

    loaded = _signatures(args.without_signatures)
    if loaded is None:
        return _err(_NO_CATALOG.format(path=SIGNATURES_PATH))
    trackers, catalog_version = loaded

    work = CACHE_ROOT / "parts" / entry.handle
    try:
        apk, flags = _facts(apk_path, work, args.size_scope or "single-apk")
    except xapk.XapkError as exc:
        return _err(str(exc))
    finally:
        _rmtree(work)

    snap, refusal = _snapshot(entry, apk, flags, trackers, catalog_version,
                              args.site_repo, args.acquisition)
    if refusal:
        return _err(refusal)

    print(json.dumps(snap.to_dict(), ensure_ascii=False, sort_keys=True))
    print(_facts_line(apk, snap), file=sys.stderr)

    if args.compare:
        _compare_to_exodus(entry, snap)

    if args.write:
        stats = store.ingest(SNAPSHOT_ROOT, [snap], write=True)
        print(json.dumps(stats, ensure_ascii=False), file=sys.stderr)
        _report_refusal(stats)
    else:
        _dry_run_notice()
    _write_evidence(apk, snap, args.write)
    return 0


def _report_refusal(stats: dict) -> None:
    """Say why the store refused a point. `trackers_not_analyzed` is the only reason."""
    if stats.get("refused"):
        print(f"  · {stats['refused']} point(s) not added to the series: trackers were "
              "not analyzed, and the empty list would read as a removal", file=sys.stderr)


_NO_CATALOG = ("signature catalog missing: {path}\n"
               "  fetch it with `apklab signatures fetch --write`, or pass\n"
               "  --without-signatures to produce a snapshot without trackers")


def _signatures(without: bool) -> tuple[list, str | None] | None:
    """The tracker catalog and its version, or None if it is missing and `without` is false.

    Without a catalog, an empty tracker list means "not searched", never "none": callers
    must refuse to run unless the user asked for it.
    """
    if SIGNATURES_PATH.exists():
        loaded = signatures.load(SIGNATURES_PATH, CORRECTIONS_PATH)
        if signatures.LAST_ORPHANS:
            print(f"  ! correction(s) matching no tracker in the catalog, ignored: "
                  f"{signatures.LAST_ORPHANS} — remove them from {CORRECTIONS_PATH.name}",
                  file=sys.stderr)
        return loaded
    return ([], None) if without else None


def _facts(path: Path, work: Path, size_scope: str) -> tuple[analyze.ApkFacts, list[str]]:
    """Facts and quality flags of a binary, either a merged XAPK or a single APK.

    `size_scope` only applies to a single APK: nothing in the file tells a `base.apk`
    taken from a bundle from a monolithic APK. An XAPK is always `merged-xapk`.
    """
    if xapk.is_xapk(path):
        return analyze.facts_xapk(path, work)
    return analyze.facts(path, size_scope=size_scope), []


def _snapshot(entry, apk, flags: list[str], trackers: list, catalog_version: str | None,
              site_repo: Path, acquisition: str) -> tuple[Snapshot | None, str | None]:
    """Detect trackers and build the `apk-static` snapshot, or return why it is refused."""
    detection = signatures.detect(apk.class_names, trackers)
    for tracker_id, detail in detection.broken:
        print(f"  ! unreadable signature, tracker {tracker_id}: {detail}", file=sys.stderr)

    snap, refusal = analyze.snapshot_for(
        entry, apk, detection.tracker_ids, catalog.load_names(site_repo),
        catalog_version, _now(), acquisition=acquisition)
    if refusal:
        return None, refusal

    quality_flags = set(snap.quality_flags) | set(flags)
    if not trackers:
        # "Not searched" and "none found" contradict each other; only the first is true.
        quality_flags.add("trackers_not_analyzed")
        quality_flags.discard("empty_trackers")
    snap.quality_flags = sorted(quality_flags)
    return snap, None


def _write_evidence(apk: analyze.ApkFacts, snap: Snapshot, write: bool) -> None:
    """Write the evidence of a binary, one file per version, next to its snapshot.

    Only together with the snapshot: otherwise `candidates` would count SDK prevalence
    over discarded analyses.
    """
    if not write:
        return
    doc = evidence.build(handle=snap.handle, version_name=snap.version_name,
                         apk_sha256=snap.apk_sha256, observed_at=snap.observed_at,
                         analyzer_version=snap.analyzer_version or "",
                         class_names=apk.class_names, domains=apk.domains,
                         credentials=apk.credentials)
    path = evidence.write(EVIDENCE_ROOT, doc)
    print(f"  · evidence: {_shorten(path)} — {len(doc['packages'])} package(s), "
          f"{len(doc['domains'])} domain(s), "
          f"{len(doc['credentials'])} account identifier(s)", file=sys.stderr)
    for found in doc["credentials"]:
        print(f"    · {found['label']}: {_shown_value(found)}", file=sys.stderr)


def _shown_value(credential: dict) -> str:
    """The value when it is public, otherwise its prefix and hash."""
    return (credential.get("value")
            or f"{credential['value_prefix']}… ({credential['value_sha256']})")


def _shorten(path: Path) -> str:
    """The path relative to ROOT when it is inside it, unchanged otherwise."""
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def _facts_line(apk: analyze.ApkFacts, snap: Snapshot) -> str:
    return (f"{apk.handle} {apk.version_name} — {len(snap.permissions)} permission(s), "
            f"{len(snap.trackers)} tracker(s), {apk.total_bytes} bytes "
            f"({apk.size_scope}), {len(apk.class_names)} classes, "
            f"native {apk.native_bytes} bytes {apk.native_abis or '—'}")


def _rmtree(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)


def _reference(rows: list[dict], snap: Snapshot) -> tuple[dict, str]:
    """The Exodus snapshot to compare with, and how sure we are it is the same binary.

    Within a rank the latest wins: its tracker catalog is the closest to ours.
    """
    if snap.version_code:
        same_build = [row for row in rows if row.get("version_code") == snap.version_code]
        if same_build:
            return same_build[-1], (f"version_code {snap.version_code} on both sides — "
                                    "same build, solid comparison")
    web = [row for row in rows if row["source"] == "exodus-web"]
    if web:
        return web[-1], (f"version_name {snap.version_name} on both sides, no version_code "
                         "in the report — probably the same build, not guaranteed")
    return rows[-1], (f"version_name {snap.version_name} only, snapshot taken from the "
                      "site's git history — a tracker difference may come from another build")


def _compare_to_exodus(entry, snap) -> None:
    """Compare the snapshot with the Exodus report of the same version.

    The same `version_name` does not guarantee the same binary, so the basis of the
    comparison is always printed.
    """
    same_version = [row for row in store.read(SNAPSHOT_ROOT, entry.handle)
                    if row["source"].startswith("exodus")
                    and row["version_name"] == snap.version_name]
    if not same_version:
        print(f"\ncannot compare: no Exodus snapshot for version {snap.version_name}",
              file=sys.stderr)
        return

    reference, basis = _reference(same_version, snap)
    delta = diff.build_delta(reference, snap.to_dict())
    print(f"\nbinary identity: {basis}", file=sys.stderr)
    print(f"\ncomparison with {reference['source']} "
          f"({reference.get('provenance_ref')}) for version {snap.version_name}:")
    for line in render.delta(delta):
        print(line)
    differs = delta["permissions"]["added"] or delta["permissions"]["removed"]
    print(f"  permissions {'DIFFERENT' if differs else 'identical'} — this is the "
          "criterion: both sides read them from the manifest.")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# -------------------------------------------------------------------- project

def cmd_project(args) -> int:
    """Update the site's `compare/*.json` files from the store.

    The site is another repository, so this only edits a local checkout and never commits:
    a human reviews the `git diff`. To keep that diff readable, only the fields listed in
    `project.OWNED` are replaced and identical files are left untouched.
    """
    entries = _select(corpus.load(CORPUS_PATH), args.app, args.all)
    out = args.out or (args.site_repo / corpus.COMPARE_RELDIR)
    if not out.is_dir():
        return _err(f"output directory not found: {out}")

    report = runreport.new("project", {"app": args.app, "all": args.all,
                                       "write": args.write, "out": str(out),
                                       "force": args.force})
    totals = {"apps": 0, "files": 0, "changed": 0, "written": 0, "unchanged": 0,
              "no_snapshot": 0, "trackers_not_analyzed": 0, "site_ahead": 0,
              "held_removals": 0, "errors": 0}

    for entry in entries:
        totals["apps"] += 1
        series = diff.series(SNAPSHOT_ROOT, entry.handle, RETRACTIONS)
        fields, refusal = project.projection(series)
        if refusal:
            totals[refusal] += 1
            runreport.add_app(report, entry.slug, entry.handle, refusal,
                              detail=_REASONS[refusal])
            continue

        # Two slugs can share one package: the same series feeds every file.
        slugs = [entry.slug, *entry.aliases]
        totals["files"] += len(slugs)
        files = [_project_one(out / f"{slug}.json", entry, fields, args, totals, series)
                 for slug in slugs]

        runreport.add_app(report, entry.slug, entry.handle,
                          "changed" if any(f["status"] == "changed" for f in files)
                          else "unchanged",
                          version=fields["version"], files=files)

    path = runreport.finish(report, totals, RUNS_ROOT, args.write)
    print(f"{totals['apps']} app(s) | {totals['files']} file(s) | "
          f"{totals['changed']} to change | {totals['unchanged']} unchanged | "
          f"{totals['no_snapshot']} without snapshot | "
          f"{totals['trackers_not_analyzed']} without tracker analysis | "
          f"{totals['site_ahead']} site ahead | "
          f"{totals['held_removals']} tracker removal(s) held | "
          f"{totals['errors']} error(s)",
          file=sys.stderr)
    if args.write:
        print(f"written: {totals['written']} file(s) in {out}", file=sys.stderr)
    else:
        _dry_run_notice()
    if path:
        print(f"report: {path}", file=sys.stderr)
    print(f"\nreview before any commit:\n  git -C {args.site_repo} diff --stat -- "
          f"{corpus.COMPARE_RELDIR}", file=sys.stderr)
    return 0


_REASONS = {
    "no_snapshot": "no snapshot in the store",
    "trackers_not_analyzed": ("the latest point did not search for trackers — publishing "
                              "its empty list would claim the application has none"),
}


def _project_one(path: Path, entry, fields: dict, args, totals: dict,
                 series: list[dict]) -> dict:
    """Merge the fields into one site file, write it if its bytes change, report on it."""
    result = {"file": path.name, "status": "changed"}
    try:
        existing = json.loads(path.read_text("utf-8")) if path.exists() else None
    except json.JSONDecodeError as exc:
        totals["errors"] += 1
        return {**result, "status": "error", "detail": f"unreadable file: {exc}"}

    fields, held = project.hold_removals(
        existing, fields, series, signatures.retracted_ids(entry.handle, RETRACTIONS))
    if held:
        totals["held_removals"] += len(held)
        print(f"  · {path.name}: {len(held)} tracker(s) kept — their absence is not "
              f"comparable with the snapshot that last carried them {held}",
              file=sys.stderr)

    if project.site_ahead(existing, fields) and not args.force:
        totals["site_ahead"] += 1
        return {**result, "status": "site_ahead",
                "detail": (f"the site file is dated {existing['report_date']}, later than "
                           f"{fields['report_date']} — the site was updated after our "
                           "last backfill")}

    text = project.dumps(project.apply_to(existing, entry.app_name, entry.handle, fields))
    if existing is not None and text == path.read_text("utf-8"):
        totals["unchanged"] += 1
        return {**result, "status": "unchanged"}

    totals["changed"] += 1
    changes = project.changes(existing, fields)
    print(json.dumps({"file": path.name, "handle": entry.handle,
                      "created": existing is None, **changes},
                     ensure_ascii=False, sort_keys=True))
    if args.write:
        path.write_text(text, "utf-8")
        totals["written"] += 1
    return {**result, "changes": changes, "created": existing is None}


# --------------------------------------------------------------------- export

_MISSING_SOURCES = (
    "missing corpus document(s): {names}. The dataset is a join: without them the slices "
    "of each application would be silently empty. First run `apklab endpoints --write`, "
    "`apklab keys --write`, `apklab candidates --write`."
)


def _corpus_documents() -> tuple[dict[str, list[dict]] | None, str | None]:
    """Rows of the three corpus documents, or an error if any is missing.

    An empty slice would read as "this application contacts nobody".
    """
    sources = {"hosts": ENDPOINTS_PATH, "accounts": KEYS_PATH, "candidates": CANDIDATES_PATH}
    missing = [path.name for path in sources.values() if not path.exists()]
    if missing:
        return None, _MISSING_SOURCES.format(names=", ".join(missing))
    return {key: json.loads(path.read_text("utf-8")).get(key) or []
            for key, path in sources.items()}, None


def _app_document(entry, series: list[dict], documents: dict[str, list[dict]]) -> dict:
    """The private dataset document of one application."""
    slices = {key: export.slice_for(entry.handle, rows) for key, rows in documents.items()}
    return export.app_document(
        entry, series, diff.deltas_for(SNAPSHOT_ROOT, entry.handle, RETRACTIONS), **slices)


def _inside_repo(path: Path) -> bool:
    return path.resolve().is_relative_to(ROOT.resolve())


def cmd_export(args) -> int:
    """Build the private dataset: one document per application, plus a manifest.

    A pure join: no figure is recomputed here. The dataset is not published, so writing
    outside the data repository requires --allow-outside.
    """
    entries = _select(corpus.load(CORPUS_PATH), args.app, args.all)
    out = args.out or DIST_ROOT

    if not _inside_repo(out) and not args.allow_outside:
        return _err(f"output outside the private repository: {out}. The dataset is not "
                    "published — use --allow-outside to write it there anyway.")

    documents, error = _corpus_documents()
    if error:
        return _err(error)

    report = runreport.new("export", {"app": args.app, "all": args.all,
                                      "write": args.write, "out": str(out),
                                      "allow_outside": args.allow_outside})
    totals = {"apps": 0, "files": 0, "written": 0, "unchanged": 0, "no_snapshot": 0,
              "errors": 0}
    index: list[dict] = []
    skipped: list[dict] = []

    for entry in entries:
        totals["apps"] += 1
        series = diff.series(SNAPSHOT_ROOT, entry.handle, RETRACTIONS)
        if not series:
            totals["no_snapshot"] += 1
            skipped.append({"slug": entry.slug, "handle": entry.handle,
                            "reason": "no_snapshot"})
            runreport.add_app(report, entry.slug, entry.handle, "no_snapshot",
                              detail=_REASONS["no_snapshot"])
            continue

        doc = _app_document(entry, series, documents)
        relpath = f"{export.APPS_RELDIR}/{entry.slug}.json"
        index.append(export.index_entry(doc, relpath))
        totals["files"] += 1
        status = _export_one(out / relpath, doc, args, totals)
        runreport.add_app(report, entry.slug, entry.handle, status,
                          version=(doc["latest"] or {}).get("version_name"),
                          counts=doc["counts"])

    previous = _previous_manifest(out / export.MANIFEST_NAME, args.app)
    index = _with_others(index, previous.get("apps", []), args.app)
    skipped = _with_others(skipped, previous.get("skipped", []), args.app)
    manifest = export.manifest(generated_at=_now(),
                               sources=[export.digest(p) for p in
                                        (ENDPOINTS_PATH, KEYS_PATH, CANDIDATES_PATH)],
                               apps=index, skipped=skipped)
    manifest_text = export.dumps(manifest)
    print(manifest_text, end="")
    if args.write:
        _write_text(out / export.MANIFEST_NAME, manifest_text)

    print(f"{totals['apps']} app(s) | {totals['files']} document(s) | "
          f"{totals['written']} written | {totals['unchanged']} unchanged | "
          f"{totals['no_snapshot']} without snapshot | {totals['errors']} error(s)",
          file=sys.stderr)
    print("  " + ", ".join(f"{n} {k}" for k, n in manifest["totals"].items()),
          file=sys.stderr)
    if args.write:
        print(f"written: {_shorten(out)} — private dataset, do not publish", file=sys.stderr)
    else:
        _dry_run_notice()
    path = runreport.finish(report, totals, RUNS_ROOT, args.write)
    if path:
        print(f"report: {path}", file=sys.stderr)
    return 0


def _previous_manifest(path: Path, app: str | None) -> dict:
    """The manifest a one-app run must complete rather than replace; empty for --all."""
    return (publish.read_manifest(path) or {}) if app else {}


def _with_others(rows: list[dict], previous: list[dict], app: str | None) -> list[dict]:
    others = [row for row in previous if row["slug"] != app]
    return sorted([*others, *rows], key=lambda row: row["slug"])


def _export_one(path: Path, doc: dict, args, totals: dict) -> str:
    return _write_if_changed(path, export.dumps(doc), args.write, totals)


def _write_if_changed(path: Path, text: str, write: bool, totals: dict) -> str:
    """Write a document only if its bytes differ, and return its status."""
    if path.exists() and path.read_text("utf-8") == text:
        totals["unchanged"] += 1
        return "unchanged"
    if write:
        _write_text(path, text)
        totals["written"] += 1
    return "changed"


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, "utf-8")


# -------------------------------------------------------------------- publish

def _foreign_git_repo(path: Path) -> Path | None:
    """The git repository, other than this one, that contains the path.

    The site rebuilds the projection from the server's file drop at every build, so it
    must never be committed there.
    """
    for parent in [path.resolve(), *path.resolve().parents]:
        if (parent / ".git").exists() and parent != ROOT.resolve():
            return parent
    return None


def cmd_publish(args) -> int:
    """Write the public projection of the dataset, with the hash of each document.

    `publish.py` documents what is left out. The output is only a working directory:
    putting it on the server stays a manual step.
    """
    entries = _select(corpus.load(CORPUS_PATH), args.app, args.all)
    out = args.out or PUBLIC_ROOT

    foreign_repo = _foreign_git_repo(out)
    if foreign_repo:
        return _err(f"output inside another git repository: {foreign_repo}. The public "
                    "projection is not versioned: the site rebuilds it from the server's "
                    "file drop. Choose a directory outside git.")

    documents, error = _corpus_documents()
    if error:
        return _err(error)

    totals = {"apps": 0, "files": 0, "written": 0, "unchanged": 0, "no_snapshot": 0,
              "empty": 0}
    index: list[dict] = []
    catalog_version = None

    for entry in entries:
        totals["apps"] += 1
        series = diff.series(SNAPSHOT_ROOT, entry.handle, RETRACTIONS)
        if not series:
            totals["no_snapshot"] += 1
            continue

        doc = publish.public_document(_app_document(entry, series, documents))
        catalog_version = series[-1].get("catalog_version") or catalog_version

        # Common for applications with only an Exodus report, which the site already
        # shows. An empty document would suggest an analysis that does not exist.
        if not doc["static"] and not doc["deltas"] and not doc["endpoints"]["hosts"]:
            totals["empty"] += 1
            continue

        text = publish.dumps(doc)
        relpath = f"{publish.APPS_RELDIR}/{entry.slug}.json"
        index.append(publish.index_entry(doc, relpath, text))
        totals["files"] += 1
        _write_if_changed(out / relpath, text, args.write, totals)

    previous = _previous_manifest(out / publish.MANIFEST_NAME, args.app)
    index = _with_others(index, previous.get("apps", []), args.app)
    catalog_version = previous.get("catalog_version") or catalog_version
    manifest_text = publish.dumps(publish.manifest(generated_at=_now(), apps=index,
                                                   catalog_version=catalog_version))
    print(manifest_text, end="")
    if args.write:
        _write_text(out / publish.MANIFEST_NAME, manifest_text)

    print(f"{totals['apps']} app(s) | {totals['files']} publishable | "
          f"{totals['written']} written | {totals['unchanged']} unchanged | "
          f"{totals['no_snapshot']} without snapshot | {totals['empty']} with nothing to say",
          file=sys.stderr)
    if args.write:
        print(f"written: {_shorten(out)} — public projection, to be deployed by hand",
              file=sys.stderr)
    else:
        _dry_run_notice()
    return 0


# ----------------------------------------------------------------- signatures

def cmd_signatures_fetch(args) -> int:
    """Fetch the signature catalog and store it with its version.

    It is versioned because a tracker count means nothing without the catalog behind it.
    """
    client = exodusweb.Client(CACHE_ROOT / "exodus", delay=args.delay)
    try:
        raw = client.get(signatures.CATALOG_URL).encode("utf-8")
    except exodusweb.HttpError as exc:
        return _err(str(exc))

    payload = json.loads(raw)
    trackers = signatures.parse_catalog(payload)
    version = signatures.catalog_version(raw, date.today().isoformat())
    print(f"{len(trackers)} tracker(s) with a code signature — {version}")

    if not args.write:
        _dry_run_notice()
        return 0
    payload["catalog_version"] = version
    _write_text(SIGNATURES_PATH, json.dumps(payload, ensure_ascii=False, indent=1) + "\n")
    print(f"written: {SIGNATURES_PATH}")
    return 0


# ----------------------------------------------------------- corpus documents

_NO_EVIDENCE = "no evidence in {path}: run `apklab analyze` with --write first"


def _write_corpus_document(path: Path, doc: dict, write: bool) -> None:
    if not write:
        _dry_run_notice()
        return
    path.write_text(
        json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1) + "\n", "utf-8")
    print(f"written: {_shorten(path)}", file=sys.stderr)


def cmd_candidates(args) -> int:
    """Packages no catalog knows, by prevalence.

    The catalog is mandatory: without it every known tracker would come out as a
    candidate. stdout carries the complete document, stderr only the ranking, so that a
    `rejected` package never leaves the document and comes back as `pending`.
    """
    docs = evidence.load_all(EVIDENCE_ROOT)
    if not docs:
        return _err(_NO_EVIDENCE.format(path=EVIDENCE_ROOT))

    loaded = _signatures(False)
    if loaded is None:
        return _err(_NO_CATALOG.format(path=SIGNATURES_PATH))
    trackers, catalog_version = loaded
    allowlist = candidates.load_allowlist(ALLOWLIST_PATH)
    host_classes = endpoints.load_classes(HOST_CLASSES_PATH)
    found = candidates.find(docs, trackers, allowlist, min_apps=args.min_apps,
                            min_classes=args.min_classes, host_classes=host_classes)
    if args.only_endpoints:
        found = [c for c in found if c["endpoints"]]
    doc, counts = candidates.merge(candidates.load(CANDIDATES_PATH), found, _now(),
                                   catalog_version)

    print(json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1))
    print(f"{len(docs)} application(s) analyzed, {len(allowlist)} benign prefix(es), "
          f"{len(trackers)} tracker(s) in the catalog", file=sys.stderr)
    print(f"{len(doc['candidates'])} candidate(s): "
          + ", ".join(f"{n} {k}" for k, n in counts.items() if n), file=sys.stderr)
    ranking = [c for c in doc["candidates"]
               if args.status == "all" or c["status"] == args.status]
    if args.status != "all":
        print(f"ranking: {len(ranking)} {args.status}, "
              f"{len(doc['candidates']) - len(ranking)} hidden — `--status all` "
              "to see everything", file=sys.stderr)
    if args.by == "vendor":
        _print_vendor_ranking(candidates.by_vendor(ranking), args.top)
    else:
        _print_package_ranking(ranking[:args.top])

    _write_corpus_document(CANDIDATES_PATH, doc, args.write)
    return 0


def _print_vendor_ranking(vendors: list[dict], top: int) -> None:
    print(f"{len(vendors)} vendor(s) — `--by package` for the flat view", file=sys.stderr)
    for vendor in vendors[:top]:
        print(f"  {vendor['app_count']:>3} app(s)  {vendor['root']:<36} "
              f"{len(vendor['packages']):>4} pkg  {vendor['class_count']:>6} classes  "
              f"{_hosts_and_siblings(vendor)}", file=sys.stderr)


def _print_package_ranking(ranking: list[dict]) -> None:
    for candidate in ranking:
        print(f"  {candidate['app_count']:>3} app(s)  {candidate['package']:<44} "
              f"{candidate['class_count']:>5} classes  {_hosts_and_siblings(candidate)}",
              file=sys.stderr)


def _hosts_and_siblings(row: dict) -> str:
    hosts = ", ".join(row["endpoints"][:3]) or "—"
    siblings = ", ".join(row.get("catalogued_siblings") or [])
    return hosts + (f"  [catalogued sibling: {siblings}]" if siblings else "")


def cmd_endpoints(args) -> int:
    """Classified hosts of the corpus, most widespread first.

    Reads only stored evidence, so a change to the class table is checked in seconds.
    Only third-party `endpoint` hosts are publishable; the other classes stay in the
    document so that the classification can be challenged.
    """
    docs = evidence.load_all(EVIDENCE_ROOT)
    if not docs:
        return _err(_NO_EVIDENCE.format(path=EVIDENCE_ROOT))

    table = endpoints.load_classes(HOST_CLASSES_PATH)
    hosts = endpoints.collect(docs, table)
    third_party = endpoints.third_party(hosts)
    tally = endpoints.counts(hosts)
    kept = [h for h in hosts if h["class"] == args.only] if args.only else hosts

    doc = {
        "generated_at": _now(),
        "app_count": len(docs),
        "counts": tally,
        "hosts": kept,
    }
    print(json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1))

    print(f"{len(docs)} application(s), {len(hosts)} distinct host(s), "
          f"{len(table)} manual classification(s)", file=sys.stderr)
    print("  " + ", ".join(f"{n} {k}" for k, n in tally.items() if n), file=sys.stderr)
    print(f"{len(third_party)} publishable third-party endpoint(s)", file=sys.stderr)
    for host in (kept if args.only else third_party)[:args.top]:
        owner = ", ".join(host["owner_packages"][:2]) or "—"
        print(f"  {host['app_count']:>3} app(s)  {host['host']:<46} {owner}",
              file=sys.stderr)

    _write_corpus_document(ENDPOINTS_PATH, doc, args.write)
    return 0


def cmd_keys(args) -> int:
    """SDK account identifiers of the corpus, most widespread first.

    Secrets are already truncated in the evidence: this command never sees a full key.
    """
    docs = evidence.load_all(EVIDENCE_ROOT)
    if not docs:
        return _err(_NO_EVIDENCE.format(path=EVIDENCE_ROOT))

    found = keys.collect(docs)
    if args.only_shared:
        found = [f for f in found if f["shared"]]
    doc = {"generated_at": _now(), "app_count": len(docs), "accounts": found}
    print(json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1))

    shared_count = sum(1 for f in found if f["shared"])
    print(f"{len(docs)} application(s), {len(found)} account identifier(s), "
          f"{shared_count} shared between applications", file=sys.stderr)
    for account in found[:args.top]:
        # Unrelated vendors do not share an account.
        mark = "  ⚠ shared — a library's default value?" if account["shared"] else ""
        print(f"  {account['app_count']:>3} app(s)  {account['label']:<38} "
              f"{_shown_value(account)}{mark}", file=sys.stderr)

    _write_corpus_document(KEYS_PATH, doc, args.write)
    return 0


# ----------------------------------------------------------------------- show

def cmd_show(args) -> int:
    """Human-readable view of the stored series. Never writes."""
    entries = _select(corpus.load(CORPUS_PATH), args.app, args.all)

    if args.app:
        entry = entries[0]
        series = diff.series(SNAPSHOT_ROOT, entry.handle, RETRACTIONS)
        if not series:
            print(f"{entry.slug} — no snapshot")
            return 0
        print(render.header(series))
        print()
        deltas = diff.deltas_for(SNAPSHOT_ROOT, entry.handle, RETRACTIONS)
        for line in render.timeline(series, deltas):
            print(line)
        return 0

    rows = [(entry.slug,
             diff.series(SNAPSHOT_ROOT, entry.handle, RETRACTIONS),
             diff.deltas_for(SNAPSHOT_ROOT, entry.handle, RETRACTIONS))
            for entry in entries]
    for line in render.overview(rows):
        print(line)
    return 0


# ------------------------------------------------------------------- validate

def cmd_validate(args) -> int:
    import jsonschema

    schema = json.loads(SCHEMA_PATH.read_text("utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    lines = errors = 0
    for path in sorted(SNAPSHOT_ROOT.glob("*.jsonl")):
        for n, line in enumerate(path.read_text("utf-8").splitlines(), 1):
            if not line.strip():
                continue
            lines += 1
            for err in validator.iter_errors(json.loads(line)):
                errors += 1
                loc = "/".join(str(p) for p in err.absolute_path) or "(root)"
                print(f"{path.name}:{n} {loc}: {err.message}", file=sys.stderr)
    print(f"{lines} snapshot(s) validated, {errors} error(s)")
    return 1 if errors else 0


# ----------------------------------------------------------------------- main

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="apklab", description=__doc__)
    parser.add_argument("--site-repo", type=Path, default=DEFAULT_SITE_REPO,
                        help="checkout of the site repository (default: ../reboot)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_corpus = sub.add_parser("corpus", help="corpus of tracked applications")
    corpus_sub = p_corpus.add_subparsers(dest="corpus_command", required=True)
    p_seed = corpus_sub.add_parser("seed", help="rebuild corpus.json from the site")
    p_seed.add_argument("--write", action="store_true")
    p_seed.set_defaults(func=cmd_corpus_seed)
    corpus_sub.add_parser("list", help="list the corpus").set_defaults(func=cmd_corpus_list)

    p_bg = sub.add_parser("backfill-git", help="snapshots from the site's git history")
    _scope(p_bg)
    p_bg.set_defaults(func=cmd_backfill_git)

    p_be = sub.add_parser("backfill-exodus", help="snapshots from Exodus reports")
    _scope(p_be)
    p_be.add_argument("--delay", type=float, default=exodusweb.DEFAULT_DELAY,
                      help="delay between two requests, in seconds "
                           f"(default: {exodusweb.DEFAULT_DELAY})")
    p_be.add_argument("--max-pages", type=int, default=0,
                      help="limit the number of list pages read per application")
    p_be.add_argument("--max-versions", type=int, default=0,
                      help="limit the number of distinct versions fetched, "
                           "most recent first")
    p_be.set_defaults(func=cmd_backfill_exodus)

    p_store = sub.add_parser("store", help="append-only store")
    store_sub = p_store.add_subparsers(dest="store_command", required=True)
    p_ing = store_sub.add_parser("ingest", help="read JSONL snapshots and add them")
    p_ing.add_argument("input", nargs="?", default="-")
    p_ing.add_argument("--write", action="store_true")
    p_ing.set_defaults(func=cmd_store_ingest)

    p_diff = sub.add_parser("diff", help="deltas between consecutive snapshots")
    _scope(p_diff)
    p_diff.set_defaults(func=cmd_diff)

    # Extra commands from other installed packages, e.g. a private download step.
    for extension in entry_points(group="apklab.commands"):
        extension.load()(sub)

    p_an = sub.add_parser("analyze", help="analyze a local APK or XAPK")
    p_an.add_argument("apk", help="path to the .apk or .xapk file")
    p_an.add_argument("--slug", required=True, help="corpus slug the file belongs to")
    p_an.add_argument("--compare", action="store_true",
                      help="compare with the Exodus snapshot of the same version")
    p_an.add_argument("--size-scope", default="single-apk",
                      choices=["single-apk", "merged-xapk", "base-only"],
                      help="what the measured size covers")
    p_an.add_argument("--acquisition", default="manual",
                      choices=["manual", "apkpure", "google-play"],
                      help="where the analyzed binary comes from")
    p_an.add_argument("--without-signatures", action="store_true",
                      help="analyze without a catalog, without searching for trackers")
    p_an.add_argument("--write", action="store_true", help="write to disk")
    p_an.set_defaults(func=cmd_analyze)

    p_pj = sub.add_parser("project", help="update the site's compare/*.json files")
    _scope(p_pj)
    p_pj.add_argument("--out", type=Path,
                      help="directory of the site files (default: "
                           f"<site-repo>/{corpus.COMPARE_RELDIR})")
    p_pj.add_argument("--force", action="store_true",
                      help="write even if the site file is more recent")
    p_pj.set_defaults(func=cmd_project)

    p_ex = sub.add_parser("export",
                          help="private dataset, one document per application")
    _scope(p_ex)
    p_ex.add_argument("--out", type=Path,
                      help=f"output directory (default: {_shorten(DIST_ROOT)})")
    p_ex.add_argument("--allow-outside", action="store_true",
                      help="allow an output outside the private repository, although "
                           "the dataset is not published")
    p_ex.set_defaults(func=cmd_export)

    p_pub = sub.add_parser("publish",
                           help="public projection of the dataset, to deploy on the site")
    _scope(p_pub)
    p_pub.add_argument("--out", type=Path,
                       help=f"output directory (default: {_shorten(PUBLIC_ROOT)})")
    p_pub.set_defaults(func=cmd_publish)

    p_sig = sub.add_parser("signatures", help="tracker signature catalog")
    sig_sub = p_sig.add_subparsers(dest="signatures_command", required=True)
    p_fetch = sig_sub.add_parser("fetch", help="fetch the catalog from Exodus")
    p_fetch.add_argument("--delay", type=float, default=exodusweb.DEFAULT_DELAY)
    p_fetch.add_argument("--write", action="store_true")
    p_fetch.set_defaults(func=cmd_signatures_fetch)

    p_cd = sub.add_parser("candidates",
                          help="packages missing from the catalog, by prevalence")
    p_cd.add_argument("--min-apps", type=int, default=2,
                      help="keep only packages found in at least N applications "
                           "(default: 2; use 1 for the full tail)")
    p_cd.add_argument("--min-classes", type=int, default=candidates.MIN_CLASSES,
                      help="noise floor, in cumulated classes "
                           f"(default: {candidates.MIN_CLASSES})")
    p_cd.add_argument("--only-endpoints", action="store_true",
                      help="keep only candidates matching an endpoint of the binary, "
                           "the strongest sign that a package uses the network")
    p_cd.add_argument("--top", type=int, default=20,
                      help="number of candidates listed on stderr")
    p_cd.add_argument("--by", choices=("vendor", "package"), default="vendor",
                      help="group the stderr ranking by vendor (`vendor`, the default) "
                           "or by `package`, the unit a status applies to")
    p_cd.add_argument("--status", choices=[*candidates.STATUSES, "all"],
                      default="pending",
                      help="status shown in the stderr ranking (default: pending)")
    p_cd.add_argument("--write", action="store_true",
                      help="write candidates.json")
    p_cd.set_defaults(func=cmd_candidates)

    p_ep = sub.add_parser("endpoints",
                          help="classified hosts, third-party endpoints by prevalence")
    p_ep.add_argument("--only", choices=list(endpoints.CLASSES),
                      help="keep a single class in the output document")
    p_ep.add_argument("--top", type=int, default=25,
                      help="number of hosts listed on stderr")
    p_ep.add_argument("--write", action="store_true", help="write endpoints.json")
    p_ep.set_defaults(func=cmd_endpoints)

    p_keys = sub.add_parser("keys",
                            help="SDK account identifiers found in the binaries")
    p_keys.add_argument("--only-shared", action="store_true",
                        help="keep only identifiers found in several applications, "
                             "probably a library default rather than a vendor account")
    p_keys.add_argument("--top", type=int, default=30,
                        help="number of identifiers listed on stderr")
    p_keys.add_argument("--write", action="store_true", help="write keys.json")
    p_keys.set_defaults(func=cmd_keys)

    p_show = sub.add_parser("show", help="read a series and its deltas")
    p_show.add_argument("--app", help="limit to one slug")
    p_show.add_argument("--all", action="store_true",
                        help="the whole corpus, one line per application")
    p_show.set_defaults(func=cmd_show)

    sub.add_parser("validate", help="validate snapshots against the schema") \
        .set_defaults(func=cmd_validate)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
