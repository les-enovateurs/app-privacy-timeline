"""Human-readable view of a series and its deltas. Pure: dicts in, lines out."""

from __future__ import annotations

MAX_NAMES = 4

FLAG_LABELS = {
    "catalog_unknown": "catalog unknown on at least one side",
    "analyzer_shift": "different catalogs",
    "partial_binary": "partial binary on one side",
    "version_regressed": "version went backwards",
    "abi_changed": "different ABIs",
    "abi_unknown": "unknown ABIs",
    "chain_broken": "broken chain",
    "source_changed": "source changed",
    "density_changed": "different densities",
    "density_unknown": "unknown densities",
    "reference_missing": "reference missing on at least one side",
    "reference_abi_missing": "no arm64-v8a",
    "reference_density_substituted": "another density served instead of xxhdpi",
    "reference_density_changed": "different reference densities",
    "reference_part_unknown": "unrecognized part",
}


def _day(value: str | None) -> str:
    return (value or "?")[:10]


def _names(items: list[str]) -> str:
    shown = ", ".join(items[:MAX_NAMES])
    rest = len(items) - MAX_NAMES
    return f"{shown} … +{rest}" if rest > 0 else shown


def _short(permission: str) -> str:
    """android.permission.RECORD_AUDIO -> RECORD_AUDIO"""
    return permission.rsplit(".", 1)[-1]


def point(snap: dict) -> str:
    flags = f"  [{', '.join(snap['quality_flags'])}]" if snap.get("quality_flags") else ""
    return (f"  ● {_day(snap['observed_at'])}  {snap['version_name'] or '—':<16} "
            f"{snap['source']:<11} {len(snap['permissions']):>3} perms  "
            f"{len(snap['trackers']):>2} trackers{flags}")


def _changes(added: list[str], removed: list[str]) -> str:
    return "  ".join(f"{sign}{len(names)} {_names(names)}"
                     for sign, names in (("+", added), ("−", removed)) if names)


def _labels(flags: list[str]) -> str:
    return ", ".join(FLAG_LABELS.get(flag, flag) for flag in flags)


def _unusable(flags: list[str]) -> str:
    return f"  ⛔ unusable: {_labels(flags)}" if flags else ""


def _tracker_names(trackers: list[dict]) -> list[str]:
    return [t["name"] or f"#{t['id']}" for t in trackers]


def delta(item: dict) -> list[str]:
    """One delta: its window, then a line per kind of change.

    An unusable change is still shown, with its reason: hiding it would suggest that
    nothing happened.
    """
    perms, trackers, size = item["permissions"], item["trackers"], item["size"]
    warning = f"   ⚠ {_labels(item['series_flags'])}" if item["series_flags"] else ""
    lines = [f"  │ window {_day(item['window']['from'])} → {_day(item['window']['to'])}{warning}"]

    if perms["added"] or perms["removed"]:
        changes = _changes([_short(p) for p in perms["added"]],
                           [_short(p) for p in perms["removed"]])
        lines.append(f"  │ permissions  {changes}")

    if trackers["added"] or trackers["removed"]:
        changes = _changes(_tracker_names(trackers["added"]), _tracker_names(trackers["removed"]))
        lines.append(f"  │ trackers     {changes}{_unusable(trackers['flags'])}")

    if size:
        lines.append(f"  │ size         {size['total_bytes_delta']:+} bytes "
                     f"({size['size_scope']}){_unusable(size.get('flags') or [])}")
        reference = size.get("reference")
        if reference:
            change = reference["reference_bytes_delta"]
            shown = "—" if change is None else f"{change:+} bytes"
            lines.append(f"  │ ref. size arm64/xxhdpi  {shown}{_unusable(reference['flags'])}")

    if len(lines) == 1:
        lines.append("  │ version only, no permission or tracker change")
    return lines


def timeline(series: list[dict], deltas: list[dict]) -> list[str]:
    """The series, oldest first, with each delta between its two snapshots."""
    if not series:
        return ["  (no snapshot)"]

    lines = [point(series[0])]
    for item, snap in zip(deltas, series[1:]):
        lines.extend(delta(item))
        lines.append(point(snap))
    return lines


def header(series: list[dict]) -> str:
    first, last = series[0], series[-1]
    sources = sorted({snap["source"] for snap in series})
    return (f"{first['app_name']} — {first['handle']}\n"
            f"{len(series)} snapshot(s) from {_day(first['observed_at'])} to "
            f"{_day(last['observed_at'])} — source(s): {', '.join(sources)}")


def overview(rows: list[tuple[str, list[dict], list[dict]]]) -> list[str]:
    """One line per app.

    Apps without a snapshot are shown too: gaps are what one looks for here.
    """
    lines = [f"{'application':<28} {'snaps':>5} {'deltas':>6} {'perms':>6}  "
             f"{'trackers':>8}  last observed"]
    for slug, series, deltas in rows:
        if not series:
            lines.append(f"{slug:<28} {'—':>5} {'—':>6} {'—':>6}  {'—':>8}  —")
            continue
        last = series[-1]
        usable = sum(1 for d in deltas if d["trackers"]["exploitable"])
        lines.append(f"{slug:<28} {len(series):>5} {len(deltas):>6} "
                     f"{len(last['permissions']):>6}  {len(last['trackers']):>8}  "
                     f"{_day(last['observed_at'])} {last['version_name'] or '—'}"
                     + (f"  ({usable}/{len(deltas)} usable tracker deltas)"
                        if deltas else ""))
    return lines
