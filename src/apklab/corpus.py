"""The followed apps, seeded from the site's compare and manual files."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterator

COMPARE_RELDIR = "public/data/compare"
MANUAL_RELDIR = "public/data/manual"


@dataclass
class CorpusEntry:
    slug: str
    handle: str
    app_name: str
    source: str = "umd-compare"
    aliases: list[str] = field(default_factory=list)

    @property
    def compare_relpaths(self) -> list[str]:
        """Every compare file describing this handle, aliases included.

        Their histories belong to one series: reading only one file would lose the others.
        """
        return [f"{COMPARE_RELDIR}/{slug}.json" for slug in [self.slug, *self.aliases]]


def _read_docs(folder: Path, issues: list[dict]) -> Iterator[tuple[str, object]]:
    """Yield (slug, document) for each JSON file, recording the unreadable ones in issues."""
    for path in sorted(folder.glob("*.json")):
        try:
            doc = json.loads(path.read_text("utf-8"))
        except json.JSONDecodeError as exc:
            issues.append({"slug": path.stem, "reason": "invalid_json", "detail": str(exc)})
            continue
        yield path.stem, doc


def seed(site_repo: Path) -> tuple[list[CorpusEntry], list[dict]]:
    """Build the corpus from the site's files, and list what went wrong.

    A compare file without a handle is a catalogue (trackers, permissions...), not an app,
    and is skipped. A handle already seen becomes an alias, because the store has one series
    per handle: alibaba.json and aliexpress.json both describe com.alibaba.aliexpresshd.
    """
    entries: dict[str, CorpusEntry] = {}
    issues: list[dict] = []
    for slug, doc in _read_docs(site_repo / COMPARE_RELDIR, issues):
        if not isinstance(doc, dict) or not doc.get("handle"):
            continue
        handle = doc["handle"]
        if handle in entries:
            entries[handle].aliases.append(slug)
            issues.append({"slug": slug, "reason": "duplicate_handle",
                           "detail": f"{handle} already used by {entries[handle].slug}"})
            continue
        entries[handle] = CorpusEntry(slug=slug, handle=handle,
                                      app_name=doc.get("app_name") or slug)
    # Draft and newly published records name their app before any compare file exists:
    # without them the watch never fetches the first version.
    for slug, doc in _read_docs(site_repo / MANUAL_RELDIR, issues):
        handle = ((doc.get("playstore") or {}).get("id") if isinstance(doc, dict) else None)
        if handle and handle not in entries:
            entries[handle] = CorpusEntry(slug=slug, handle=handle,
                                          app_name=doc.get("name") or slug,
                                          source="umd-fiche")
    return list(entries.values()), issues


def merge(seeded: list[CorpusEntry], existing: list[CorpusEntry]) -> list[CorpusEntry]:
    """Seeded entries plus the hand-added ones the site has no compare file for.

    An existing entry keeps its source: the AFP toys were added by hand before their
    compare file existed, and re-seeding must not rewrite where they came from.
    """
    by_handle = {e.handle: e for e in existing}
    merged = [CorpusEntry(**{**asdict(e), "source": by_handle[e.handle].source})
              if e.handle in by_handle else e for e in seeded]
    seeded_handles = {e.handle for e in seeded}
    return merged + [e for e in existing if e.handle not in seeded_handles]


def write(entries: list[CorpusEntry], path: Path) -> None:
    payload = [asdict(e) for e in sorted(entries, key=lambda e: e.slug)]
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", "utf-8")


def load(path: Path) -> list[CorpusEntry]:
    return [CorpusEntry(**e) for e in json.loads(path.read_text("utf-8"))]


def by_slug(entries: list[CorpusEntry]) -> dict[str, CorpusEntry]:
    return {e.slug: e for e in entries}


def app_list(path: Path, entries: list[CorpusEntry]) -> tuple[list[CorpusEntry], list[str]]:
    """The entries listed in a file of slugs, plus the slugs not in the corpus.

    One slug per line, `#` starts a comment. File order is kept so that an interrupted run
    has covered the top of the list. Unknown slugs are returned, not raised, so the caller
    can refuse the whole list before the first request.
    """
    index = by_slug(entries)
    chosen: list[CorpusEntry] = []
    unknown: list[str] = []
    seen: set[str] = set()
    for line in path.read_text("utf-8").splitlines():
        slug = line.split("#", 1)[0].strip()
        if not slug or slug in seen:
            continue
        seen.add(slug)
        if slug in index:
            chosen.append(index[slug])
        else:
            unknown.append(slug)
    return chosen, unknown
