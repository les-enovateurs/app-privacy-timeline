"""Evidence from a binary: its dex package inventory and the domains it contains.

Kept out of the snapshots, one file per (handle, version), because a large app's inventory
would make the JSONL store unreadable. Pure recognition: `analyze` extracts the class
names and strings, and nothing here opens an APK.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable

# Labels kept per package. `com.foo` would mix all of a vendor's products; one label
# deeper would split a single SDK into dozens of sub-packages.
PREFIX_DEPTH = 3

# Above this many classes a prefix is an umbrella, not an SDK, and is split one label
# deeper. `com.google.android` would otherwise be one candidate that no Exodus signature
# can cover, since signatures name products (`com.google.android.gms.ads`).
SPLIT_ABOVE = 250

# Splitting stops here, or an obfuscated dex would shatter into one-class packages.
MAX_DEPTH = 6

# Class names kept per package: enough for a reviewer to judge what it does.
SAMPLE = 5

# A string is a domain only if its last label is a known TLD; otherwise every class name
# would pass for a host. Deliberately short: extend it when a real host is missed.
TLDS = frozenset("""
com net org io co app dev ai cloud me tv info biz online site xyz
fr de es it uk nl be ch pt pl se no dk fi cz ru ua tr gr ie at
us ca br mx ar cl jp cn kr in au nz za sg hk tw th vn id il ae
eu asia gg to cc ly sh gl st am fm cat mobi tech world goog google
""".split())

# Java package roots. A bare string starting with one is code: `androidx.core.app` ends
# in `app`, which is a TLD. Hosts such as `com.example.org` are still caught in URLs.
_PACKAGE_HEADS = frozenset(("com", "org", "net", "io", "android", "androidx", "kotlin",
                            "kotlinx", "java", "javax", "dalvik", "sun"))

_URL = re.compile(r"\b(?:https?|wss?)://([A-Za-z0-9.\-]{4,253})")
_HOST = re.compile(r"^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.){1,5}[a-z]{2,24}$")

# Template holes (`%s.example.com`, `{region}.example.com`) become `*` instead of
# discarding the string: it is often the only form in which an endpoint appears.
_PLACEHOLDER = re.compile(r"%[sd@]|\{[a-zA-Z_]+\}|<[a-zA-Z_]+>")


def hosts(strings: Iterable[str]) -> list[str]:
    """Hosts recognisable in a dex's strings, sorted and deduplicated.

    Bare strings must also pass the package filter, because Java package names look like
    reversed hosts. URLs skip it but still need a full host: SDKs build URLs piecewise,
    and `https://gdpr` does not name one.
    """
    found: set[str] = set()
    for raw in strings:
        if not raw or len(raw) > 253 or " " in raw:
            continue
        text = _PLACEHOLDER.sub("*", raw)
        url = _URL.search(text)
        if url:
            candidate = url.group(1).strip(".").lower()
            if _HOST.match(candidate) and candidate.split(".")[-1] in TLDS:
                found.add(candidate)
            continue
        candidate = text.strip(".").lower()
        if candidate.startswith("*."):
            candidate = candidate[2:]
        labels = candidate.split(".")
        if labels[0] in _PACKAGE_HEADS:
            continue
        if _HOST.match(candidate) and labels[-1] in TLDS:
            found.add(candidate)
    return sorted(found)


def packages(class_names: Iterable[str]) -> list[dict]:
    """Class names -> package prefixes, with class counts and a sample.

    A prefix holding more than `SPLIT_ABOVE` classes is split one label deeper. A class
    without a package (`Foo` in an obfuscated dex) counts under its own name rather than
    being dropped: obfuscated code is where an unknown SDK is most likely.
    """
    items = []
    for name in sorted(set(class_names)):
        labels = name.split(".")
        items.append((labels[:-1] or labels, name))
    out: list[dict] = []
    _emit(items, PREFIX_DEPTH, out)
    return sorted(out, key=lambda entry: entry["package"])


def _emit(items: list[tuple[list[str], str]], depth: int, out: list[dict]) -> None:
    groups: dict[str, list[tuple[list[str], str]]] = {}
    for labels, name in items:
        groups.setdefault(".".join(labels[:depth]), []).append((labels, name))
    for prefix, members in sorted(groups.items()):
        if (len(members) > SPLIT_ABOVE and depth < MAX_DEPTH
                and any(len(labels) > depth for labels, _ in members)):
            _emit(members, depth + 1, out)
            continue
        out.append({"package": prefix, "classes": len(members),
                    "sample": [name for _, name in members[:SAMPLE]]})


def build(*, handle: str, version_name: str | None, apk_sha256: str, observed_at: str,
          analyzer_version: str, class_names: Iterable[str],
          domains: Iterable[str], credentials: Iterable[dict] = ()) -> dict:
    """The evidence document for one version, ready to write.

    `domains` are already recognised: `analyze` applies `hosts` dex by dex, so a large
    app's whole string pool never sits in memory.
    """
    return {
        "handle": handle,
        "version_name": version_name,
        "apk_sha256": apk_sha256,
        "observed_at": observed_at,
        "analyzer_version": analyzer_version,
        "packages": packages(class_names),
        "domains": sorted({d.strip().lower() for d in domains if d.strip()}),
        # Already truncated by `keys`, so evidence can never republish a whole key.
        "credentials": list(credentials),
    }


def path_for(root: Path, handle: str, version_name: str | None) -> Path:
    """`evidence/<handle>/<version>.json`.

    `version_name` comes from a third party's manifest and may contain slashes, so it is
    sanitised to keep the file inside its directory.
    """
    version = re.sub(r"[^A-Za-z0-9._+-]", "_", version_name or "unknown")
    return root / handle / f"{version}.json"


def write(root: Path, doc: dict) -> Path:
    path = path_for(root, doc["handle"], doc.get("version_name"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1) + "\n",
                    "utf-8")
    return path


def _rank(doc: dict) -> tuple:
    """Sort key: version in natural order (`5.12.0` after `5.9.0`), then observation date."""
    return (tuple(int(n) for n in re.findall(r"\d+", doc.get("version_name") or "")),
            doc.get("observed_at") or "")


def load_all(root: Path) -> list[dict]:
    """The evidence of each app's latest version, sorted by handle.

    One version per app, or prevalence would count it twice. "Latest" is read from the
    version, not from `observed_at`, which is our download date: a backfilled old binary
    would otherwise pass for the app's current state.
    """
    latest: dict[str, dict] = {}
    for path in sorted(root.glob("*/*.json")) if root.exists() else []:
        doc = json.loads(path.read_text("utf-8"))
        known = latest.get(doc["handle"])
        if known is None or _rank(doc) >= _rank(known):
            latest[doc["handle"]] = doc
    return [latest[handle] for handle in sorted(latest)]
