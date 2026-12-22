"""Packages no catalogue knows, with their evidence.

Dex package prefixes, minus the Exodus catalogue, minus an allowlist of benign
libraries, minus the app's own package; what remains is matched against the binary's
domains. Pure: evidence documents in, candidates out.

**No candidate reaches the site without human sign-off.** This module only produces
`pending`; `validated` and `rejected` are set by hand and no later run erases them.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable

from . import endpoints

STATUSES = ("pending", "validated", "rejected")

# First labels that make a package a reversed domain: `com.adjust.sdk` gives
# `adjust.com`. Other packages (`okhttp3`, `kotlinx`) are matched on their brand label.
_TLD_HEADS = frozenset(("com", "net", "org", "io", "co", "me", "app", "dev", "ai",
                        "fr", "de", "uk", "eu", "cn", "ru", "jp", "kr", "in", "tv"))


def load_allowlist(path: Path) -> list[str]:
    """Benign prefixes, one per line, `#` starts a comment."""
    if not path.exists():
        return []
    lines = (line.split("#", 1)[0].strip() for line in path.read_text("utf-8").splitlines())
    return sorted({line for line in lines if line})


def known_by_exodus(package: str, trackers: Iterable) -> str | None:
    """The name of the Exodus tracker whose signature covers this package, if any.

    Many Exodus signatures name a class, not a package (AdMob is `…gms.ads.AdView`), so
    the prefix is also compared with the package of the class the signature names.
    Unreadable signatures are skipped here: `analyze` already reported them.
    """
    for tracker in trackers:
        try:
            if re.search(tracker.code_signature, package):
                return tracker.name
        except re.error:
            continue
        if any(package == owner or package.startswith(owner + ".")
               for owner in signature_packages(tracker.code_signature)):
            return tracker.name
    return None


# A signature alternative that is plain text once its dots are unescaped. Real regexes
# are left out: guessing their literal prefix wrong would hide a candidate.
_TEXT = re.compile(r"^[A-Za-z0-9_.$]+$")


def _literals(code_signature: str) -> list[str]:
    plain = (alt.replace(r"\.", ".").strip(".") for alt in code_signature.split("|"))
    return [alt for alt in plain if _TEXT.match(alt)]


def signature_packages(code_signature: str) -> list[str]:
    """The packages a signature names, without the last label when it is a class.

    Only an uppercase initial marks a class. Stripping `ads` from `com.google.ads.` would
    make all of `com.google` covered, and every Google candidate would silently vanish.
    """
    out = []
    for literal in _literals(code_signature):
        labels = literal.split(".")
        if labels[-1][:1].isupper():
            labels = labels[:-1]
        if len(labels) > 1:
            out.append(".".join(labels))
    return out


def allowlisted(package: str, allowlist: Iterable[str]) -> bool:
    """True if a benign prefix covers this package, comparing whole labels.

    A plain `startswith` would let `androidx` cover `androidxyz.tracker`.
    """
    labels = package.split(".")
    return any(labels[:len(prefix.split("."))] == prefix.split(".") for prefix in allowlist)


# The JNI bridge Xamarin generates per assembly. The name changes with every build, so an
# allowlist entry would be dead on arrival.
_CRC64 = re.compile(r"^crc64[0-9a-f]{16}$")


def is_obfuscated(package: str) -> bool:
    """True if the name carries no information about who wrote the code.

    R8 hands out the same short names to unrelated apps, whose classes would then add up
    to what looks like a widespread SDK. The rule stays narrow: a four-character label
    must contain a digit (`di30`), so `amex` remains a candidate.
    """
    labels = package.split(".")
    if _CRC64.match(package):
        return True
    if len(labels) == 1:
        return (len(labels[0]) <= 3
                or (len(labels[0]) == 4 and any(c.isdigit() for c in labels[0])))
    return all(len(label) <= 2 for label in labels)


def root_package(package: str) -> str:
    """The package's vendor, which is what a reviewer actually decides on.

    Two labels under a leading TLD, one otherwise: `com.stripe.android` gives
    `com.stripe`, `expo.modules.location` gives `expo`.
    """
    labels = package.split(".")
    if len(labels) > 1 and labels[0] in _TLD_HEADS:
        return ".".join(labels[:2])
    return labels[0]


def by_vendor(candidates: Iterable[dict]) -> list[dict]:
    """Candidates grouped by vendor, most widespread first.

    A vendor's `app_count` is the maximum over its packages, never the sum: they live in
    the same apps.
    """
    groups: dict[str, dict] = {}
    for candidate in candidates:
        root = root_package(candidate["package"])
        found = groups.setdefault(root, {
            "root": root,
            "packages": [],
            "app_count": 0,
            "class_count": 0,
            "endpoints": set(),
            "catalogued_siblings": set(),
        })
        found["packages"].append(candidate["package"])
        found["app_count"] = max(found["app_count"], candidate.get("app_count", 0))
        found["class_count"] += candidate.get("class_count", 0)
        found["endpoints"].update(candidate.get("endpoints") or [])
        found["catalogued_siblings"].update(candidate.get("catalogued_siblings") or [])
    out = []
    for found in groups.values():
        found["packages"].sort()
        found["endpoints"] = sorted(found["endpoints"])
        found["catalogued_siblings"] = sorted(found["catalogued_siblings"])
        out.append(found)
    out.sort(key=lambda g: (-g["app_count"], -len(g["packages"]), -g["class_count"],
                            g["root"]))
    return out


def endpoints_for(package: str, domains: Iterable[str]) -> list[str]:
    """The binary's domains that bear the package's name. A correlation, not proof.

    No match does not mean the SDK stays offline: it may build its host at run time.
    """
    labels = package.split(".")
    if len(labels) >= 2 and labels[0] in _TLD_HEADS:
        target = f"{labels[1]}.{labels[0]}"
        return sorted({d for d in domains if d == target or d.endswith("." + target)})
    # Too short to be a brand: package `b` would claim `b.applovin.com`. A reviewer
    # decides on this evidence, so false evidence is worse than none.
    if len(labels[0]) < 3:
        return []
    # No leading TLD: the first label is the brand, looked up among the domains' labels.
    return sorted({d for d in domains if labels[0] in d.split(".")})


def catalogued_siblings(package: str, trackers: Iterable) -> list[str]:
    """Catalogued trackers living under the same parent package as this candidate.

    A hint for the reviewer, never applied: an unknown tracker can sit next to a known
    one. A parent that is only a TLD (`com`, `org`) gives nothing, since most of the
    catalogue lives under it.
    """
    labels = package.split(".")
    if len(labels) < 2:
        return []
    parent = ".".join(labels[:-1])
    if parent in _TLD_HEADS:
        return []
    found = set()
    for tracker in trackers:
        for owner in signature_packages(tracker.code_signature):
            if owner == parent or owner.startswith(parent + "."):
                found.add(tracker.name)
    return sorted(found)


def _sample_fully_catalogued(entry: dict, trackers: list) -> bool:
    """True if the sample is the whole package and every class in it is catalogued.

    Catches prefixes too high for any signature, such as `com.google.android`. Requires a
    complete sample: beyond it, an unknown tracker could be hiding under the same prefix.
    """
    sample = entry.get("sample") or []
    return (bool(sample) and entry["classes"] <= len(sample)
            and all(known_by_exodus(name, trackers) for name in sample))


# Noise floor, counted across all apps together: an obfuscated dex yields thousands of
# one-class packages, but a package seen once in twenty apps still passes.
MIN_CLASSES = 5


def find(evidences: Iterable[dict], trackers: Iterable, allowlist: Iterable[str],
         min_apps: int = 1, min_classes: int = MIN_CLASSES,
         host_classes: dict[str, str] | None = None) -> list[dict]:
    """Corpus evidence -> candidates, most widespread first.

    The app's own code is excluded on the first two labels of its handle, so
    `com.carrefour.market` is first-party for `com.carrefour.fid.android`. Brand variants
    (`com.grindr` in `com.grindrapp.android`) are left to the reviewer: guessing kinship
    from similar names would one day hide a real tracker.
    """
    trackers = list(trackers)
    allowlist = list(allowlist)
    seen: dict[str, dict] = {}

    for doc in evidences:
        handle = doc["handle"]
        own_package = ".".join(handle.split(".")[:2])
        # Only hosts an app can really contact count as evidence. Without the host table,
        # endpoints under weak TLDs are missed, but none is invented.
        domains = [host for host in doc.get("domains") or []
                   if endpoints.classify(host, host_classes) == "endpoint"]
        for entry in doc.get("packages") or []:
            package = entry["package"]
            if (allowlisted(package, [own_package, *allowlist])
                    or is_obfuscated(package)
                    or known_by_exodus(package, trackers)
                    or _sample_fully_catalogued(entry, trackers)):
                continue
            found = seen.setdefault(package, {
                "package": package, "status": "pending", "apps": [],
                "app_count": 0, "class_count": 0, "sample_classes": [], "endpoints": [],
                "catalogued_siblings": [],
            })
            found["apps"].append({"handle": handle,
                                  "version_name": doc.get("version_name"),
                                  "classes": entry["classes"]})
            found["class_count"] += entry["classes"]
            found["sample_classes"] = sorted(
                set(found["sample_classes"]) | set(entry.get("sample") or []))[:5]
            found["endpoints"] = sorted(
                set(found["endpoints"]) | set(endpoints_for(package, domains)))
            found["catalogued_siblings"] = catalogued_siblings(package, trackers)

    out = []
    for found in seen.values():
        found["apps"].sort(key=lambda a: a["handle"])
        found["app_count"] = len(found["apps"])
        if found["app_count"] >= min_apps and found["class_count"] >= min_classes:
            out.append(found)
    return sorted(out, key=lambda c: (-c["app_count"], -c["class_count"], c["package"]))


def merge(existing: dict | None, fresh: list[dict], generated_at: str,
          catalog_version: str | None) -> tuple[dict, dict]:
    """One run's candidates + the existing file -> the file to write, and the counts.

    A status set by hand, and its note, survives every run. A judged candidate missing
    from the evidence is kept and marked `absent`, so it is not judged again if it comes
    back; a missing `pending` is dropped.
    """
    previous = {c["package"]: c for c in (existing or {}).get("candidates", [])}
    kept: list[dict] = []
    counts = {"new": 0, "pending": 0, "validated": 0, "rejected": 0, "absent": 0}

    for candidate in fresh:
        before = previous.pop(candidate["package"], None)
        if before:
            candidate["status"] = before.get("status", "pending")
            if before.get("note"):
                candidate["note"] = before["note"]
        else:
            counts["new"] += 1
        counts[candidate["status"]] = counts.get(candidate["status"], 0) + 1
        kept.append(candidate)

    for orphan in previous.values():
        if orphan.get("status", "pending") == "pending":
            continue
        orphan["absent"] = True
        counts["absent"] += 1
        kept.append(orphan)

    doc = {
        "generated_at": generated_at,
        "catalog_version": catalog_version,
        "candidates": sorted(kept, key=lambda c: (-c.get("app_count", 0),
                                                  -c.get("class_count", 0),
                                                  c["package"])),
    }
    return doc, counts


def load(path: Path) -> dict | None:
    return json.loads(path.read_text("utf-8")) if path.exists() else None
