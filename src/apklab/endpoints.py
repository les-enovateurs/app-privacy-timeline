"""Classifies the hosts found in binaries, and lists the corpus's third-party endpoints.

`evidence.hosts` finds what *looks like* a host; this module says what it *is*. Nothing is
dropped: every host comes out with its class, so each verdict can be challenged.

- `endpoint`    a host the app can contact. The only publishable fact.
- `doc`         a real domain that is never contacted: XML namespace, documentation,
                issue tracker, vendor console. `schemas.android.com`, `www.w3.org`.
- `placeholder` an example or test template left in the binary. `example.com`.
- `code`        code mistaken for a host: JSON key, system property, class name. Spotted
                by its weak TLD (`user.id`) or listed by hand.
- `invalid`     cannot be a host: single label, unknown TLD, IP address, bare public
                suffix (`co.uk`), digest.
- `infra`       a real host where no third party receives data: time servers, WebView
                virtual hosts.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

from .evidence import TLDS

CLASSES = ("endpoint", "doc", "placeholder", "code", "invalid", "infra")

# TLDs under which a code identifier looks just like a domain: `user.id` is code,
# `screeb.app` a real endpoint. The default is `code`, and real endpoints are declared in
# `host-classes.txt`: a visible false negative beats publishing a false endpoint.
WEAK_TLDS = frozenset(("id", "info", "app", "dev", "io", "cloud", "site", "me", "co",
                       "tv", "to", "st", "sh", "gg", "ly", "am", "fm", "cc", "ai",
                       "xyz", "online", "biz", "asia"))

# Two-label public suffixes: `www.blablacar.co.uk` is a host, bare `co.uk` is not.
PUBLIC_SUFFIXES = frozenset(("co.uk", "co.th", "co.nz", "co.za", "co.jp", "co.kr",
                             "co.in", "co.il", "com.br", "com.tr", "com.ua", "com.vn",
                             "com.au", "com.mx", "com.cn", "com.hk", "com.tw",
                             "net.in", "org.uk", "gouv.fr", "com.ar"))

# Compared with whole labels, never substrings: a real brand may contain `test`.
_PLACEHOLDER_LABELS = frozenset(("example", "dummy", "fake", "whatever", "toto",
                                 "placeholder", "mock", "test", "testing", "localhost",
                                 "faux", "sample", "yourdomain", "mydomain", "domain"))

# A digest or an OAuth client id mistaken for a host.
_OPAQUE = re.compile(r"^[0-9a-f]{16,}$|^[0-9a-f-]{32,}$|^\d{6,}-[a-z0-9]{16,}$")


def load_classes(path: Path) -> dict[str, str]:
    """The host table: `<class> <host>` per line, `#` starts a comment.

    A leading dot covers subdomains: `doc .w3.org` classifies `www.w3.org`. Lines that do
    not parse are skipped.
    """
    table: dict[str, str] = {}
    if not path.exists():
        return table
    for raw in path.read_text("utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or parts[0] not in CLASSES:
            continue
        table[parts[1].lower()] = parts[0]
    return table


def override_for(host: str, table: dict[str, str]) -> str | None:
    """The class declared by hand for this host; an exact host beats a suffix."""
    if host in table:
        return table[host]
    labels = host.split(".")
    for cut in range(1, len(labels)):
        found = table.get("." + ".".join(labels[cut:]))
        if found:
            return found
    return None


def classify(host: str, table: dict[str, str] | None = None) -> str:
    """The class of a host: structure first, then the table, then the weak TLD.

    Structure comes first so that no table entry can turn a non-host into an endpoint.
    """
    host = host.strip().lower().strip(".")
    labels = host.split(".")
    if not host or len(labels) < 2:
        return "invalid"
    if all(label.isdigit() for label in labels):
        return "invalid"
    if labels[-1] not in TLDS:
        return "invalid"
    if host in PUBLIC_SUFFIXES:
        return "invalid"
    if any(_OPAQUE.match(label) for label in labels):
        return "invalid"

    declared = override_for(host, table or {})
    if declared:
        return declared

    if any(label in _PLACEHOLDER_LABELS for label in labels):
        return "placeholder"
    if labels[-1] in WEAK_TLDS:
        return "code"
    return "endpoint"


def owners(host: str, packages: Iterable[str]) -> list[str]:
    """The binary's packages that bear this host's brand. A correlation, not proof.

    The brand is the label before the TLD: `braze` for `sdk.iad-01.braze.com`. It must be
    one of the package's first two labels, because an integration module such as
    `co.reachfive.identity.sdk.google` names Google without belonging to it. Brands under
    three characters match nothing.
    """
    labels = host.split(".")
    if len(labels) < 2:
        return []
    brand = labels[-2]
    if len(brand) < 3:
        return []
    return sorted({pkg for pkg in packages if brand in pkg.split(".")[:2]})


def collect(evidences: Iterable[dict], table: dict[str, str] | None = None) -> list[dict]:
    """Corpus evidence -> one entry per host, most widespread first.

    `first_party` is set only when the host's brand is a label of the handle, never
    guessed: `www.blablacar.fr` stays unmarked for `com.comuto`, because guessing would
    one day mark a third party's endpoint as the app's own.
    """
    table = table or {}
    seen: dict[str, dict] = {}
    for doc in evidences:
        handle = doc["handle"]
        handle_labels = set(handle.split("."))
        packages = [entry["package"] for entry in doc.get("packages") or []]
        for host in doc.get("domains") or []:
            host = host.strip().lower()
            if not host:
                continue
            found = seen.setdefault(host, {
                "host": host, "class": classify(host, table), "apps": [],
                "app_count": 0, "owner_packages": [], "owner_package_count": 0,
                "first_party": False, "_owners": set(),
            })
            if handle not in found["apps"]:
                found["apps"].append(handle)
            found["_owners"] |= set(owners(host, packages))
            labels = host.split(".")
            if len(labels) >= 2 and labels[-2] in handle_labels:
                found["first_party"] = True

    out = []
    for found in seen.values():
        found["apps"].sort()
        found["app_count"] = len(found["apps"])
        # The count covers every matching package, the list only five: a brand shared by
        # thirty packages cannot be attributed to any one of them.
        owner_packages = sorted(found.pop("_owners"))
        found["owner_package_count"] = len(owner_packages)
        found["owner_packages"] = owner_packages[:5]
        out.append(found)
    return sorted(out, key=lambda h: (-h["app_count"], h["host"]))


def third_party(hosts: Iterable[dict]) -> list[dict]:
    """The only publishable endpoints: classed `endpoint` and not first-party."""
    return [h for h in hosts if h["class"] == "endpoint" and not h["first_party"]]


def counts(hosts: Iterable[dict]) -> dict[str, int]:
    """Number of hosts per class, including classes with none."""
    tally = {name: 0 for name in CLASSES}
    for host in hosts:
        tally[host["class"]] = tally.get(host["class"], 0) + 1
    return tally
