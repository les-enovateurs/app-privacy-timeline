"""SDK account identifiers written in clear in the APK.

A detected tracker says *which* SDK is embedded; its key says *which account*, hence which
contract binds the publisher to the processor. Identifiers are recognised by name
(`facebook_app_id`) or by the shape of their value (`AIza…`), which also finds accounts
stored under unexpected names.

**Secrets are published truncated.** A key embedded in an APK is public, but republishing
it whole would let anyone use it at the publisher's expense; a prefix and a digest are
enough to prove it is there and to see it rotate. Identifiers that only name an account
(Facebook app, Firebase project) are kept whole.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Iterable

# Characters of a secret shown in clear: enough to identify the provider (`AIzaSy`).
PREFIX = 6

# Digest length: enough to compare two versions, while a full hash would let anyone
# holding a list of keys look the value up.
DIGEST = 12

# An unresolved resource reference (`@7F14005A`, `@string/maps_key`, `?attr/…`) is not a
# value. Skipping it costs a visible false negative instead of claiming an unread account.
_REFERENCE = re.compile(r"^[@?]")


@dataclass(frozen=True)
class Pattern:
    """A family of identifiers. `name` matches where it is stored, `value` its shape.

    `secret` controls publication: a key that authorises billed calls is truncated, an
    identifier that only names the account is kept whole.
    """
    id: str
    label: str
    name: str | None
    value: str | None
    secret: bool = True


# Order matters: the first family to match wins, so precise names come before generic
# shapes. Otherwise a Maps key would be reported as just a Google key.
PATTERNS: tuple[Pattern, ...] = (
    Pattern("google-maps", "clé API Google Maps",
            r"^com\.google\.android\.(geo|maps\.v2)\.API_KEY$", None),
    Pattern("firebase-api-key", "clé API Firebase (google-services.json)",
            r"^google_api_key$|^google_crash_reporting_api_key$", None),
    Pattern("firebase-project", "projet Firebase",
            r"^project_id$|^google_storage_bucket$|^firebase_database_url$", None,
            secret=False),
    Pattern("firebase-sender", "expéditeur GCM/FCM",
            r"^gcm_defaultSenderId$", None, secret=False),
    Pattern("firebase-app-id", "identifiant d'application Firebase",
            r"^google_app_id$", None, secret=False),
    Pattern("facebook-app", "identifiant d'application Facebook",
            r"^com\.facebook\.sdk\.ApplicationId$|^facebook_app_id$", None,
            secret=False),
    Pattern("facebook-token", "jeton client Facebook",
            r"^com\.facebook\.sdk\.ClientToken$|^facebook_client_token$", None),
    Pattern("appsflyer", "clé développeur AppsFlyer",
            r"appsflyer.*dev.?key|af_dev_key", None),
    Pattern("adjust", "jeton d'application Adjust",
            r"adjust.*app.?token", None, secret=False),
    Pattern("branch", "clé Branch",
            r"^io\.branch\.sdk\.BranchKey", r"^key_(live|test)_[A-Za-z0-9]{20,}$"),
    Pattern("onesignal", "identifiant d'application OneSignal",
            r"onesignal.*app.?id", None, secret=False),
    Pattern("braze", "clé API Braze",
            r"com.?braze.?api.?key|appboy.*api.?key", None),
    Pattern("bugsnag", "clé API Bugsnag",
            r"^com\.bugsnag\.android\.API_KEY$", None),
    Pattern("instabug", "jeton Instabug", r"instabug.*token", None),
    Pattern("amplitude", "clé API Amplitude", r"amplitude.*(api.?)?key", None),
    Pattern("mixpanel", "jeton Mixpanel", r"mixpanel.*token", None),
    Pattern("algolia", "identifiants Algolia", r"algolia.*(app.?id|api.?key)", None),
    Pattern("mapbox", "jeton Mapbox", r"mapbox.*token", r"^(pk|sk)\.eyJ[A-Za-z0-9._-]{20,}$"),
    Pattern("sentry-dsn", "DSN Sentry",
            r"^io\.sentry\.dsn$", r"^https://[0-9a-f]{16,}@[A-Za-z0-9.\-]+/\d+$"),
    Pattern("datadog", "jeton client Datadog", r"datadog.*token", r"^pub[0-9a-f]{32}$"),
    Pattern("stripe", "clé publiable Stripe", r"stripe.*key",
            r"^pk_(live|test)_[A-Za-z0-9]{20,}$"),
    Pattern("aws-access-key", "identifiant d'accès AWS", None, r"^AKIA[0-9A-Z]{16}$"),
    Pattern("google-oauth-client", "client OAuth Google", None,
            r"^\d{9,}-[a-z0-9]{16,}\.apps\.googleusercontent\.com$", secret=False),
    # Last on purpose: catches any Google key that no name above recognised.
    Pattern("google-api-key", "clé API Google", None, r"^AIza[0-9A-Za-z_\-]{35}$"),
)

_COMPILED = tuple(
    (p,
     re.compile(p.name, re.IGNORECASE) if p.name else None,
     re.compile(p.value) if p.value else None)
    for p in PATTERNS)


def match(name: str, value: str) -> tuple[int, Pattern] | None:
    """The first family that recognises this pair, with its rank (lower is more precise)."""
    for rank, (pattern, name_re, value_re) in enumerate(_COMPILED):
        if name_re and name and name_re.search(name):
            return rank, pattern
        if value_re and value and value_re.match(value):
            return rank, pattern
    return None


def redact(value: str, secret: bool) -> dict:
    """The value as it will be published: prefix and digest, plus the whole if not secret."""
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:DIGEST]
    found = {"value_prefix": value[:PREFIX], "value_sha256": digest,
             "value_length": len(value)}
    if not secret:
        found["value"] = value
    return found


def scan(pairs: Iterable[tuple[str, str, str]]) -> list[dict]:
    """(origin, name, value) triples -> recognised identifiers, deduplicated by value.

    Build tools write the same key to the manifest and the resources under two names;
    two facts would suggest two accounts. The most precise match is kept.
    """
    seen: dict[str, tuple[int, dict]] = {}
    for origin, name, value in pairs:
        value = (value or "").strip()
        name = (name or "").strip()
        if not value or len(value) > 512 or _REFERENCE.match(value):
            continue
        found_pattern = match(name, value)
        if not found_pattern:
            continue
        rank, pattern = found_pattern
        found = {"id": pattern.id, "label": pattern.label, "name": name,
                 "origin": origin, "secret": pattern.secret,
                 **redact(value, pattern.secret)}
        known = seen.get(found["value_sha256"])
        if known is None or rank < known[0]:
            seen[found["value_sha256"]] = (rank, found)
    return sorted((found for _, found in seen.values()),
                  key=lambda f: (f["id"], f["value_sha256"]))


def collect(evidences: Iterable[dict]) -> list[dict]:
    """Corpus evidence -> one entry per account identifier, most widespread first.

    `shared` is reported, not acted on: a key found in unrelated publishers' apps is
    probably an embedded library's default, but one publisher's apps may share a project.
    """
    seen: dict[tuple[str, str], dict] = {}
    for doc in evidences:
        handle = doc["handle"]
        for found in doc.get("credentials") or []:
            key = (found["id"], found["value_sha256"])
            entry = seen.setdefault(key, {
                "id": found["id"], "label": found["label"],
                "value_prefix": found["value_prefix"],
                "value_sha256": found["value_sha256"],
                "secret": found.get("secret", True),
                "apps": [], "app_count": 0, "names": [], "origins": [],
                "shared": False,
            })
            if "value" in found:
                entry["value"] = found["value"]
            if handle not in entry["apps"]:
                entry["apps"].append(handle)
            entry["names"] = sorted(set(entry["names"]) | {found["name"]})
            entry["origins"] = sorted(set(entry["origins"]) | {found["origin"]})

    out = []
    for entry in seen.values():
        entry["apps"].sort()
        entry["app_count"] = len(entry["apps"])
        entry["shared"] = entry["app_count"] > 1
        out.append(entry)
    return sorted(out, key=lambda e: (-e["app_count"], e["id"], e["value_sha256"]))
