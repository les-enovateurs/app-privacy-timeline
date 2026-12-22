"""Snapshot model: one JSONL line in snapshots/<handle>.jsonl."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any

SOURCES = ("apk-static", "exodus-web", "exodus-git")
ACQUISITIONS = ("apkpure", "google-play", "manual")
SIZE_SCOPES = ("single-apk", "merged-xapk", "base-only")

# Non-printable, so never found in a version or permission name: two different splits
# cannot yield the same payload.
_SEP = "\x1f"


def fingerprint(version_name: str | None,
                permissions: list[str],
                trackers: list[dict[str, Any]]) -> str:
    """Order-independent sha256 of version_name + permissions + trackers.

    The version is included so that a new version with the same permissions still produces a
    snapshot; otherwise the size series would have gaps.
    """
    perms = "\n".join(sorted(permissions))
    trks = ",".join(str(t["id"]) for t in sorted(trackers, key=lambda t: t["id"]))
    payload = _SEP.join([version_name or "", perms, trks])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class Snapshot:
    # identity
    handle: str
    slug: str
    app_name: str
    version_name: str | None
    version_code: int | None = None
    # provenance
    source: str = "exodus-git"
    acquisition: str | None = None
    apk_sha256: str | None = None
    analyzer: str | None = None
    analyzer_version: str | None = None
    catalog_version: str | None = None
    # time
    observed_at: str = ""
    previous_observed_at: str | None = None
    report_date: str | None = None
    report_updated_at: str | None = None
    # privacy
    permissions: list[str] = field(default_factory=list)
    trackers: list[dict[str, Any]] = field(default_factory=list)
    # size
    size_scope: str | None = None
    total_bytes: int | None = None
    dex_bytes: int | None = None
    res_bytes: int | None = None
    assets_bytes: int | None = None
    native_bytes: int | None = None
    native_abis: list[str] | None = None
    native_bytes_by_abi: dict[str, int] | None = None
    size_parts: list[dict[str, Any]] | None = None
    reference_bytes: int | None = None
    dex_method_count: int | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    # fingerprint and quality
    fingerprint: str = ""
    quality_flags: list[str] = field(default_factory=list)
    provenance_ref: str | None = None

    def __post_init__(self) -> None:
        if self.source not in SOURCES:
            raise ValueError(f"unknown source: {self.source!r}")
        if not self.fingerprint:
            self.fingerprint = fingerprint(self.version_name, self.permissions, self.trackers)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, doc: dict[str, Any]) -> "Snapshot":
        return cls(**doc)
