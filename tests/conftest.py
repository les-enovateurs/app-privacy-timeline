"""Shared fixtures: a fake site repository, a fake Exodus catalogue, APK and XAPK builders."""

from __future__ import annotations

import json
import os
import subprocess
import zipfile
from pathlib import Path

import pytest

TRACKER_NAMES = {1: "T1", 2: "T2", 3: "T3"}

FIXTURE_APK = (Path(__file__).parent / "fixtures" / "apk"
               / "org.fdroid.fdroid.privileged_2130.apk")
HANDLE_APK = "org.fdroid.fdroid.privileged"

# Stored uncompressed, so the split's native weight is exactly this chosen number.
LIB_BYTES = 4096
LIB_PAYLOAD = b"\x7fELF" + b"\0" * (LIB_BYTES - 4)


def apk_variant(dest: Path, *, add: dict[str, bytes] | None = None,
                drop: tuple[str, ...] = ()) -> Path:
    """A copy of the fixture APK with members added or dropped.

    It keeps the real binary manifest, without which androguard could not read it. A split
    must drop the base's dex, or merging would count its weight twice.
    """
    with zipfile.ZipFile(FIXTURE_APK) as source, zipfile.ZipFile(dest, "w") as out:
        for info in source.infolist():
            if drop and info.filename.endswith(drop):
                continue
            out.writestr(info, source.read(info))
        for name, payload in (add or {}).items():
            out.writestr(name, payload)
    return dest


def build_xapk(path: Path, parts: dict[str, Path], manifest: dict | None = None,
               extra: dict[str, bytes] | None = None) -> Path:
    """An XAPK whose parts are stored uncompressed, as APKPure does."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as archive:
        for name, source in parts.items():
            archive.write(source, name)
        for name, payload in (extra or {}).items():
            archive.writestr(name, payload)
        if manifest is not None:
            archive.writestr("manifest.json", json.dumps(manifest))
    return path


def xapk_manifest(base_name: str, *split_names: str) -> dict:
    """An XAPK manifest, in the format APKPure used on 2026-09-09."""
    return {
        "xapk_version": 2,
        "package_name": HANDLE_APK,
        "version_code": "2130",
        "version_name": "0.2.13",
        "split_configs": [name.removesuffix(".apk") for name in split_names],
        "split_apks": [{"file": base_name, "id": "base"},
                       *({"file": name, "id": name.removesuffix(".apk")}
                         for name in split_names)],
    }


@pytest.fixture
def two_part_xapk(tmp_path) -> Path:
    """A base APK and an ABI split that alone holds the native code, named as APKPure does.

    Analysing only the base would wrongly report an app without native code.
    """
    parts = tmp_path / "parts"
    parts.mkdir()
    base = apk_variant(parts / f"{HANDLE_APK}.apk")
    split = apk_variant(parts / "config.arm64_v8a.apk",
                        add={"lib/arm64-v8a/libdemo.so": LIB_PAYLOAD},
                        drop=("classes.dex", "resources.arsc"))
    return build_xapk(tmp_path / f"{HANDLE_APK}@0.2.13.xapk",
                      {base.name: base, split.name: split},
                      xapk_manifest(base.name, split.name),
                      extra={"icon.png": b"\x89PNG" + b"\0" * 100})


def site_page(handle: str, version: str | None, report_date: str | None,
          permissions: list[str], trackers: list[int]) -> dict:
    """A site record, in the format of public/data/compare/<slug>.json."""
    return {"app_name": handle.split(".")[-1].title(), "handle": handle,
            "version": version, "report_date": report_date,
            "permissions": permissions, "trackers": trackers}


@pytest.fixture
def site(tmp_path: Path) -> Path:
    """A minimal site repository, without git."""
    compare = tmp_path / "public" / "data" / "compare"
    compare.mkdir(parents=True)
    (compare / "trackers.json").write_text(
        json.dumps([{"id": i, "name": n} for i, n in TRACKER_NAMES.items()]), "utf-8")
    return tmp_path


def write_site_page(site: Path, slug: str, doc) -> Path:
    path = site / "public" / "data" / "compare" / f"{slug}.json"
    path.write_text(json.dumps(doc, ensure_ascii=False), "utf-8")
    return path


# Ignore the developer's git config: commit.gpgsign would hang on a passphrase prompt.
GIT_ENV = {
    **os.environ,
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_SYSTEM": os.devnull,
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
}


def git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args], env=GIT_ENV,
                          capture_output=True, text=True, check=True, timeout=30)
    return proc.stdout


def init_repo(repo: Path) -> None:
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "test@example.invalid")
    git(repo, "config", "user.name", "Test")
    git(repo, "config", "commit.gpgsign", "false")
