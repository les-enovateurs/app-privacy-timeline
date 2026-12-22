"""Split an APKPure XAPK into its parts. Zip handling only, no network.

A XAPK is a zip holding several APKs: the base and its configuration splits. APKPure
serves small apps this way too, so merging parts is the common case, not an exception.
"""

from __future__ import annotations

import json
import re
import shutil
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

MANIFEST_NAME = "manifest.json"

# Fallback only: the XAPK manifest names the base explicitly.
SPLIT_PREFIXES = ("config.", "split_config.", "split_")

CONFIG_PREFIXES = ("split_config.", "config.")

# File names use `_` where Android ABI names use `-`.
ABI_QUALIFIERS = {"arm64_v8a": "arm64-v8a", "armeabi_v7a": "armeabi-v7a",
                  "armeabi": "armeabi", "x86": "x86", "x86_64": "x86_64",
                  "mips": "mips", "mips64": "mips64"}
DENSITY_QUALIFIERS = ("ldpi", "mdpi", "tvdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi",
                      "nodpi", "anydpi")
_LANGUAGE = re.compile(r"^[a-z]{2,3}(_[A-Z]{2}|_r[A-Z]{2})?$")


class XapkError(RuntimeError):
    pass


@dataclass(frozen=True)
class Bundle:
    base: Path
    splits: list[Path]
    manifest: dict | None
    parts_bytes: int

    @property
    def parts(self) -> list[Path]:
        """The base comes first: merging takes the app's identity from it."""
        return [self.base, *self.splits]


def is_xapk(path: Path) -> bool:
    """True if the archive contains APKs. Content decides, not the suffix."""
    if not zipfile.is_zipfile(path):
        return False
    with zipfile.ZipFile(path) as archive:
        return any(name.endswith(".apk") for name in archive.namelist())


def classify_part(name: str, is_base: bool) -> tuple[str, str | None]:
    """`(kind, qualifier)` of a bundle part, read from its file name alone.

    A feature module's own config split (`VoipTwilio.config.armeabi_v7a`) classifies by
    its qualifier, so the reference keeps only its arm64/xxhdpi one.
    """
    if is_base:
        return "base", None
    stem = name.removesuffix(".apk")
    for prefix in CONFIG_PREFIXES:
        if stem.startswith(prefix):
            return _config_kind(stem[len(prefix):])
    if ".config." in stem:
        return _config_kind(stem.split(".config.", 1)[1])
    if "." in stem:
        return "unknown", None
    if stem.startswith("i18n_") and _LANGUAGE.match(stem.removeprefix("i18n_")):
        return "language", stem.removeprefix("i18n_")
    # APKPure drops the `split_` prefix on feature modules: `EatsDFMAPI.apk`.
    return "feature", stem.removeprefix("split_")


def _config_kind(qualifier: str) -> tuple[str, str | None]:
    if qualifier in ABI_QUALIFIERS:
        return "abi", ABI_QUALIFIERS[qualifier]
    if qualifier in DENSITY_QUALIFIERS:
        return "density", qualifier
    if _LANGUAGE.match(qualifier):
        return "language", qualifier
    return "unknown", qualifier


def explode(path: Path, dest: Path) -> Bundle:
    """Extract a XAPK's APKs into `dest` and identify the base.

    Only `.apk` members are written, under their bare file name: `Android/obb/*` can weigh
    gigabytes and holds no fact we need, and flattening defuses hostile member paths.
    """
    dest.mkdir(parents=True, exist_ok=True)
    manifest: dict | None = None
    apks: dict[str, Path] = {}

    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            name = PurePosixPath(info.filename).name
            if name == MANIFEST_NAME:
                manifest = _manifest(archive.read(info))
            elif name.endswith(".apk"):
                if name in apks:
                    raise XapkError(f"two members named {name} in {path.name}")
                target = dest / name
                with archive.open(info) as source, target.open("wb") as out:
                    shutil.copyfileobj(source, out)
                apks[name] = target

    if not apks:
        raise XapkError(f"no APK in {path.name}")

    base = apks.pop(_base_name(manifest, apks))
    splits = [apks[name] for name in sorted(apks)]
    # Sum of the parts, not the XAPK size: icon, manifest and zip headers are the mirror's
    # packaging, not the app.
    parts_bytes = base.stat().st_size + sum(p.stat().st_size for p in splits)
    return Bundle(base=base, splits=splits, manifest=manifest, parts_bytes=parts_bytes)


def _manifest(raw: bytes) -> dict | None:
    """The XAPK manifest, or None: a missing or unreadable one is not an error.

    Only good for finding the base, never a source of facts: it can list fewer permissions
    than the base APK's own manifest.
    """
    try:
        doc = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    return doc if isinstance(doc, dict) else None


def _base_name(manifest: dict | None, apks: dict[str, Path]) -> str:
    """Name of the member that is the base.

    Only the manifest is reliable (`split_apks[].id == "base"`): APKPure names the base after
    the package, not `base.apk`. Without it, take the only member without a split prefix,
    then the largest, since the base carries the app's dex.
    """
    for entry in (manifest or {}).get("split_apks") or []:
        if isinstance(entry, dict) and entry.get("id") == "base":
            name = PurePosixPath(str(entry.get("file", ""))).name
            if name in apks:
                return name

    unprefixed = [name for name in apks if not name.startswith(SPLIT_PREFIXES)]
    if len(unprefixed) == 1:
        return unprefixed[0]
    return max(apks, key=lambda name: apks[name].stat().st_size)
