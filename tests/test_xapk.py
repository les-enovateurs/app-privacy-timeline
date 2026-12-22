"""Splitting a XAPK. Zip handling only: no network, no androguard.

Member names are the ones APKPure really uses, taken from two XAPKs: Carrefour 23.6.0 and
Simple Mobile Tools' calculator 5.12.0.
"""

import json
import zipfile

import pytest

from apklab import xapk
from conftest import (HANDLE_APK, LIB_BYTES, apk_variant, build_xapk, xapk_manifest)


@pytest.fixture
def parts(tmp_path):
    """A base and a split, named the way APKPure names them."""
    build = tmp_path / "build"
    build.mkdir()
    base = apk_variant(build / f"{HANDLE_APK}.apk")
    split = apk_variant(build / "config.arm64_v8a.apk",
                        add={"lib/arm64-v8a/libdemo.so": b"\0" * LIB_BYTES},
                        drop=("classes.dex",))
    return base, split


# --------------------------------------------------------------------- is_xapk

def test_an_archive_containing_apks_is_a_xapk(two_part_xapk):
    assert xapk.is_xapk(two_part_xapk)


def test_an_apk_is_not_a_xapk(tmp_path):
    """An APK is a zip too, but never has an .apk member."""
    assert not xapk.is_xapk(apk_variant(tmp_path / "app.apk"))


def test_is_xapk_judges_content_not_suffix(tmp_path, parts):
    base, split = parts
    disguised = build_xapk(tmp_path / "app.apk", {base.name: base, split.name: split})
    assert xapk.is_xapk(disguised)


def test_a_file_that_is_not_a_zip_is_not_a_xapk(tmp_path):
    path = tmp_path / "truncated.xapk"
    path.write_bytes(b"PK\x03\x04 cut halfway")
    assert not xapk.is_xapk(path)


# --------------------------------------------------------------------- explode

def test_explode_finds_the_base_through_the_manifest(tmp_path, two_part_xapk):
    """APKPure names the base after the package and its splits `config.*`: neither `base.apk`
    nor the `split_config.` prefix would match.
    """
    bundle = xapk.explode(two_part_xapk, tmp_path / "parts")

    assert bundle.base.name == f"{HANDLE_APK}.apk"
    assert [p.name for p in bundle.splits] == ["config.arm64_v8a.apk"]
    assert bundle.parts[0] == bundle.base


def test_explode_extracts_only_apks(tmp_path, two_part_xapk):
    """Android/obb/* can weigh gigabytes and holds no fact we need."""
    dest = tmp_path / "parts"
    xapk.explode(two_part_xapk, dest)
    assert sorted(p.name for p in dest.iterdir()) == [
        "config.arm64_v8a.apk", f"{HANDLE_APK}.apk"]


def test_explode_ignores_member_paths(tmp_path, parts):
    """Members are extracted under their bare name, so a path climbing out of the target
    directory has no effect.
    """
    base, split = parts
    archive = tmp_path / "hostile.xapk"
    with zipfile.ZipFile(archive, "w") as out:
        out.write(base, f"../../{base.name}")
        out.write(split, f"Android/obb/{HANDLE_APK}/{split.name}")

    dest = tmp_path / "parts"
    bundle = xapk.explode(archive, dest)

    assert {p.parent for p in bundle.parts} == {dest}
    assert not (tmp_path / base.name).exists()


def test_explode_size_is_the_sum_of_parts_not_the_xapk(tmp_path, two_part_xapk):
    """Icon, manifest and zip headers are the mirror's packaging, not the app."""
    bundle = xapk.explode(two_part_xapk, tmp_path / "parts")
    parts_total = sum(p.stat().st_size for p in bundle.parts)

    assert bundle.parts_bytes == parts_total
    assert bundle.parts_bytes < two_part_xapk.stat().st_size


def test_explode_reads_the_manifest(tmp_path, two_part_xapk):
    bundle = xapk.explode(two_part_xapk, tmp_path / "parts")
    assert bundle.manifest["package_name"] == HANDLE_APK
    assert bundle.manifest["split_configs"] == ["config.arm64_v8a"]


# -------------------------------------------- finding the base without a manifest

def test_without_manifest_the_member_without_split_prefix_is_the_base(tmp_path, parts):
    base, split = parts
    archive = build_xapk(tmp_path / "app.xapk", {base.name: base, split.name: split})
    assert xapk.explode(archive, tmp_path / "parts").base.name == base.name


def test_without_manifest_or_telling_name_the_largest_is_the_base(tmp_path, parts):
    """The base carries the app's dex, so it is by far the largest."""
    base, split = parts
    archive = build_xapk(tmp_path / "app.xapk", {"one.apk": base, "two.apk": split})
    bundle = xapk.explode(archive, tmp_path / "parts")
    assert bundle.base.name == "one.apk"
    assert bundle.base.stat().st_size > bundle.splits[0].stat().st_size


def test_an_unreadable_manifest_is_not_fatal(tmp_path, parts):
    base, split = parts
    archive = build_xapk(tmp_path / "app.xapk", {base.name: base, split.name: split},
                         extra={"manifest.json": b"{ not json"})
    bundle = xapk.explode(archive, tmp_path / "parts")
    assert bundle.manifest is None
    assert bundle.base.name == base.name


def test_a_manifest_naming_a_missing_member_falls_back_to_the_heuristic(tmp_path, parts):
    base, split = parts
    manifest = xapk_manifest("gone.apk", split.name)
    archive = build_xapk(tmp_path / "app.xapk", {base.name: base, split.name: split},
                         manifest)
    assert xapk.explode(archive, tmp_path / "parts").base.name == base.name


def test_a_manifest_may_give_the_base_as_a_path(tmp_path, parts):
    base, split = parts
    manifest = {"split_apks": [{"file": f"apks/{base.name}", "id": "base"}]}
    archive = build_xapk(tmp_path / "app.xapk", {base.name: base, split.name: split},
                         manifest)
    assert xapk.explode(archive, tmp_path / "parts").base.name == base.name


# ------------------------------------------------------------------- refusals

def test_an_archive_without_apk_is_refused(tmp_path):
    archive = tmp_path / "empty.xapk"
    with zipfile.ZipFile(archive, "w") as out:
        out.writestr("manifest.json", json.dumps({"package_name": HANDLE_APK}))
    with pytest.raises(xapk.XapkError, match="no APK"):
        xapk.explode(archive, tmp_path / "parts")


def test_two_members_with_the_same_file_name_are_refused(tmp_path, parts):
    """Flattening paths would hide the second one, and its size and classes with it."""
    base, split = parts
    archive = tmp_path / "collision.xapk"
    with zipfile.ZipFile(archive, "w") as out:
        out.write(base, split.name)
        out.write(split, f"Android/obb/{split.name}")

    with pytest.raises(xapk.XapkError, match="two members"):
        xapk.explode(archive, tmp_path / "parts")


# --------------------------------------------------------------- classify_part

def test_the_base_is_the_base_whatever_its_name():
    assert xapk.classify_part("com.carrefour.fid.android.apk", is_base=True) == ("base", None)


def test_a_config_arm64_split_is_an_abi_part():
    assert xapk.classify_part("config.arm64_v8a.apk", False) == ("abi", "arm64-v8a")
    assert xapk.classify_part("config.armeabi_v7a.apk", False) == ("abi", "armeabi-v7a")
    assert xapk.classify_part("config.x86_64.apk", False) == ("abi", "x86_64")


def test_a_config_xxhdpi_split_is_a_density_part():
    assert xapk.classify_part("config.xxhdpi.apk", False) == ("density", "xxhdpi")
    assert xapk.classify_part("config.hdpi.apk", False) == ("density", "hdpi")


def test_a_config_fr_split_is_a_language_part():
    assert xapk.classify_part("config.fr.apk", False) == ("language", "fr")


def test_play_split_config_names_classify_like_apkpure_ones():
    """Play names its splits `split_config.*`; read as a feature, an ABI split would
    enter the reference size whatever its ABI."""
    assert xapk.classify_part("split_config.arm64_v8a.apk", False) == ("abi", "arm64-v8a")
    assert xapk.classify_part("split_config.xxhdpi.apk", False) == ("density", "xxhdpi")


def test_a_split_without_config_qualifier_is_a_feature_part():
    assert xapk.classify_part("split_camera.apk", False) == ("feature", "camera")


def test_a_feature_module_config_split_classifies_by_its_qualifier():
    """Seen on the 2026-09-23 pass: `VoipTwilio.config.armeabi_v7a.apk`. As a whole
    feature it would add every ABI of the module to the reference."""
    assert xapk.classify_part("VoipTwilio.config.armeabi_v7a.apk", False) \
        == ("abi", "armeabi-v7a")
    assert xapk.classify_part("split_camera.config.xxhdpi.apk", False) == ("density", "xxhdpi")


def test_an_apkpure_feature_module_without_prefix_is_a_feature():
    """APKPure names Uber's modules `EatsDFMAPI.apk`, no `split_` prefix."""
    assert xapk.classify_part("EatsDFMAPI.apk", False) == ("feature", "EatsDFMAPI")
    assert xapk.classify_part("BarcodeScanner.apk", False) == ("feature", "BarcodeScanner")


def test_an_i18n_module_is_a_language_part():
    assert xapk.classify_part("i18n_ko.apk", False) == ("language", "ko")


def test_an_unrecognised_name_is_unknown_not_dropped():
    assert xapk.classify_part("config.ldrtl.apk", False) == ("unknown", "ldrtl")
    assert xapk.classify_part("icons.v2.apk", False) == ("unknown", None)
