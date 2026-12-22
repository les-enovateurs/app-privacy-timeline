"""Merging the parts of a XAPK.

`merge` is tested on made-up facts, because a tracker class present only in a split would
need a dex we cannot synthesize. `facts_xapk` runs the real androguard on a synthetic XAPK.
"""

from dataclasses import replace

from apklab import analyze
from conftest import HANDLE_APK, LIB_BYTES

BASE = analyze.ApkFacts(
    handle=HANDLE_APK, version_name="0.2.13", version_code=2130,
    min_sdk=8, target_sdk=25,
    permissions=["android.permission.INSTALL_PACKAGES"],
    apk_sha256="a" * 64, size_scope="single-apk",
    total_bytes=1000, dex_bytes=600, res_bytes=300, assets_bytes=100,
    native_bytes=0, native_abis=[], dex_method_count=185,
    class_names=["org.fdroid.Base"], analyzer_version="androguard 4.1.0",
)

# Modeled on Carrefour's config.arm64_v8a.apk: all the native code, the only ABI, no dex,
# no permission.
NATIVE_SPLIT = replace(
    BASE, version_name=None, permissions=[], total_bytes=200,
    dex_bytes=0, res_bytes=0, assets_bytes=0,
    native_bytes=180, native_abis=["arm64-v8a"], dex_method_count=0, class_names=[],
    native_bytes_by_abi={"arm64-v8a": 180},
)


def test_identity_comes_from_the_base():
    """A split has the same version_code but no version_name."""
    merged = analyze.merge([BASE, NATIVE_SPLIT], 1200, "b" * 64)

    assert merged.handle == HANDLE_APK
    assert merged.version_name == "0.2.13"
    assert merged.version_code == 2130
    assert (merged.min_sdk, merged.target_sdk) == (8, 25)


def test_native_code_in_a_split_is_counted():
    """Seen on Carrefour 23.6.0: the base declares no native code, it is all in the split."""
    assert (BASE.native_bytes, BASE.native_abis) == (0, [])

    merged = analyze.merge([BASE, NATIVE_SPLIT], 1200, "b" * 64)

    assert merged.native_bytes == 180
    assert merged.native_abis == ["arm64-v8a"]


def test_a_tracker_inside_a_split_is_seen():
    """The silent false negative merging exists to prevent: a feature split has its own dex."""
    feature = replace(NATIVE_SPLIT, dex_method_count=12,
                      class_names=["com.google.android.gms.ads.Mobile"])

    merged = analyze.merge([BASE, feature], 1200, "b" * 64)

    assert merged.class_names == ["com.google.android.gms.ads.Mobile", "org.fdroid.Base"]
    assert merged.dex_method_count == 185 + 12


def test_permissions_are_the_sorted_deduplicated_union():
    other = replace(NATIVE_SPLIT, permissions=["android.permission.INTERNET",
                                              "android.permission.INSTALL_PACKAGES"])
    merged = analyze.merge([BASE, other], 1200, "b" * 64)
    assert merged.permissions == ["android.permission.INSTALL_PACKAGES",
                                  "android.permission.INTERNET"]


def test_size_buckets_add_up():
    merged = analyze.merge([BASE, NATIVE_SPLIT], 1200, "b" * 64)
    assert (merged.dex_bytes, merged.res_bytes, merged.assets_bytes) == (600, 300, 100)
    assert merged.total_bytes == 1200


def test_abis_of_several_splits_are_combined():
    armeabi = replace(NATIVE_SPLIT, native_bytes=90, native_abis=["armeabi-v7a"])
    merged = analyze.merge([BASE, NATIVE_SPLIT, armeabi], 1290, "b" * 64)

    assert merged.native_abis == ["arm64-v8a", "armeabi-v7a"]
    assert merged.native_bytes == 270


def test_scope_and_hash_are_those_of_the_whole():
    merged = analyze.merge([BASE, NATIVE_SPLIT], 1200, "b" * 64)
    assert merged.size_scope == "merged-xapk"
    assert merged.apk_sha256 == "b" * 64


# ------------------------------------------------ facts_xapk, with androguard

def test_facts_xapk_on_the_synthetic_xapk(tmp_path, two_part_xapk):
    merged, flags = analyze.facts_xapk(two_part_xapk, tmp_path / "parts")

    assert merged.handle == HANDLE_APK
    assert merged.version_name == "0.2.13"
    assert merged.native_bytes == LIB_BYTES
    assert merged.native_abis == ["arm64-v8a"]
    assert merged.size_scope == "merged-xapk"
    assert "merged_xapk" in flags


def test_facts_xapk_recovers_what_the_base_alone_would_miss(tmp_path, two_part_xapk):
    """Same rule with the real androguard: alone, the base shows no native code and no ABI."""
    from apklab import xapk

    bundle = xapk.explode(two_part_xapk, tmp_path / "alone")
    base_alone = analyze.facts(bundle.base)
    assert (base_alone.native_bytes, base_alone.native_abis) == (0, [])

    merged, _ = analyze.facts_xapk(two_part_xapk, tmp_path / "parts")
    assert (merged.native_bytes, merged.native_abis) == (LIB_BYTES, ["arm64-v8a"])


def test_facts_xapk_hashes_the_xapk_itself(tmp_path, two_part_xapk):
    """Verifiable by downloading it again, but not comparable with the hash Exodus publishes
    for a single APK, hence the flag.
    """
    merged, flags = analyze.facts_xapk(two_part_xapk, tmp_path / "parts")
    assert merged.apk_sha256 == analyze.sha256(two_part_xapk)
    assert "merged_xapk" in flags


def test_facts_xapk_total_size_excludes_the_packaging(tmp_path, two_part_xapk):
    merged, _ = analyze.facts_xapk(two_part_xapk, tmp_path / "parts")
    assert merged.total_bytes < two_part_xapk.stat().st_size


def test_facts_xapk_flags_a_part_from_another_package(tmp_path, two_part_xapk, monkeypatch):
    """A malformed XAPK would mix the sizes and classes of two apps: the data must say so.

    The package name sits in compiled binary XML, so the analysis of the part is faked.
    """
    real_facts = analyze.facts
    analyzed: list = []

    def facts(path, size_scope="single-apk"):
        part = real_facts(path, size_scope=size_scope)
        analyzed.append(part)
        return part if len(analyzed) == 1 else replace(part, handle="com.other.app")

    monkeypatch.setattr(analyze, "facts", facts)
    merged, flags = analyze.facts_xapk(two_part_xapk, tmp_path / "parts")

    assert len(analyzed) == 2
    assert merged.handle == HANDLE_APK
    assert "xapk_handle_mismatch" in flags


def test_credentials_are_never_hashed_again():
    """A truncated value can only be copied: hashing its prefix again would give unrelated
    keys the same fingerprint, and suggest a shared account that does not exist.
    """
    secret = {"id": "google-maps", "label": "clé API Google Maps",
              "name": "com.google.android.geo.API_KEY", "origin": "manifest-meta-data",
              "secret": True, "value_prefix": "AIzaSy", "value_sha256": "0123456789ab",
              "value_length": 39}
    other = {**secret, "value_sha256": "ffffffffffff"}
    base = analyze.ApkFacts(
        handle="com.app.x", version_name="1.0", version_code=1, min_sdk=21,
        target_sdk=34, permissions=[], apk_sha256="ab", size_scope="single-apk",
        total_bytes=1, dex_bytes=1, res_bytes=0, assets_bytes=0, native_bytes=0,
        native_abis=[], dex_method_count=1, credentials=[secret])
    split = replace(base, credentials=[secret, other])

    merged = analyze.merge([base, split], total_bytes=2, apk_sha256="cd")
    assert merged.credentials == [secret, other]
    assert [f["value_length"] for f in merged.credentials] == [39, 39]


def test_native_bytes_per_abi_add_up_across_parts():
    armeabi = replace(NATIVE_SPLIT, native_bytes=90, native_abis=["armeabi-v7a"],
                      native_bytes_by_abi={"armeabi-v7a": 90})
    merged = analyze.merge([BASE, NATIVE_SPLIT, armeabi], 1290, "b" * 64)
    assert merged.native_bytes_by_abi == {"arm64-v8a": 180, "armeabi-v7a": 90}


def test_merge_takes_part_names_from_its_caller():
    """Names live in the bundle, not in the facts: without them, no parts."""
    assert analyze.merge([BASE, NATIVE_SPLIT], 1200, "b" * 64).size_parts == []


def test_facts_xapk_records_each_part(tmp_path, two_part_xapk):
    merged, _ = analyze.facts_xapk(two_part_xapk, tmp_path / "parts")
    assert [(p["name"], p["kind"], p["qualifier"]) for p in merged.size_parts] == [
        (f"{HANDLE_APK}.apk", "base", None),
        ("config.arm64_v8a.apk", "abi", "arm64-v8a")]
    assert sum(p["bytes"] for p in merged.size_parts) == merged.total_bytes
    assert merged.native_bytes_by_abi == {"arm64-v8a": LIB_BYTES}
