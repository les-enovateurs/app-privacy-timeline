"""Static analysis, on a real APK.

The fixture is `org.fdroid.fdroid.privileged` 0.2.13 (46 KB). No other third-party APK is
versioned here; this one's Apache-2.0 license explicitly allows copying it.
"""

from dataclasses import replace
from pathlib import Path

import pytest

from xml.etree import ElementTree

from apklab import analyze, keys
from apklab.corpus import CorpusEntry
from conftest import apk_variant

APK = (Path(__file__).parent / "fixtures" / "apk"
       / "org.fdroid.fdroid.privileged_2130.apk")
HANDLE = "org.fdroid.fdroid.privileged"
ENTRY = CorpusEntry(slug="fdroid-privileged", handle=HANDLE, app_name="F-Droid Privileged")


@pytest.fixture(scope="module")
def apk():
    return analyze.facts(APK)


def test_identity_is_read_from_the_manifest(apk):
    assert apk.handle == HANDLE
    assert apk.version_name == "0.2.13"
    assert apk.version_code == 2130


def test_permissions_are_read_from_the_manifest(apk):
    assert apk.permissions == ["android.permission.DELETE_PACKAGES",
                               "android.permission.INSTALL_PACKAGES"]


def test_sdk_levels_are_read(apk):
    """A rising min_sdk drops old devices; target_sdk decides which privacy restrictions apply."""
    assert apk.min_sdk == 8
    assert apk.target_sdk == 25


def test_total_size_is_the_file_size(apk):
    """What the user downloads, archive headers included, not the sum of the entries."""
    assert apk.total_bytes == APK.stat().st_size == 45943


def test_size_is_split_by_kind(apk):
    assert apk.dex_bytes > 0
    assert apk.res_bytes > 0
    assert apk.assets_bytes == 0
    assert apk.native_bytes == 0
    assert apk.native_abis == []
    assert apk.dex_bytes + apk.res_bytes < apk.total_bytes


def test_dex_methods_and_classes_are_counted(apk):
    assert apk.dex_method_count == 185
    assert len(apk.class_names) == 23
    assert "android.content.pm.IPackageDeleteObserver" in apk.class_names


def test_class_names_use_dotted_notation(apk):
    assert all("/" not in name and not name.endswith(";") for name in apk.class_names)


def test_the_analyzed_binary_is_hashed(apk):
    """Lets a third party reproduce the study without us redistributing the APK."""
    assert apk.apk_sha256 == \
        "1008525a17b4f6a93ac690f9c50dcb675b6bebf53d2879dbc98ba65a1cb2e28d"


def test_the_analyzer_is_identified(apk):
    """A gap between two snapshots may come from the analyzer, not the app."""
    assert apk.analyzer_version.startswith("androguard ")


# ---------------------------------------------------------------------- snapshot

def test_an_apk_static_snapshot_carries_size_and_catalog(apk):
    snap, refusal = analyze.snapshot_for(ENTRY, apk, [1], {1: "Teemo"},
                                       "2026-09-09/430/sha256:abc123abc123",
                                       "2026-09-09T10:00:00+00:00")
    assert refusal is None
    assert snap.source == "apk-static"
    assert snap.acquisition == "manual"
    assert snap.size_scope == "single-apk"
    assert snap.total_bytes == 45943
    # Set, unlike with Exodus sources: that makes tracker deltas between analyses usable.
    assert snap.catalog_version == "2026-09-09/430/sha256:abc123abc123"
    assert snap.trackers == [{"id": 1, "name": "Teemo"}]


def test_a_manifest_that_does_not_match_the_corpus_is_refused(apk):
    """A misplaced APK would mix two apps in one series."""
    other = CorpusEntry(slug="carrefour", handle="com.carrefour.fid.android",
                        app_name="Carrefour")
    snap, refusal = analyze.snapshot_for(other, apk, [], {},
                                       "v", "2026-09-09T10:00:00+00:00")
    assert snap is None
    assert HANDLE in refusal


def test_an_empty_tracker_list_is_flagged(apk):
    snap, _ = analyze.snapshot_for(ENTRY, apk, [], {}, "v", "2026-09-09T10:00:00+00:00")
    assert "empty_trackers" in snap.quality_flags


def test_several_abis_are_flagged(apk):
    """A device uses one ABI: the other three are dead weight."""
    multi_abi = replace(apk, native_abis=["arm64-v8a", "armeabi-v7a", "x86", "x86_64"])
    snap, _ = analyze.snapshot_for(ENTRY, multi_abi, [1], {}, "v", "2026-09-09T10:00:00+00:00")
    assert "multi_abi" in snap.quality_flags


def test_sizes_are_read_from_the_archive_alone():
    """sizes() needs neither androguard nor the manifest."""
    buckets, native_by_abi = analyze.sizes(APK)
    assert buckets["dex_bytes"] > 0
    assert native_by_abi == {}


def test_native_bytes_are_counted_per_abi(tmp_path):
    variant = apk_variant(tmp_path / "multi.apk",
                          add={"lib/arm64-v8a/liba.so": b"\0" * 4096,
                               "lib/x86/liba.so": b"\0" * 100})
    buckets, native_by_abi = analyze.sizes(variant)
    assert native_by_abi == {"arm64-v8a": 4096, "x86": 100}
    assert buckets["native_bytes"] == 4196


def test_a_single_apk_is_one_base_part(apk):
    assert apk.size_parts == [{
        "name": APK.name, "kind": "base", "qualifier": None, "bytes": 45943,
        "dex_bytes": apk.dex_bytes, "res_bytes": apk.res_bytes,
        "assets_bytes": 0, "native_bytes": 0}]
    assert apk.native_bytes_by_abi == {}


def test_the_fixture_apk_has_no_account_credentials(apk):
    """This app has no SDK and no account: anything found would be a false positive."""
    assert apk.credentials == []


class FakeResources:
    """An APK's resources as androguard renders them: decompiled XML."""

    def __init__(self, strings: dict[str, str]):
        self._xml = ("<resources>" + "".join(
            f'<string name="{name}">{value}</string>'
            for name, value in strings.items()) + "</resources>").encode("utf-8")

    def get_packages_names(self):
        return ["com.app.x"]

    def get_string_resources(self, package):
        return self._xml


class FakeApk:
    """An APK reduced to what `credential_pairs` reads: a manifest and resources.

    The fixture APK cannot carry injected values: that would require recompiling its binary
    manifest and `resources.arsc`.
    """

    def __init__(self, metas: dict[str, str], strings: dict[str, str]):
        ns = analyze._ANDROID_NS
        self._manifest = ElementTree.Element("manifest")
        application = ElementTree.SubElement(self._manifest, "application")
        for name, value in metas.items():
            ElementTree.SubElement(application, "meta-data",
                                   {ns + "name": name, ns + "value": value})
        self._resources = FakeResources(strings)

    def get_android_manifest_xml(self):
        return self._manifest

    def get_android_resources(self):
        return self._resources


def test_credentials_are_read_from_both_origins():
    """The manifest holds what SDKs read at startup, the resources what
    `google-services.json` put there at build time.
    """
    fake = FakeApk({"com.google.android.geo.API_KEY": "AIzaSy" + "m" * 33},
                   {"project_id": "my-firebase-project", "app_name": "My Shop"})
    pairs = analyze.credential_pairs(fake)
    assert ("manifest-meta-data", "com.google.android.geo.API_KEY",
            "AIzaSy" + "m" * 33) in pairs
    assert ("resource-string", "project_id", "my-firebase-project") in pairs

    found = {f["id"]: f for f in keys.scan(pairs)}
    assert set(found) == {"google-maps", "firebase-project"}
    assert "value" not in found["google-maps"]
    assert found["firebase-project"]["value"] == "my-firebase-project"


def test_an_unreadable_manifest_does_not_fail_the_analysis():
    """Failing to decode third-party data must not cost the sizes and permissions already read."""

    class BrokenApk:
        def get_android_manifest_xml(self):
            raise ValueError("unreadable manifest")

        def get_android_resources(self):
            raise ValueError("unreadable resources.arsc")

    assert analyze.credential_pairs(BrokenApk()) == []


# ------------------------------------------------------------- reference size

def part(kind, qualifier=None, size=100):
    return {"name": f"{kind}.{qualifier}.apk", "kind": kind, "qualifier": qualifier,
            "bytes": size, "dex_bytes": 0, "res_bytes": 0, "assets_bytes": 0,
            "native_bytes": 0}


def test_reference_of_a_full_xapk_keeps_base_arm64_xxhdpi_and_features():
    parts = [part("base", size=1000), part("abi", "arm64-v8a", 300),
             part("abi", "armeabi-v7a", 250), part("density", "xxhdpi", 80),
             part("density", "hdpi", 40), part("language", "fr", 10),
             part("feature", "camera", 50)]
    assert analyze.reference_bytes("merged-xapk", 1730, parts,
                                   {"arm64-v8a": 300, "armeabi-v7a": 250}) == (1430, [])


def test_reference_of_a_multi_abi_apk_drops_the_other_abis():
    assert analyze.reference_bytes(
        "single-apk", 1000, [part("base", size=1000)],
        {"arm64-v8a": 200, "x86": 150, "x86_64": 170}) == (680, [])


def test_reference_of_an_apk_without_native_code_is_its_total():
    assert analyze.reference_bytes("single-apk", 1000, [part("base", size=1000)], {}) \
        == (1000, [])


def test_reference_is_null_when_native_code_has_no_arm64():
    assert analyze.reference_bytes("single-apk", 1000, [part("base", size=1000)],
                                   {"armeabi-v7a": 200}) == (None, ["reference_abi_missing"])
    assert analyze.reference_bytes(
        "merged-xapk", 1200, [part("base", size=1000), part("abi", "armeabi-v7a", 200)],
        {"armeabi-v7a": 200}) == (None, ["reference_abi_missing"])


def test_a_served_density_stands_in_for_a_missing_xxhdpi():
    """APKPure serves one density per download, rarely xxhdpi; at ~1 % of the size,
    refusing the whole reference over it costs more than it protects."""
    assert analyze.reference_bytes(
        "merged-xapk", 1040, [part("base", size=1000), part("density", "hdpi", 40)], {}) \
        == (1040, ["reference_density_substituted"])


def test_reference_of_an_xapk_without_density_parts_is_computed():
    """Resources are all in the base then, identical on both sides."""
    assert analyze.reference_bytes(
        "merged-xapk", 1300, [part("base", size=1000), part("abi", "arm64-v8a", 300)],
        {"arm64-v8a": 300}) == (1300, [])


def test_an_unknown_part_is_left_out_and_flagged():
    assert analyze.reference_bytes(
        "merged-xapk", 1100, [part("base", size=1000), part("unknown", "ldrtl", 100)], {}) \
        == (1000, ["reference_part_unknown"])


def test_snapshot_carries_the_reference_size(apk):
    snap, _ = analyze.snapshot_for(ENTRY, apk, [1], {}, "v", "2026-09-23T10:00:00+00:00")
    assert snap.reference_bytes == 45943
    assert snap.size_parts == apk.size_parts
    assert snap.native_bytes_by_abi == {}


def test_a_missing_reference_says_why_in_the_quality_flags(apk):
    armeabi_only = replace(apk, native_bytes_by_abi={"armeabi-v7a": 10})
    snap, _ = analyze.snapshot_for(ENTRY, armeabi_only, [1], {}, "v",
                                   "2026-09-23T10:00:00+00:00")
    assert snap.reference_bytes is None
    assert "reference_abi_missing" in snap.quality_flags


@pytest.mark.parametrize("raw, dotted", [
    ("Lcom/foo/Bar;", "com.foo.Bar"),
    ("Lcom/foo/HTML;", "com.foo.HTML"),
    ("LLogin;", "Login"),
])
def test_only_the_dex_markers_are_removed_from_a_class_name(raw, dotted):
    assert analyze._dotted(raw) == dotted
