"""The public projection: only what is named gets published, and only what can be claimed."""

import hashlib
import json

from apklab import export, publish
from apklab.corpus import CorpusEntry


def entry(slug="x", handle="com.app.x", app_name="X"):
    return CorpusEntry(slug=slug, handle=handle, app_name=app_name, aliases=[])


def snap(version="1.0", source="apk-static", observed_at="2026-09-10T00:00:00+00:00",
         **extra):
    base = {"handle": "com.app.x", "slug": "x", "version_name": version,
            "source": source, "observed_at": observed_at, "permissions": [],
            "trackers": [], "quality_flags": []}
    base.update(extra)
    return base


def private_doc(*, snapshots=None, deltas=None, hosts=None, accounts=None,
              candidates=None):
    return export.app_document(
        entry(), snapshots if snapshots is not None else [snap()], deltas or [],
        hosts=hosts or [], accounts=accounts or [], candidates=candidates or [])


# --------------------------------------------------------------- the allowlist

def test_an_unknown_store_field_is_not_published():
    """The reason for the allowlist: a new store field stays private by default."""
    private = private_doc(snapshots=[snap(collection_path="/home/jp/apk/x.apk",
                                      dex_bytes=42)])
    public = publish.public_document(private)
    assert "collection_path" not in json.dumps(public)
    assert public["static"]["dex_bytes"] == 42


def test_raw_snapshots_are_not_published():
    """Only the newest static analysis and the size history are."""
    public = publish.public_document(private_doc(snapshots=[
        snap("1.0", total_bytes=100, permissions=["android.permission.READ_CONTACTS"]),
        snap("2.0", total_bytes=200, permissions=["android.permission.CAMERA"]),
    ]))
    assert "snapshots" not in public
    assert public["static"]["version_name"] == "2.0"
    assert public["static"]["permissions"] == ["android.permission.CAMERA"]
    assert "READ_CONTACTS" not in json.dumps(public)
    assert [p["total_bytes"] for p in public["size_history"]] == [100, 200]


def test_trackers_not_searched_are_not_published_as_none_found():
    public = publish.public_document(private_doc(snapshots=[
        snap(trackers=[], quality_flags=["trackers_not_analyzed"]),
    ]))
    assert "trackers" not in public["static"]
    assert public["static"]["permissions"] == []


# ------------------------------------------------------------- static analysis

def test_size_comes_from_the_last_static_analysis_not_the_last_point():
    """The last point may be an Exodus report, which has no size."""
    private = private_doc(snapshots=[
        snap("1.0", source="apk-static", dex_bytes=1000, min_sdk=24),
        snap("1.1", source="exodus-web", observed_at="2026-09-11T00:00:00+00:00"),
    ])
    public = publish.public_document(private)
    assert public["static"]["dex_bytes"] == 1000
    assert public["static"]["version_name"] == "1.0"
    # `latest` is still the last point of the series, whatever its source.
    assert public["latest"]["version_name"] == "1.1"


def test_the_measurement_comes_from_the_newest_version_not_the_last_collected():
    """An old version collected today comes last in the series."""
    private = private_doc(snapshots=[
        snap("23.6.0", observed_at="2026-09-09T14:38:52+00:00", total_bytes=162557438),
        snap("22.4.1", observed_at="2026-09-11T06:49:11+00:00", total_bytes=141637334),
    ])
    public = publish.public_document(private)
    assert public["static"]["version_name"] == "23.6.0"
    assert public["static"]["total_bytes"] == 162557438


def test_static_versions_sort_naturally():
    """5.12.0 comes after 5.9.0, unlike in a string sort."""
    private = private_doc(snapshots=[
        snap("5.12.0", observed_at="2026-01-01T00:00:00+00:00", total_bytes=200),
        snap("5.9.0", observed_at="2026-02-01T00:00:00+00:00", total_bytes=100),
    ])
    assert publish.public_document(private)["static"]["total_bytes"] == 200


def test_no_static_analysis_gives_a_null_static():
    """Not an object of nulls, which would read as a measurement of zero."""
    public = publish.public_document(private_doc(snapshots=[snap(source="exodus-git")]))
    assert public["static"] is None


def test_a_missing_measurement_does_not_become_null():
    public = publish.public_document(private_doc(snapshots=[snap(dex_bytes=10)]))
    assert "native_bytes" not in public["static"]


# ------------------------------------------------------------ size history

def test_the_size_history_is_ordered_by_version():
    """Even when the older version was downloaded later."""
    private = private_doc(snapshots=[
        snap("5.12.0", observed_at="2026-01-01T00:00:00+00:00", total_bytes=200),
        snap("5.9.0", observed_at="2026-02-01T00:00:00+00:00", total_bytes=100),
    ])
    series = publish.public_document(private)["size_history"]
    assert [p["version_name"] for p in series] == ["5.9.0", "5.12.0"]


def test_a_version_gives_a_single_point():
    """The last observation wins."""
    private = private_doc(snapshots=[
        snap("1.0", observed_at="2026-01-01T00:00:00+00:00", total_bytes=100),
        snap("1.0", observed_at="2026-02-01T00:00:00+00:00", total_bytes=105),
    ])
    series = publish.public_document(private)["size_history"]
    assert [p["total_bytes"] for p in series] == [105]


def test_a_point_without_size_stays_out_of_the_history():
    """A chart would show it as a collapse."""
    private = private_doc(snapshots=[
        snap("1.0", total_bytes=100),
        snap("1.1", source="exodus-web", observed_at="2026-09-11T00:00:00+00:00"),
        snap("1.2", total_bytes=None, observed_at="2026-09-12T00:00:00+00:00"),
    ])
    series = publish.public_document(private)["size_history"]
    assert [p["version_name"] for p in series] == ["1.0"]


def test_a_variant_change_is_declared():
    """APKPure may serve one ABI, then four: the size doubles with no code change."""
    private = private_doc(snapshots=[
        snap("1.0", total_bytes=100, native_abis=["arm64-v8a"], size_scope="apk"),
        snap("1.1", total_bytes=200, observed_at="2026-09-11T00:00:00+00:00",
             native_abis=["arm64-v8a", "armeabi-v7a", "x86", "x86_64"],
             size_scope="merged-xapk"),
        snap("1.2", total_bytes=210, observed_at="2026-09-12T00:00:00+00:00",
             native_abis=["arm64-v8a", "armeabi-v7a", "x86", "x86_64"],
             size_scope="merged-xapk"),
    ])
    series = publish.public_document(private)["size_history"]
    assert [p["abi_count"] for p in series] == [1, 4, 4]
    assert "variant_change" not in series[0]
    assert series[1]["variant_change"] is True
    assert "variant_change" not in series[2]


def test_the_size_history_holds_only_size_measurements():
    private = private_doc(snapshots=[snap("1.0", total_bytes=100, apk_sha256="deadbeef",
                                      collection_path="/home/jp/x.apk")])
    point = publish.public_document(private)["size_history"][0]
    assert set(point) <= set(publish.SIZE_HISTORY_FIELDS) | {"abi_count", "variant_change"}


def test_no_static_analysis_gives_an_empty_history():
    """Empty rather than absent, so that a consumer can iterate over it."""
    public = publish.public_document(private_doc(snapshots=[snap(source="exodus-git")]))
    assert public["size_history"] == []


# ---------------------------------------------------------------------- deltas

def delta(**over):
    base = {"window": {"from": "2026-01-01T00:00:00+00:00",
                        "to": "2026-02-01T00:00:00+00:00"},
            "from_version": "1.0", "to_version": "1.1",
            "from_source": "exodus-git", "to_source": "exodus-web",
            "permissions": {"added": [], "removed": [], "exploitable": True},
            "trackers": {"added": [], "removed": [], "flags": [], "exploitable": True},
            "size": None, "series_flags": [], "has_change": True}
    base.update(over)
    return base


def test_an_unexploitable_tracker_removal_is_not_published():
    """The catalogs differ: the catalog changed, not necessarily the app."""
    d = delta(trackers={"added": [], "removed": [{"id": "a", "name": "A"}],
                        "flags": ["catalog_unknown"], "exploitable": False})
    assert publish._public_delta(d) is None


def test_added_permissions_are_published_across_a_source_change():
    """They come from the APK manifest, not from a catalog."""
    d = delta(permissions={"added": ["android.permission.CAMERA"], "removed": [],
                           "exploitable": True},
              trackers={"added": [], "removed": [{"id": "a", "name": "A"}],
                        "flags": ["analyzer_shift"], "exploitable": False})
    out = publish._public_delta(d)
    assert out["permissions"]["added"] == ["android.permission.CAMERA"]
    assert "trackers" not in out


def test_a_size_from_a_version_regression_is_not_published():
    d = delta(size={"size_scope": "apk", "flags": ["version_regressed"],
                    "exploitable": False, "dex_bytes_delta": -500})
    assert publish._public_delta(d) is None


def test_a_series_that_goes_back_publishes_no_delta():
    """The source served an older APK; the app removed nothing."""
    d = delta(from_version="26.15.1", to_version="26.2.0",
              permissions={"added": [], "removed": ["android.permission.CAMERA"],
                           "exploitable": True},
              series_flags=["version_regressed"])
    assert publish._public_delta(d) is None


def test_an_identical_size_is_not_a_change():
    """Two analyses of one version give a `size` block whose deltas are all zero."""
    d = delta(from_version="26.15.1", to_version="26.15.1",
              permissions={"added": [], "removed": [], "exploitable": True},
              size={"size_scope": "merged-xapk", "flags": [], "exploitable": True,
                    "total_bytes_delta": 0, "dex_bytes_delta": 0,
                    "native_bytes_delta": 0, "res_bytes_delta": 0,
                    "assets_bytes_delta": 0})
    assert publish._public_delta(d) is None


def test_a_size_change_is_published_with_its_scope():
    d = delta(size={"size_scope": "merged-xapk", "flags": [], "exploitable": True,
                     "total_bytes_delta": 19096677, "dex_bytes_delta": -58398095})
    out = publish._public_delta(d)
    assert out["size"]["total_bytes_delta"] == 19096677
    # A merged archive does not compare to a single APK, so the scope must be visible.
    assert out["size"]["size_scope"] == "merged-xapk"


def test_a_delta_publishes_a_window_never_a_date():
    """Runs are irregular, so the exact day is unknown."""
    out = publish._public_delta(delta(permissions={"added": ["p"], "removed": [],
                                                   "exploitable": True}))
    assert set(out["window"]) == {"from", "to"}
    assert "report_date" not in out


def test_internal_flags_are_not_published():
    out = publish._public_delta(delta(permissions={"added": ["p"], "removed": [],
                                                   "exploitable": True},
                                      series_flags=["source_changed"]))
    assert "series_flags" not in out
    assert "from_source" not in out


def test_two_chains_from_the_same_point_publish_one_delta():
    """Both are true, but they carry the same added permission."""
    a = delta(from_version="26.2.0", to_version="26.13.0",
              window={"from": "2026-02-01T00:00:00+00:00", "to": "2026-08-04T00:00:00+00:00"},
              permissions={"added": ["p"], "removed": [], "exploitable": True})
    b = delta(from_version="26.2.0", to_version="26.15.1",
              window={"from": "2026-02-01T00:00:00+00:00", "to": "2026-09-10T00:00:00+00:00"},
              permissions={"added": ["p"], "removed": [], "exploitable": True})
    kept = publish._linear([a, b])
    assert [d["to_version"] for d in kept] == ["26.15.1"]


def test_two_distinct_starting_points_publish_two_deltas():
    a = delta(from_version="1.0", to_version="1.1",
              window={"from": "2026-01-01T00:00:00+00:00", "to": "2026-02-01T00:00:00+00:00"},
              permissions={"added": ["p"], "removed": [], "exploitable": True})
    b = delta(from_version="1.1", to_version="1.2",
              window={"from": "2026-02-01T00:00:00+00:00", "to": "2026-03-01T00:00:00+00:00"},
              permissions={"added": ["q"], "removed": [], "exploitable": True})
    assert [d["to_version"] for d in publish._linear([a, b])] == ["1.1", "1.2"]


def test_published_deltas_are_in_chronological_order():
    late = delta(from_version="2.0", to_version="2.1",
                 window={"from": "2026-05-01T00:00:00+00:00", "to": "2026-06-01T00:00:00+00:00"},
                 permissions={"added": ["p"], "removed": [], "exploitable": True})
    early = delta(from_version="1.0", to_version="1.1",
                window={"from": "2026-01-01T00:00:00+00:00", "to": "2026-02-01T00:00:00+00:00"},
                permissions={"added": ["q"], "removed": [], "exploitable": True})
    assert [d["to_version"] for d in publish._linear([late, early])] == ["1.1", "2.1"]


# -------------------------------------------------------------------- endpoints

def host(name, klass="endpoint", first_party=False, app_count=3):
    return {"host": name, "class": klass, "first_party": first_party,
            "app_count": app_count, "apps": ["com.app.x", "com.app.y", "com.app.z"],
            "owner_packages": ["com.tiers.sdk"], "owner_package_count": 1}


def test_only_third_party_endpoint_hosts_are_published():
    """Documentation, placeholders and code identifiers must not count as domains."""
    hosts = [host("api.tiers.com"), host("www.w3.org", klass="doc"),
             host("example.com", klass="placeholder"), host("user.id", klass="code"),
             host("api.app.x", first_party=True)]
    out = publish._public_endpoints(hosts)
    assert [h["host"] for h in out["hosts"]] == ["api.tiers.com"]
    assert out["third_party_count"] == 1
    assert out["excluded_count"] == 4


def test_the_block_states_the_basis_of_its_measurement():
    """A name found in a binary is not a request that was seen."""
    assert publish._public_endpoints([host("api.tiers.com")])["basis"] == "strings-in-binary"


def test_a_host_keeps_its_prevalence_and_loses_the_handle_list():
    out = publish._public_endpoints([host("api.tiers.com", app_count=10)])
    assert out["hosts"][0]["app_count"] == 10
    assert "apps" not in out["hosts"][0]
    # The owner package is the evidence that links the host to a recipient.
    assert out["hosts"][0]["owner_packages"] == ["com.tiers.sdk"]


def test_the_host_class_is_not_published():
    out = publish._public_endpoints([host("api.tiers.com")])
    assert "class" not in out["hosts"][0]


# ----------------------------------------------------------------- SDK accounts

def test_no_sdk_account_value_is_published():
    """An account could identify a publisher's subcontractor."""
    accounts = [{"id": "firebase", "label": "projet Firebase", "app_count": 1,
                 "apps": ["com.app.x"], "value_prefix": "mon-es",
                 "value_sha256": "59dccc63a2d4", "secret": False, "shared": False,
                 "names": ["google_app_id"], "origins": ["resource-string"]}]
    out = publish._public_accounts(accounts)
    assert out == {"by_sdk": {"firebase": 1}}
    assert "mon-es" not in json.dumps(out)
    assert "59dccc63a2d4" not in json.dumps(out)


# ------------------------------------------------------------ tracker candidates

def test_no_candidate_package_name_is_published():
    """Pending ones are unreviewed; naming a rejected one would read as an accusation."""
    cands = [{"package": "com.editeur.sdk", "status": "pending", "app_count": 4,
              "sample_classes": ["com.editeur.sdk.Tracker"], "class_count": 12,
              "endpoints": ["collect.editeur.com"], "catalogued_siblings": []},
             {"package": "com.autre.sdk", "status": "rejected", "app_count": 2,
              "sample_classes": [], "class_count": 3, "endpoints": [],
              "catalogued_siblings": []}]
    out = publish._public_candidates(cands)
    assert out == {"examined": 2, "by_status": {"pending": 1, "rejected": 1}}
    text = json.dumps(out)
    assert "com.editeur.sdk" not in text
    assert "collect.editeur.com" not in text


def test_the_pending_count_is_published_without_names():
    """Hiding it would suggest that the review is finished."""
    out = publish._public_candidates([{"package": "a", "status": "pending"}] * 230)
    assert out["by_status"]["pending"] == 230


# ------------------------------------------------------------------- manifest

def test_the_manifest_has_the_fingerprint_of_each_document():
    public = publish.public_document(private_doc(snapshots=[snap(dex_bytes=1)]))
    text = publish.dumps(public)
    line = publish.index_entry(public, "apps/x.json", text)
    assert line["sha256"] == hashlib.sha256(text.encode("utf-8")).hexdigest()
    assert line["file"] == "apps/x.json"


def test_the_manifest_does_not_publish_skipped_apps():
    """They describe the collection, not the apps."""
    m = publish.manifest(generated_at="2026-09-10T00:00:00+00:00", apps=[],
                         catalog_version="2026-09-09/432")
    assert "skipped" not in m
    assert "sources" not in m
    assert m["visibility"] == "public"


def test_two_passes_give_the_same_bytes():
    private = private_doc(snapshots=[snap(dex_bytes=1)])
    assert publish.dumps(publish.public_document(private)) == \
           publish.dumps(publish.public_document(private))


# ------------------------------------------------------------ reference phone

def test_a_switch_between_two_single_abis_is_a_variant_change():
    """`abi_count` stays 1 from arm64 alone to armeabi-v7a alone; the binary doesn't."""
    private = private_doc(snapshots=[
        snap("1.0", total_bytes=100, native_abis=["arm64-v8a"], size_scope="merged-xapk"),
        snap("1.1", total_bytes=60, observed_at="2026-09-11T00:00:00+00:00",
             native_abis=["armeabi-v7a"], size_scope="merged-xapk"),
    ])
    series = publish.public_document(private)["size_history"]
    assert [p["abi_count"] for p in series] == [1, 1]
    assert series[1]["variant_change"] is True


def test_reference_size_joins_the_history_only_when_measured():
    private = private_doc(snapshots=[
        snap("1.0", total_bytes=100),
        snap("1.1", total_bytes=120, observed_at="2026-09-11T00:00:00+00:00",
             reference_bytes=90),
    ])
    series = publish.public_document(private)["size_history"]
    assert "reference_bytes" not in series[0]
    assert series[1]["reference_bytes"] == 90


def test_an_exploitable_reference_crosses_under_an_unexploitable_size():
    d = delta(size={"size_scope": "merged-xapk", "flags": ["abi_changed"],
                    "exploitable": False, "total_bytes_delta": -87000000,
                    "reference": {"reference_bytes_delta": 1200, "flags": [],
                                  "exploitable": True}})
    out = publish._public_delta(d)
    assert "size" not in out
    assert out["size_reference"] == {"reference_bytes_delta": 1200,
                                     "size_scope": "merged-xapk"}


def test_an_unexploitable_reference_does_not_cross():
    d = delta(size={"size_scope": "merged-xapk", "flags": ["abi_changed"],
                    "exploitable": False, "total_bytes_delta": -87000000,
                    "reference": {"reference_bytes_delta": None,
                                  "flags": ["reference_missing"], "exploitable": False}})
    assert publish._public_delta(d) is None


def test_an_unchanged_reference_is_not_a_change():
    d = delta(size={"size_scope": "merged-xapk", "flags": ["abi_changed"],
                    "exploitable": False, "total_bytes_delta": 5000,
                    "reference": {"reference_bytes_delta": 0, "flags": [],
                                  "exploitable": True}})
    assert publish._public_delta(d) is None
