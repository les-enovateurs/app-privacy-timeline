"""The four rules of the diff engine."""

from apklab import store
from apklab.diff import build_delta, deltas_for
from apklab.models import Snapshot

T1 = {"id": 1, "name": "T1"}
T2 = {"id": 2, "name": "T2"}
CAT_A = "2026-01-01/400/sha256:aaa"
CAT_B = "2026-06-01/432/sha256:bbb"
T_A = "2026-01-01T00:00:00+00:00"
T_B = "2026-02-01T00:00:00+00:00"


def snap(when, **kw):
    base = dict(handle="x", slug="x", app_name="X", version_name="1.0",
                observed_at=when, permissions=[], trackers=[])
    base.update(kw)
    return Snapshot(**base).to_dict()


# --- rule 1: a window, never a date -------------------------------------------

def test_a_delta_has_a_window_and_no_single_date():
    """Runs are manual and irregular: an exact day would be made up."""
    delta = build_delta(snap("2026-01-01T00:00:00+00:00"), snap("2026-02-01T00:00:00+00:00"))
    assert delta["window"] == {"from": "2026-01-01T00:00:00+00:00",
                               "to": "2026-02-01T00:00:00+00:00"}
    single_dates = [k for k, v in delta.items() if k.endswith("_at") and not isinstance(v, dict)]
    assert single_dates == []


# --- rule 2: trackers depend on the catalog -----------------------------------

def test_an_unknown_catalog_makes_the_tracker_delta_unusable():
    """Null means unknown, not identical."""
    delta = build_delta(snap("2026-01-01T00:00:00+00:00", trackers=[T1]),
                        snap("2026-02-01T00:00:00+00:00", trackers=[T1, T2]))
    assert delta["trackers"]["flags"] == ["catalog_unknown"]
    assert delta["trackers"]["exploitable"] is False


def test_a_changed_catalog_is_flagged_analyzer_shift():
    """When the catalog grows, a gained tracker may come from the catalog, not the app."""
    delta = build_delta(snap("2026-01-01T00:00:00+00:00", catalog_version=CAT_A, trackers=[T1]),
                        snap("2026-02-01T00:00:00+00:00", catalog_version=CAT_B,
                             trackers=[T1, T2]))
    assert delta["trackers"]["flags"] == ["analyzer_shift"]
    assert delta["trackers"]["exploitable"] is False


def test_the_same_catalog_makes_the_tracker_delta_usable():
    delta = build_delta(snap("2026-01-01T00:00:00+00:00", catalog_version=CAT_A, trackers=[T1]),
                        snap("2026-02-01T00:00:00+00:00", catalog_version=CAT_A,
                             trackers=[T1, T2]))
    assert delta["trackers"]["flags"] == []
    assert delta["trackers"]["exploitable"] is True
    assert delta["trackers"]["added"] == [T2]


# --- rule 3: permissions survive a source change ------------------------------

def test_permissions_stay_usable_across_a_source_change():
    """They are read from the manifest, not from a catalog."""
    delta = build_delta(snap("2026-01-01T00:00:00+00:00", source="exodus-git",
                             permissions=["A", "B"]),
                        snap("2026-02-01T00:00:00+00:00", source="apk-static",
                             analyzer="androguard", permissions=["A", "C"]))
    assert delta["permissions"]["exploitable"] is True
    assert delta["permissions"]["added"] == ["C"]
    assert delta["permissions"]["removed"] == ["B"]
    assert "source_changed" in delta["series_flags"]


# --- rule 4: sizes compare only within the same scope -------------------------

def test_size_is_given_between_two_static_analyses_of_the_same_scope():
    before = snap("2026-01-01T00:00:00+00:00", source="apk-static", analyzer="androguard",
                  size_scope="single-apk", total_bytes=100, dex_bytes=40)
    after = snap("2026-02-01T00:00:00+00:00", source="apk-static", analyzer="androguard",
                 size_scope="single-apk", total_bytes=160, dex_bytes=55)
    size = build_delta(before, after)["size"]
    assert size["size_scope"] == "single-apk"
    assert size["total_bytes_delta"] == 60
    assert size["dex_bytes_delta"] == 15


def test_the_size_block_itself_flags_a_version_going_backwards():
    """A consumer reading only this block would otherwise plot a size reduction where the
    source merely served an older version.
    """
    before = snap("2026-01-01T00:00:00+00:00", source="apk-static", analyzer="androguard",
                  version_name="23.6.0", size_scope="single-apk", total_bytes=160, native_abis=[])
    after = snap("2026-02-01T00:00:00+00:00", source="apk-static", analyzer="androguard",
                 version_name="23.4.0", size_scope="single-apk", total_bytes=100, native_abis=[])
    delta = build_delta(before, after)
    assert delta["size"]["total_bytes_delta"] == -60
    assert delta["size"]["exploitable"] is False
    assert delta["size"]["flags"] == ["version_regressed"]
    assert "version_regressed" in delta["series_flags"]


def test_size_is_usable_when_the_version_moves_forward():
    before = snap("2026-01-01T00:00:00+00:00", source="apk-static", analyzer="androguard",
                  version_name="23.4.0", size_scope="single-apk", total_bytes=100, native_abis=[])
    after = snap("2026-02-01T00:00:00+00:00", source="apk-static", analyzer="androguard",
                 version_name="23.6.0", size_scope="single-apk", total_bytes=160, native_abis=[])
    size = build_delta(before, after)["size"]
    assert size["exploitable"] is True and size["flags"] == []


def test_size_is_not_exploitable_when_the_source_serves_other_abis():
    """Grindr 2026-09-23: arm64+x86+x86_64 then armeabi-v7a alone, same merged-xapk, −87 MB."""
    before = snap(T_A, source="apk-static", analyzer="androguard", size_scope="merged-xapk",
                  native_abis=["arm64-v8a", "x86", "x86_64"], total_bytes=185)
    after = snap(T_B, source="apk-static", analyzer="androguard", size_scope="merged-xapk",
                 native_abis=["armeabi-v7a"], total_bytes=97)
    size = build_delta(before, after)["size"]
    assert size["total_bytes_delta"] == -88
    assert size["flags"] == ["abi_changed"]
    assert size["exploitable"] is False


def test_abi_order_is_not_a_change():
    before = snap(T_A, source="apk-static", analyzer="androguard", size_scope="merged-xapk",
                  native_abis=["x86", "arm64-v8a"], total_bytes=100)
    after = snap(T_B, source="apk-static", analyzer="androguard", size_scope="merged-xapk",
                 native_abis=["arm64-v8a", "x86"], total_bytes=110)
    assert build_delta(before, after)["size"]["exploitable"] is True


def test_unknown_abis_are_not_assumed_identical():
    before = snap(T_A, source="apk-static", analyzer="androguard", size_scope="merged-xapk",
                  native_abis=None, total_bytes=100)
    after = snap(T_B, source="apk-static", analyzer="androguard", size_scope="merged-xapk",
                 native_abis=["arm64-v8a"], total_bytes=110)
    assert build_delta(before, after)["size"]["flags"] == ["abi_unknown"]


def test_no_size_when_the_scope_changes():
    """An APKPure XAPK against a single Play APK: +40 % would be an artifact of the source."""
    before = snap("2026-01-01T00:00:00+00:00", source="apk-static", analyzer="androguard",
                  size_scope="single-apk", total_bytes=100)
    after = snap("2026-02-01T00:00:00+00:00", source="apk-static", analyzer="androguard",
                 size_scope="merged-xapk", total_bytes=140)
    assert build_delta(before, after)["size"] is None


def test_no_size_outside_static_analysis():
    """Neither Exodus nor git carries sizes."""
    before = snap("2026-01-01T00:00:00+00:00", source="exodus-git")
    after = snap("2026-02-01T00:00:00+00:00", source="apk-static", analyzer="androguard",
                 size_scope="single-apk", total_bytes=100)
    assert build_delta(before, after)["size"] is None


# --- series defects -----------------------------------------------------------

def test_a_version_going_backwards_is_flagged():
    delta = build_delta(snap("2026-01-01T00:00:00+00:00", version_name="2.0"),
                        snap("2026-02-01T00:00:00+00:00", version_name="1.9"))
    assert "version_regressed" in delta["series_flags"]


def test_a_broken_chain_is_flagged():
    cur = snap("2026-02-01T00:00:00+00:00", previous_observed_at="2025-01-01T00:00:00+00:00")
    delta = build_delta(snap("2026-01-01T00:00:00+00:00"), cur)
    assert "chain_broken" in delta["series_flags"]


def test_a_healthy_series_has_no_flag():
    cur = snap("2026-02-01T00:00:00+00:00", version_name="1.1",
               previous_observed_at="2026-01-01T00:00:00+00:00")
    assert build_delta(snap("2026-01-01T00:00:00+00:00"), cur)["series_flags"] == []


def test_has_change_is_false_when_only_the_version_moves():
    cur = snap("2026-02-01T00:00:00+00:00", version_name="1.1",
               previous_observed_at="2026-01-01T00:00:00+00:00")
    assert build_delta(snap("2026-01-01T00:00:00+00:00"), cur)["has_change"] is False


# --- whole series -------------------------------------------------------------

def test_deltas_for_pairs_consecutive_snapshots_in_order(tmp_path):
    root = tmp_path / "snapshots"
    store.ingest(root, [Snapshot(handle="x", slug="x", app_name="X", version_name=v,
                                 observed_at=w, permissions=p)
                        for v, w, p in [("1.0", "2026-01-01T00:00:00+00:00", ["A"]),
                                        ("1.1", "2026-02-01T00:00:00+00:00", ["A", "B"]),
                                        ("1.2", "2026-03-01T00:00:00+00:00", ["A", "B", "C"])]],
                 write=True)

    deltas = deltas_for(root, "x")

    assert [(d["from_version"], d["to_version"]) for d in deltas] == [("1.0", "1.1"),
                                                                      ("1.1", "1.2")]
    assert all(d["permissions"]["added"] for d in deltas)
    assert all(d["series_flags"] == [] for d in deltas)


def test_a_single_snapshot_gives_no_delta(tmp_path):
    root = tmp_path / "snapshots"
    store.ingest(root, [Snapshot(handle="x", slug="x", app_name="X", version_name="1.0",
                                 observed_at="2026-01-01T00:00:00+00:00")], write=True)
    assert deltas_for(root, "x") == []


def test_a_change_of_binary_supplier_is_flagged():
    """`source_changed` wouldn't see it: `source` is `apk-static` on both sides."""
    a = snap(T_A, source="apk-static", acquisition="apkpure")
    b = snap(T_B, source="apk-static", acquisition="google-play")
    assert "acquisition_changed" in build_delta(a, b)["series_flags"]


def test_the_same_supplier_raises_no_flag():
    a = snap(T_A, source="apk-static", acquisition="apkpure")
    b = snap(T_B, source="apk-static", acquisition="apkpure")
    assert build_delta(a, b)["series_flags"] == []


def test_backfill_then_collection_does_not_stack_both_flags():
    """`exodus-git` snapshots carry no `acquisition`; without the `elif` every move to a
    downloaded binary would raise a second flag saying nothing new."""
    a = snap(T_A, source="exodus-git", acquisition=None)
    b = snap(T_B, source="apk-static", acquisition="apkpure")
    assert build_delta(a, b)["series_flags"] == ["source_changed"]


# --- reference phone ---------------------------------------------------------

def static(when, densities=None, **kw):
    """An apk-static snapshot; `densities` builds its size_parts, `None` means old."""
    if densities is not None:
        kw["size_parts"] = [{"name": "base.apk", "kind": "base", "qualifier": None,
                             "bytes": 1000}] + [
            {"name": f"config.{d}.apk", "kind": "density", "qualifier": d, "bytes": 10}
            for d in densities]
    kw.setdefault("native_abis", ["arm64-v8a"])
    return snap(when, source="apk-static", analyzer="androguard",
                size_scope="merged-xapk", **kw)


def test_reference_stays_exploitable_across_an_abi_change():
    """The whole point: 144 deltas died on `abi_changed`, this one survives it."""
    size = build_delta(
        static(T_A, ["xxhdpi"], native_abis=["arm64-v8a", "x86"], reference_bytes=1000),
        static(T_B, ["xxhdpi"], native_abis=["arm64-v8a"], reference_bytes=1100))["size"]
    assert "abi_changed" in size["flags"]
    assert size["exploitable"] is False
    assert size["reference"] == {"reference_bytes_delta": 100, "flags": [],
                                 "exploitable": True}


def test_changed_densities_make_the_global_size_unexploitable():
    size = build_delta(static(T_A, ["xxhdpi"], reference_bytes=1000),
                       static(T_B, ["xxhdpi", "hdpi"], reference_bytes=1000))["size"]
    assert "density_changed" in size["flags"]
    assert size["exploitable"] is False
    assert size["reference"]["exploitable"] is True


def test_one_old_side_marks_density_unknown_and_reference_missing():
    size = build_delta(static(T_A), static(T_B, ["xxhdpi"], reference_bytes=1000))["size"]
    assert "density_unknown" in size["flags"]
    assert size["reference"] == {"reference_bytes_delta": None,
                                 "flags": ["reference_missing"], "exploitable": False}


def test_a_null_reference_on_a_new_side_is_missing_too():
    size = build_delta(static(T_A, ["xxhdpi"], reference_bytes=1000),
                       static(T_B, ["hdpi"], reference_bytes=None))["size"]
    assert size["reference"]["flags"] == ["reference_missing"]


def test_a_reference_measured_on_two_different_densities_is_unexploitable():
    size = build_delta(static(T_A, ["xxhdpi"], reference_bytes=1000),
                       static(T_B, ["hdpi"], reference_bytes=990))["size"]
    assert size["reference"]["flags"] == ["reference_density_changed"]
    assert size["reference"]["exploitable"] is False


def test_the_same_substituted_density_on_both_sides_compares():
    size = build_delta(static(T_A, ["hdpi"], reference_bytes=1000),
                       static(T_B, ["hdpi"], reference_bytes=1100))["size"]
    assert size["reference"] == {"reference_bytes_delta": 100, "flags": [],
                                 "exploitable": True}


def test_an_extra_density_beside_xxhdpi_does_not_touch_the_reference():
    size = build_delta(static(T_A, ["xxhdpi"], reference_bytes=1000),
                       static(T_B, ["xxhdpi", "hdpi"], reference_bytes=1000))["size"]
    assert size["reference"]["flags"] == []


def test_two_old_sides_carry_no_reference():
    size = build_delta(static(T_A), static(T_B))["size"]
    assert "reference" not in size
    assert not {"density_changed", "density_unknown"} & set(size["flags"])


def test_a_reference_going_back_in_version_is_not_a_gain():
    size = build_delta(
        static(T_A, ["xxhdpi"], version_name="2.0", reference_bytes=1100),
        static(T_B, ["xxhdpi"], version_name="1.0", reference_bytes=1000))["size"]
    assert size["reference"]["flags"] == ["version_regressed"]
    assert size["reference"]["exploitable"] is False


def test_reference_needs_the_same_size_scope():
    prev = static(T_A, ["xxhdpi"], reference_bytes=1000)
    cur = {**static(T_B, ["xxhdpi"], reference_bytes=900), "size_scope": "single-apk"}
    assert build_delta(prev, cur)["size"] is None
