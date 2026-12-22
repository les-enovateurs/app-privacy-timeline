"""Human-readable view: what a delta must let the reader see."""

from apklab import render


def snap(when, version="1.0", perms=("android.permission.A",), trackers=(1,),
         source="exodus-git", flags=()):
    return {"handle": "com.example.app", "slug": "example", "app_name": "Example",
            "observed_at": when, "version_name": version, "source": source,
            "permissions": list(perms),
            "trackers": [{"id": i, "name": f"T{i}"} for i in trackers],
            "quality_flags": list(flags)}


def delta(added=(), removed=(), trk_added=(), trk_removed=(), flags=("catalog_unknown",),
          series_flags=(), size=None):
    return {"window": {"from": "2026-01-01T00:00:00+00:00", "to": "2026-02-01T00:00:00+00:00"},
            "permissions": {"added": list(added), "removed": list(removed),
                            "exploitable": True},
            "trackers": {"added": [{"id": i, "name": f"T{i}"} for i in trk_added],
                         "removed": [{"id": i, "name": f"T{i}"} for i in trk_removed],
                         "flags": list(flags), "exploitable": not flags},
            "size": size, "series_flags": list(series_flags)}


def test_a_point_shows_counts_and_flags():
    line = render.point(snap("2026-01-01T00:00:00+00:00", flags=["empty_trackers"]))
    assert "2026-01-01" in line
    assert "1 perms" in line and "1 trackers" in line
    assert "[empty_trackers]" in line


def test_a_delta_shows_its_window_never_a_single_date():
    lines = render.delta(delta(added=["android.permission.RECORD_AUDIO"]))
    assert lines[0] == "  │ window 2026-01-01 → 2026-02-01"


def test_permissions_are_shown_without_their_prefix():
    lines = render.delta(delta(added=["android.permission.RECORD_AUDIO"]))
    assert "+1 RECORD_AUDIO" in lines[1]
    assert "android.permission" not in lines[1]


def test_a_long_list_is_truncated():
    perms = [f"android.permission.P{n}" for n in range(10)]
    lines = render.delta(delta(added=perms))
    assert "… +6" in lines[1]


def test_an_unusable_tracker_delta_is_shown_with_its_reason():
    """Hiding it would suggest that nothing happened."""
    lines = render.delta(delta(trk_added=[7]))
    assert "+1 T7" in lines[-1]
    assert "unusable" in lines[-1]
    assert "catalog unknown" in lines[-1]


def test_a_usable_tracker_delta_has_no_reason():
    lines = render.delta(delta(trk_added=[7], flags=[]))
    assert "unusable" not in lines[-1]


def test_a_version_only_change_is_stated():
    assert "version only" in render.delta(delta())[-1]


def test_timeline_puts_each_delta_between_its_snapshots():
    series = [snap("2026-01-01T00:00:00+00:00"), snap("2026-02-01T00:00:00+00:00", "1.1")]
    lines = render.timeline(series, [delta(added=["android.permission.B"])])
    assert lines[0].startswith("  ● 2026-01-01")
    assert lines[-1].startswith("  ● 2026-02-01")
    assert any("window" in line for line in lines[1:-1])


def test_an_empty_series_says_so():
    assert render.timeline([], []) == ["  (no snapshot)"]


def test_overview_shows_apps_without_snapshot():
    """Gaps are what one looks for here."""
    lines = render.overview([("disneyplus", [], []),
                             ("example", [snap("2026-01-01T00:00:00+00:00")], [])])
    assert lines[1].startswith("disneyplus")
    assert "—" in lines[1]
    assert lines[2].startswith("example")


def test_overview_counts_usable_deltas():
    series = [snap("2026-01-01T00:00:00+00:00"), snap("2026-02-01T00:00:00+00:00")]
    lines = render.overview([("example", series, [delta(trk_added=[1]), delta(flags=[])])])
    assert "(1/2 usable tracker deltas)" in lines[1]


def size_block(reference=None, flags=("abi_changed",)):
    block = {"size_scope": "merged-xapk", "flags": list(flags),
             "exploitable": not flags, "total_bytes_delta": -87}
    if reference is not None:
        block["reference"] = reference
    return block


def test_reference_size_is_shown_with_its_own_verdict():
    lines = render.delta(delta(flags=[], size=size_block(
        {"reference_bytes_delta": 12, "flags": [], "exploitable": True})))
    size_line, ref = lines[-2], lines[-1]
    assert "different ABIs" in size_line
    assert "ref. size arm64/xxhdpi" in ref and "+12 bytes" in ref
    assert "unusable" not in ref


def test_a_missing_reference_is_shown_barred():
    lines = render.delta(delta(flags=[], size=size_block(
        {"reference_bytes_delta": None, "flags": ["reference_missing"],
         "exploitable": False})))
    assert "—" in lines[-1]
    assert "reference missing on at least one side" in lines[-1]


def test_an_old_size_block_renders_without_a_reference_line():
    lines = render.delta(delta(flags=[], size=size_block()))
    assert not any("ref. size" in line for line in lines)


def test_density_flags_have_readable_labels():
    lines = render.delta(delta(flags=[], size=size_block(flags=["density_changed"])))
    assert "different densities" in lines[-1]
