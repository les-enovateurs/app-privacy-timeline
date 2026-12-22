"""The ingestion rules, out-of-order insertion and relinking."""

import pytest

from apklab import store
from apklab.models import Snapshot


def snap(when, perms=("A",), version="1.0", source="exodus-git", quality_flags=()):
    return Snapshot(handle="x", slug="x", app_name="X", version_name=version,
                    observed_at=when, permissions=list(perms), source=source,
                    quality_flags=list(quality_flags))


@pytest.fixture
def root(tmp_path):
    return tmp_path / "snapshots"


def test_an_empty_series_accepts_its_first_snapshot(root):
    assert store.read(root, "x") == []
    stats = store.ingest(root, [snap("2026-01-01T00:00:00+00:00")], write=True)
    assert stats["appended"] == 1
    assert len(store.read(root, "x")) == 1


def test_a_dry_run_writes_nothing(root):
    store.ingest(root, [snap("2026-01-01T00:00:00+00:00")], write=False)
    assert not root.exists()


def test_an_exact_replay_is_ignored(root):
    """`backfill-git --all --write` can be run again without duplicating the series."""
    series = [snap("2026-01-01T00:00:00+00:00"), snap("2026-02-01T00:00:00+00:00", ["A", "B"])]
    store.ingest(root, series, write=True)
    stats = store.ingest(root, series, write=True)
    assert stats == {"appended": 0, "replayed": 2, "unchanged": 0, "refused": 0,
                     "handles": 0}
    assert len(store.read(root, "x")) == 2


def test_an_unchanged_fingerprint_is_ignored(root):
    store.ingest(root, [snap("2026-01-01T00:00:00+00:00")], write=True)
    stats = store.ingest(root, [snap("2026-02-01T00:00:00+00:00")], write=True)
    assert stats["unchanged"] == 1
    assert len(store.read(root, "x")) == 1


def test_a_permission_removed_then_restored_keeps_three_points(root):
    store.ingest(root, [snap("2026-01-01T00:00:00+00:00", ["A", "B"]),
                        snap("2026-02-01T00:00:00+00:00", ["A"]),
                        snap("2026-03-01T00:00:00+00:00", ["A", "B"])], write=True)
    rows = store.read(root, "x")
    assert [len(r["permissions"]) for r in rows] == [2, 1, 2]


def test_a_permission_restored_in_a_later_run_is_kept(root):
    """The third run writes a fingerprint already stored higher up in the file."""
    store.ingest(root, [snap("2026-01-01T00:00:00+00:00", ["A", "B"])], write=True)
    store.ingest(root, [snap("2026-02-01T00:00:00+00:00", ["A"])], write=True)
    stats = store.ingest(root, [snap("2026-03-01T00:00:00+00:00", ["A", "B"])], write=True)

    assert stats["appended"] == 1
    rows = store.read(root, "x")
    assert [len(r["permissions"]) for r in rows] == [2, 1, 2]
    assert rows[0]["fingerprint"] == rows[2]["fingerprint"]


def test_snapshots_are_linked_on_write(root):
    store.ingest(root, [snap("2026-01-01T00:00:00+00:00", ["A"]),
                        snap("2026-02-01T00:00:00+00:00", ["A", "B"])], write=True)
    rows = store.read(root, "x")
    assert rows[0]["previous_observed_at"] is None
    assert rows[1]["previous_observed_at"] == rows[0]["observed_at"]


def test_linking_skips_discarded_snapshots(root):
    """The middle one of three is unchanged: the third links to the first."""
    store.ingest(root, [snap("2026-01-01T00:00:00+00:00", ["A"]),
                        snap("2026-02-01T00:00:00+00:00", ["A"]),
                        snap("2026-03-01T00:00:00+00:00", ["A", "B"])], write=True)
    rows = store.read(root, "x")
    assert len(rows) == 2
    assert rows[1]["previous_observed_at"] == "2026-01-01T00:00:00+00:00"


def test_each_handle_has_its_own_file(root):
    other = Snapshot(handle="y", slug="y", app_name="Y", version_name="1.0",
                     observed_at="2026-01-01T00:00:00+00:00")
    store.ingest(root, [snap("2026-01-01T00:00:00+00:00"), other], write=True)
    assert store.path_for(root, "x").exists()
    assert store.path_for(root, "y").exists()


def test_the_same_fingerprint_from_another_source_is_a_separate_point(root):
    """Sources are not equally trusted, so one must not hide the other."""
    store.ingest(root, [snap("2026-01-01T00:00:00+00:00", source="exodus-git")], write=True)
    stats = store.ingest(root, [snap("2026-02-01T00:00:00+00:00", source="apk-static")],
                         write=True)
    assert stats["appended"] == 1


# ------------------------------------------------------- out-of-order insertion

def test_an_older_snapshot_goes_to_its_place_in_time(root):
    store.ingest(root, [snap("2026-02-01T00:00:00+00:00", ["A", "B"])], write=True)
    stats = store.ingest(root, [snap("2019-01-01T00:00:00+00:00", ["A"])], write=True)

    assert stats["appended"] == 1
    rows = store.read(root, "x")
    assert [r["observed_at"] for r in rows] == ["2019-01-01T00:00:00+00:00",
                                                "2026-02-01T00:00:00+00:00"]


def test_an_insertion_relinks_its_successor(root):
    store.ingest(root, [snap("2026-02-01T00:00:00+00:00", ["A", "B"])], write=True)
    store.ingest(root, [snap("2019-01-01T00:00:00+00:00", ["A"])], write=True)

    rows = store.read(root, "x")
    assert rows[0]["previous_observed_at"] is None
    assert rows[1]["previous_observed_at"] == "2019-01-01T00:00:00+00:00"


def test_an_insertion_never_deletes_a_stored_line(root):
    """The stored line becomes redundant, but published deltas rely on it."""
    store.ingest(root, [snap("2026-02-01T00:00:00+00:00", ["A"], source="exodus-git")],
                 write=True)
    store.ingest(root, [snap("2019-01-01T00:00:00+00:00", ["A"], source="exodus-git")],
                 write=True)
    assert len(store.read(root, "x")) == 2


def test_unchanged_is_judged_against_the_previous_point_in_time(root):
    store.ingest(root, [snap("2019-01-01T00:00:00+00:00", ["A"]),
                        snap("2026-01-01T00:00:00+00:00", ["A", "B"])], write=True)
    stats = store.ingest(root, [snap("2020-01-01T00:00:00+00:00", ["A"])], write=True)

    assert stats["unchanged"] == 1
    assert len(store.read(root, "x")) == 2


def test_sorting_is_by_time_and_not_alphabetical(root):
    """2026-03-01T01:00+02:00 is 23:00 UTC, so it comes before 2026-02-28T23:30+00:00."""
    store.ingest(root, [snap("2026-03-01T01:00:00+02:00", ["A"], source="exodus-git")],
                 write=True)
    store.ingest(root, [snap("2026-02-28T23:30:00+00:00", ["A", "B"], source="exodus-web")],
                 write=True)

    rows = store.read(root, "x")
    assert [r["source"] for r in rows] == ["exodus-git", "exodus-web"]


def test_an_unordered_batch_is_sorted_before_ingestion(root):
    """Exodus reports arrive in id order, not in scan date order."""
    stats = store.ingest(root, [snap("2026-03-01T00:00:00+00:00", ["A", "B"]),
                                snap("2026-01-01T00:00:00+00:00", ["A"])], write=True)
    assert stats["appended"] == 2
    rows = store.read(root, "x")
    assert [r["observed_at"] for r in rows] == ["2026-01-01T00:00:00+00:00",
                                                "2026-03-01T00:00:00+00:00"]


def test_a_snapshot_without_tracker_analysis_stays_out_of_the_series(root):
    """Its empty list means "not searched" and would read as trackers removed."""
    refused = snap("2026-02-01T00:00:00+00:00", version="2.0",
                  quality_flags=["trackers_not_analyzed"])
    stats = store.ingest(root, [snap("2026-01-01T00:00:00+00:00"), refused], write=True)

    assert stats["refused"] == 1 and stats["appended"] == 1
    assert [row["version_name"] for row in store.read(root, "x")] == ["1.0"]
