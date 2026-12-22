"""The fingerprint alone decides whether a snapshot is written, so it must be stable."""

import pytest

from apklab.models import Snapshot, fingerprint


def test_fingerprint_ignores_serialization_order():
    """The source guarantees no order."""
    assert (fingerprint("1.0", ["B", "A"], [{"id": 2}, {"id": 1}])
            == fingerprint("1.0", ["A", "B"], [{"id": 1}, {"id": 2}]))


def test_fingerprint_depends_on_the_version():
    """Otherwise a new version with the same permissions would be lost, leaving gaps in the
    size series.
    """
    assert (fingerprint("1.0", ["A"], []) != fingerprint("1.1", ["A"], []))


def test_fingerprint_depends_on_permissions_and_trackers():
    assert fingerprint("1.0", ["A"], []) != fingerprint("1.0", ["A", "B"], [])
    assert fingerprint("1.0", ["A"], []) != fingerprint("1.0", ["A"], [{"id": 1}])


def test_fingerprint_fields_do_not_collide_when_joined():
    """Fields are joined with a non-printable byte."""
    assert (fingerprint("1.0A", [], []) != fingerprint("1.0", ["A"], []))


def test_snapshot_round_trip():
    snap = Snapshot(handle="h", slug="s", app_name="S", version_name="1.0",
                    observed_at="2026-01-01T00:00:00+00:00")
    assert Snapshot.from_dict(snap.to_dict()) == snap


def test_an_unknown_source_is_refused():
    with pytest.raises(ValueError):
        Snapshot(handle="h", slug="s", app_name="S", version_name="1.0", source="homemade")


def test_an_old_snapshot_loads_without_reference_fields():
    doc = Snapshot(handle="x", slug="x", app_name="X", version_name="1.0",
                   observed_at="2026-01-01T00:00:00+00:00").to_dict()
    for key in ("size_parts", "native_bytes_by_abi", "reference_bytes"):
        doc.pop(key)
    old = Snapshot.from_dict(doc)
    assert (old.size_parts, old.native_bytes_by_abi, old.reference_bytes) == (None, None, None)
