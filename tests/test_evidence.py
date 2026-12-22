"""Evidence: recognising a host without mistaking a package name for one, and aggregating.

A Java package name is a domain written backwards, so naive recognition would return as
many "domains" as there are classes.
"""

import json

from apklab import evidence


def test_a_url_gives_its_host():
    assert evidence.hosts(["https://api.adjust.com/session?x=1"]) == ["api.adjust.com"]


def test_a_package_name_is_not_a_domain():
    """`com.google.android.gms` ends in `gms`, which is not a TLD."""
    assert evidence.hosts(["com.google.android.gms", "androidx.core.app"]) == []


def test_a_bare_host_is_recognised_by_its_tld():
    assert evidence.hosts(["graph.facebook.com", "acme.fr"]) == ["acme.fr",
                                                                 "graph.facebook.com"]


def test_a_template_keeps_its_host():
    """SDKs often write their endpoint as `%s.example.com`."""
    assert evidence.hosts(["%s.crashlytics.com", "{region}.api.acme.io"]) == [
        "api.acme.io", "crashlytics.com"]


def test_neither_a_path_nor_a_sentence_is_a_host():
    assert evidence.hosts(["res/layout/main.xml", "a sentence with dots.",
                           "", "a." * 200]) == []


def test_packages_are_aggregated_at_three_labels():
    found = evidence.packages(["com.foo.bar.A", "com.foo.bar.baz.B", "com.foo.qux.C"])
    assert [(p["package"], p["classes"]) for p in found] == [
        ("com.foo.bar", 2), ("com.foo.qux", 1)]


def test_a_short_class_name_is_counted_under_what_it_has():
    """An obfuscated dex is where an unknown SDK is most likely."""
    found = evidence.packages(["a.b.C", "D"])
    assert [p["package"] for p in found] == ["D", "a.b"]


def test_an_umbrella_package_is_split_one_label_deeper():
    """Otherwise `com.google.android` would be a single huge candidate."""
    classes = ([f"com.vendor.umbrella.gms.C{n}" for n in range(evidence.SPLIT_ABOVE)]
               + [f"com.vendor.umbrella.ads.C{n}" for n in range(10)])
    found = evidence.packages(classes)
    assert [p["package"] for p in found] == ["com.vendor.umbrella.ads",
                                             "com.vendor.umbrella.gms"]


def test_an_umbrella_package_below_the_threshold_is_not_split():
    classes = [f"com.vendor.umbrella.gms.C{n}" for n in range(evidence.SPLIT_ABOVE)]
    assert [p["package"] for p in evidence.packages(classes)] == ["com.vendor.umbrella"]


def test_splitting_stops_at_the_maximum_depth():
    """Without a limit, an obfuscated dex would shatter into one-class packages."""
    classes = [f"com.a.b.c.d.e.f.g.C{n}" for n in range(evidence.SPLIT_ABOVE + 1)]
    found = evidence.packages(classes)
    assert [p["package"] for p in found] == [".".join(["com", "a", "b", "c", "d", "e"])]


def test_the_sample_is_bounded():
    found = evidence.packages([f"com.foo.bar.C{n}" for n in range(20)])
    assert found[0]["classes"] == 20 and len(found[0]["sample"]) == evidence.SAMPLE


def test_a_version_with_a_slash_stays_in_its_directory(tmp_path):
    path = evidence.path_for(tmp_path, "com.foo", "1.0/../../etc")
    assert path.parent == tmp_path / "com.foo" and path.name == "1.0_.._.._etc.json"


def test_load_all_keeps_only_the_latest_version(tmp_path):
    """Two versions of one app would count its prevalence twice."""
    for version, at in (("1.0", "2026-01-01T00:00:00+00:00"),
                        ("2.0", "2026-02-01T00:00:00+00:00")):
        evidence.write(tmp_path, evidence.build(
            handle="com.foo", version_name=version, apk_sha256="ab", observed_at=at,
            analyzer_version="androguard 4", class_names=["com.foo.a.B"], domains=[]))
    docs = evidence.load_all(tmp_path)
    assert [d["version_name"] for d in docs] == ["2.0"]


def test_the_document_can_be_read_back(tmp_path):
    doc = evidence.build(handle="com.foo", version_name="1.0", apk_sha256="ab",
                         observed_at="2026-01-01T00:00:00+00:00",
                         analyzer_version="androguard 4",
                         class_names=["com.acme.sdk.Tracker"],
                         domains=["API.Acme.com ", ""])
    path = evidence.write(tmp_path, doc)
    assert json.loads(path.read_text("utf-8")) == doc
    assert doc["domains"] == ["api.acme.com"]


# ------------------------------------------------- which version is authoritative

def _write_evidence(root, handle, version, observed_at, domain):
    """Minimal evidence on disk, to exercise only the choice of version."""
    doc = evidence.build(handle=handle, version_name=version, apk_sha256="0" * 64,
                         observed_at=observed_at, analyzer_version="test",
                         class_names=[], domains=[domain], credentials=[])
    evidence.write(root, doc)


def test_the_latest_version_wins_not_the_latest_download(tmp_path):
    """A backfilled old version carries today's `observed_at`; sorting on it would present
    a years-old binary as the app's current state."""
    _write_evidence(tmp_path, "com.app.x", "5.12.0", "2026-01-01T00:00:00+00:00",
                    "current.example")
    _write_evidence(tmp_path, "com.app.x", "4.44.1", "2026-09-11T00:00:00+00:00",
                    "outdated.example")
    docs = evidence.load_all(tmp_path)
    assert len(docs) == 1
    assert docs[0]["version_name"] == "5.12.0"
    assert docs[0]["domains"] == ["current.example"]


def test_versions_sort_naturally_not_alphabetically(tmp_path):
    """`5.12.0` comes after `5.9.0` in time, but before it as a string."""
    _write_evidence(tmp_path, "com.app.x", "5.9.0", "2026-01-01T00:00:00+00:00", "old.example")
    _write_evidence(tmp_path, "com.app.x", "5.12.0", "2026-02-01T00:00:00+00:00", "new.example")
    assert evidence.load_all(tmp_path)[0]["version_name"] == "5.12.0"


def test_the_date_breaks_a_tie_between_equal_versions(tmp_path):
    """Two analyses of one version: keep the later one."""
    _write_evidence(tmp_path, "com.app.x", "5.12.0", "2026-01-01T00:00:00+00:00", "first.example")
    _write_evidence(tmp_path, "com.app.x", "5.12.0", "2026-02-01T00:00:00+00:00", "second.example")
    assert evidence.load_all(tmp_path)[0]["domains"] == ["second.example"]


def test_one_app_per_handle_whatever_its_versions(tmp_path):
    """`candidates` relies on this: prevalence counts apps."""
    _write_evidence(tmp_path, "com.app.x", "1.0", "2026-01-01T00:00:00+00:00", "a.example")
    _write_evidence(tmp_path, "com.app.x", "2.0", "2026-02-01T00:00:00+00:00", "b.example")
    _write_evidence(tmp_path, "com.app.y", "1.0", "2026-01-01T00:00:00+00:00", "c.example")
    assert sorted(d["handle"] for d in evidence.load_all(tmp_path)) == ["com.app.x", "com.app.y"]
