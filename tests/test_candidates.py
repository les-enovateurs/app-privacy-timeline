"""Candidates: three subtractions, one correlation, and a human verdict no run rewrites."""

from apklab import candidates
from apklab.signatures import Tracker

CATALOG = [Tracker(1, "Google Ads", r"com\.google\.android\.gms\.ads"),
             Tracker(2, "Adjust", r"com\.adjust\.sdk"),
             Tracker(3, "Broken", r"[unclosed")]


def find_all(docs, trackers=None, allowlist=(), **kw):
    """`find` with the noise floor off: test cases hold only a few classes."""
    return candidates.find(docs, CATALOG if trackers is None else trackers,
                           allowlist, min_classes=kw.pop("min_classes", 1), **kw)


def evidence_doc(handle, packages, domains=(), version="1.0", at="2026-01-01T00:00:00+00:00"):
    return {"handle": handle, "version_name": version, "observed_at": at,
            "domains": list(domains),
            "packages": [{"package": p, "classes": n, "sample": [f"{p}.C{n}"]}
                         for p, n in packages]}


def test_a_catalogued_tracker_is_not_a_candidate():
    found = find_all([evidence_doc("com.app.x", [("com.adjust.sdk", 40)])],
                     CATALOG, [])
    assert found == []


def test_a_signature_naming_a_class_covers_its_package():
    """AdMob's signature is `…ads.AdView`, a text no package prefix contains."""
    found = find_all(
        [evidence_doc("com.app.x", [("com.google.android.gms.ads.internal", 358)])],
        [Tracker(312, "Google AdMob", r"com\.google\.android\.gms\.ads\.AdView")], [])
    assert found == []


def test_dropping_the_last_label_never_climbs_above_the_package():
    """If `com.google.ads.` gave `com.google`, every Google candidate would vanish."""
    assert candidates.signature_packages(r"com\.google\.ads\.") == ["com.google.ads"]
    found = find_all([evidence_doc("com.app.x", [("com.google.maps.tiles", 162)])],
                     [Tracker(312, "Google AdMob", r"com\.google\.ads\.")], [])
    assert [c["package"] for c in found] == ["com.google.maps.tiles"]


def test_a_prefix_too_high_is_removed_when_its_sample_is_complete():
    """No signature can cover `com.google.android`, but one can cover its classes."""
    doc = {"handle": "com.app.x", "version_name": "1.0", "domains": [],
           "packages": [{"package": "com.google.android", "classes": 1,
                         "sample": ["com.google.android.gms.ads.internal.Overlay"]}]}
    assert find_all([doc], CATALOG, []) == []


def test_a_prefix_too_high_stays_a_candidate_when_its_sample_is_partial():
    """Beyond the sample, an unknown tracker may live under the same prefix."""
    doc = {"handle": "com.app.x", "version_name": "1.0", "domains": [],
           "packages": [{"package": "com.google.android", "classes": 900,
                         "sample": ["com.google.android.gms.ads.internal.Overlay"]}]}
    assert [c["package"] for c in find_all([doc], CATALOG, [])] == [
        "com.google.android"]


def test_a_broken_signature_does_not_fail_the_run():
    """The catalogue is third-party data; `analyze` already reported this entry."""
    found = find_all([evidence_doc("com.app.x", [("com.unknown.sdk", 3)])],
                     CATALOG, [])
    assert [c["package"] for c in found] == ["com.unknown.sdk"]


def test_a_benign_library_is_subtracted():
    found = find_all([evidence_doc("com.app.x", [("androidx.core.app", 90),
                                                 ("com.unknown.sdk", 3)])],
                     CATALOG, ["androidx"])
    assert [c["package"] for c in found] == ["com.unknown.sdk"]


def test_the_allowlist_compares_labels_not_strings():
    """`androidx` must not cover `com.androidxyz.tracker`."""
    found = find_all([evidence_doc("com.app.x", [("com.androidxyz.tracker", 5)])],
                     CATALOG, ["androidx", "com.androidx"])
    assert [c["package"] for c in found] == ["com.androidxyz.tracker"]


def test_the_apps_own_package_is_not_a_third_party():
    found = find_all([evidence_doc("com.carrefour.fid.android",
                                   [("com.carrefour.market", 200),
                                    ("com.unknown.sdk", 3)])], CATALOG, [])
    assert [c["package"] for c in found] == ["com.unknown.sdk"]


def test_prevalence_sorts_and_aggregates():
    docs = [evidence_doc("com.app.x", [("com.unknown.sdk", 3), ("com.rare.lib", 50)]),
            evidence_doc("com.app.y", [("com.unknown.sdk", 4)])]
    found = find_all(docs, CATALOG, [])
    assert [(c["package"], c["app_count"], c["class_count"]) for c in found] == [
        ("com.unknown.sdk", 2, 7), ("com.rare.lib", 1, 50)]
    assert [a["handle"] for a in found[0]["apps"]] == ["com.app.x", "com.app.y"]


def test_min_apps_filters_after_aggregation():
    docs = [evidence_doc("com.app.x", [("com.unknown.sdk", 3), ("com.rare.lib", 50)]),
            evidence_doc("com.app.y", [("com.unknown.sdk", 4)])]
    found = find_all(docs, CATALOG, [], min_apps=2)
    assert [c["package"] for c in found] == ["com.unknown.sdk"]


def test_endpoints_come_from_the_reversed_package_name():
    doc = evidence_doc("com.app.x", [("com.unknown.sdk", 3)],
                       domains=["api.unknown.com", "unknown.com", "cdn.other.com"])
    found = find_all([doc], CATALOG, [])
    assert found[0]["endpoints"] == ["api.unknown.com", "unknown.com"]


def test_a_package_without_a_leading_tld_falls_back_to_its_brand():
    doc = evidence_doc("com.app.x", [("okhttp3.internal.tls", 3)], domains=["a.okhttp3.com"])
    found = find_all([doc], CATALOG, [])
    assert found[0]["endpoints"] == ["a.okhttp3.com"]


def test_a_host_that_is_not_an_endpoint_correlates_with_nothing():
    """A vendor's documentation site is never contacted, so it is no evidence."""
    doc = evidence_doc("com.app.x", [("com.unknown.sdk", 3)],
                       domains=["developers.unknown.com", "api.unknown.com"])
    found = find_all([doc], CATALOG, [],
                     host_classes={"developers.unknown.com": "doc"})
    assert found[0]["endpoints"] == ["api.unknown.com"]


def test_an_endpoint_under_a_weak_tld_must_be_declared():
    """`user.id` only looks like a domain, `adj.st` is one: only the table can tell."""
    doc = evidence_doc("com.app.x", [("io.brand.sdk", 3)], domains=["brand.io"])
    assert find_all([doc], CATALOG, [])[0]["endpoints"] == []
    found = find_all([doc], CATALOG, [], host_classes={"brand.io": "endpoint"})
    assert found[0]["endpoints"] == ["brand.io"]


def test_a_catalogued_sibling_is_shown_to_the_reviewer():
    """No signature covers `…gms.auth`; knowing its sibling is AdMob settles it."""
    doc = evidence_doc("com.app.x", [("com.vendor.sdk.core", 3)])
    trackers = [Tracker(9, "Vendor Ads", r"com\.vendor\.sdk\.ads")]
    found = find_all([doc], trackers, [])
    assert found[0]["catalogued_siblings"] == ["Vendor Ads"]


def test_a_distant_relative_is_not_shown():
    """Looking above the parent would tie every Google candidate to AdMob."""
    doc = evidence_doc("com.app.x", [("com.vendor.other.thing", 3)])
    trackers = [Tracker(9, "Vendor Ads", r"com\.vendor\.sdk\.ads")]
    assert find_all([doc], trackers, [])[0]["catalogued_siblings"] == []


def test_a_parent_that_is_only_a_tld_has_no_siblings():
    """`com` is nobody's neighbourhood: most of the catalogue lives under it."""
    trackers = [Tracker(9, "Vendor Ads", r"com\.vendor\.sdk\.ads"),
                Tracker(10, "Other", r"org\.other\.tracker"),
                Tracker(11, "Brand", r"brand\.spy\.Probe")]
    assert candidates.catalogued_siblings("com.modulern", trackers) == []
    assert candidates.catalogued_siblings("org.webrtc", trackers) == []
    # A single-label parent that is not a TLD is a brand, so it does count.
    assert candidates.catalogued_siblings("brand.internal", trackers) == ["Brand"]


def test_a_human_status_survives_the_run():
    existing = {"candidates": [{"package": "com.unknown.sdk", "status": "rejected",
                                "note": "in-house crash library", "app_count": 1}]}
    fresh = find_all([evidence_doc("com.app.x", [("com.unknown.sdk", 3)])],
                     CATALOG, [])
    doc, counts = candidates.merge(existing, fresh, "2026-09-10T00:00:00+00:00", "v1")
    assert doc["candidates"][0]["status"] == "rejected"
    assert doc["candidates"][0]["note"] == "in-house crash library"
    assert counts["new"] == 0 and counts["rejected"] == 1


def test_a_judged_candidate_that_disappears_is_kept_and_marked():
    existing = {"candidates": [{"package": "com.gone.sdk", "status": "validated",
                                "app_count": 1}]}
    doc, counts = candidates.merge(existing, [], "2026-09-10T00:00:00+00:00", "v1")
    assert doc["candidates"] == [{"package": "com.gone.sdk", "status": "validated",
                                  "app_count": 1, "absent": True}]
    assert counts["absent"] == 1


def test_a_pending_candidate_that_disappears_is_dropped():
    """Nobody has looked at it yet: keeping it would only swell the queue."""
    existing = {"candidates": [{"package": "com.gone.sdk", "status": "pending"}]}
    doc, counts = candidates.merge(existing, [], "2026-09-10T00:00:00+00:00", "v1")
    assert doc["candidates"] == [] and counts["absent"] == 0


def test_a_new_candidate_starts_pending():
    fresh = find_all([evidence_doc("com.app.x", [("com.unknown.sdk", 3)])],
                     CATALOG, [])
    doc, counts = candidates.merge(None, fresh, "2026-09-10T00:00:00+00:00", "v1")
    assert doc["candidates"][0]["status"] == "pending" and counts["new"] == 1


def test_the_allowlist_ignores_comments_and_blank_lines(tmp_path):
    path = tmp_path / "allowlist.txt"
    path.write_text("# header\n\nandroidx  # ui\nokio\n", "utf-8")
    assert candidates.load_allowlist(path) == ["androidx", "okio"]
    assert candidates.load_allowlist(tmp_path / "missing.txt") == []


def test_a_four_character_label_with_a_digit_is_an_r8_artefact():
    """`di30`, `q2a0`, `x200`: names from R8's dictionary, not an SDK.

    The renamer is deterministic, so unrelated apps share exactly the same names.
    """
    assert candidates.is_obfuscated("di30")
    assert candidates.is_obfuscated("q2a0")
    assert candidates.is_obfuscated("x200")


def test_a_four_letter_label_stays_a_candidate():
    """The digit keeps the rule narrow: `amex` is a brand."""
    assert not candidates.is_obfuscated("amex")
    assert not candidates.is_obfuscated("type")
    assert not candidates.is_obfuscated("mono")


def test_the_xamarin_jni_bridge_stays_out_of_the_queue():
    """`crc64` + the assembly's CRC: a name that changes with every build."""
    assert candidates.is_obfuscated("crc6452ffdc5b34af3a0f")
    assert not candidates.is_obfuscated("crc64")
    assert not candidates.is_obfuscated("com.crc64ffffffffffffffff")


def test_a_naming_artefact_does_not_become_a_candidate():
    """Kept out of the queue, not `rejected`: it should never have entered it."""
    found = find_all([evidence_doc("com.app.x", [("di30", 400), ("crc6452ffdc5b34af3a0f", 90),
                                                 ("com.unknown.sdk", 3)])], CATALOG, [])
    assert [c["package"] for c in found] == ["com.unknown.sdk"]


def test_the_root_is_the_vendor_not_the_package():
    assert candidates.root_package("com.stripe.android.paymentsheet") == "com.stripe"
    assert candidates.root_package("expo.modules.location") == "expo"
    assert candidates.root_package("atd.aq") == "atd"
    assert candidates.root_package("okhttp3") == "okhttp3"


def test_grouping_by_vendor_does_not_sum_apps():
    """A vendor's packages live in the same apps: take the maximum, not the sum."""
    groups = candidates.by_vendor([
        {"package": "com.stripe.android", "app_count": 13, "class_count": 100,
         "endpoints": ["api.stripe.com"], "catalogued_siblings": []},
        {"package": "com.stripe.android.core", "app_count": 11, "class_count": 40,
         "endpoints": [], "catalogued_siblings": ["Stripe"]},
        {"package": "com.unknown.sdk", "app_count": 2, "class_count": 9,
         "endpoints": [], "catalogued_siblings": []},
    ])
    assert [(g["root"], g["app_count"], len(g["packages"]), g["class_count"])
            for g in groups] == [("com.stripe", 13, 2, 140), ("com.unknown", 2, 1, 9)]
    assert groups[0]["endpoints"] == ["api.stripe.com"]
    assert groups[0]["catalogued_siblings"] == ["Stripe"]
