"""Host classification: what is an endpoint, and everything that is not.

`schemas.android.com` exists and resolves but is never contacted; publishing it would make
the dataset say something false about the app.
"""

from pathlib import Path

from apklab import endpoints

# The repository's real table: some tests check its content as well as the engine.
HOST_CLASSES = Path(__file__).resolve().parents[1] / "signatures" / "host-classes.txt"


def table(*lines: str) -> dict[str, str]:
    return {host: cls for cls, host in (line.split() for line in lines)}


def test_an_ordinary_host_is_an_endpoint():
    assert endpoints.classify("api.adjust.com") == "endpoint"


def test_a_single_label_is_not_a_host():
    """`gdpr`, `ssrv`, `graph`: URL bases that an SDK concatenates in its code."""
    assert endpoints.classify("gdpr") == "invalid"
    assert endpoints.classify("") == "invalid"


def test_an_unknown_tld_is_refused():
    assert endpoints.classify("iamcache.braze") == "invalid"
    assert endpoints.classify("toto.png") == "invalid"


def test_an_ip_address_is_not_a_host():
    """`10.0.2.2` is the emulator's loopback address."""
    assert endpoints.classify("10.0.2.2") == "invalid"


def test_a_bare_public_suffix_is_refused():
    """`www.blablacar.co.uk` is a host, bare `co.uk` is not."""
    assert endpoints.classify("co.uk") == "invalid"
    assert endpoints.classify("www.blablacar.co.uk") == "endpoint"


def test_a_digest_is_refused():
    """A bare MD5, and a Google OAuth client id."""
    assert endpoints.classify("73b4a5a485454c8bb2b91075f3baa531") == "invalid"
    assert endpoints.classify(
        "123456789012-abcdefghijklmnopqrstuvwx01234567.apps.googleusercontent.com"
    ) == "invalid"


def test_a_weak_tld_is_code_by_default():
    """`user.id` and `dispatchers.io` look like domains but are not."""
    assert endpoints.classify("user.id") == "code"
    assert endpoints.classify("dispatchers.io") == "code"


def test_an_endpoint_under_a_weak_tld_can_be_declared():
    """Without the declaration, Adjust and Screeb would drop out of the dataset."""
    declared = table("endpoint adj.st", "endpoint .screeb.app")
    assert endpoints.classify("adj.st", declared) == "endpoint"
    assert endpoints.classify("t.screeb.app", declared) == "endpoint"


def test_an_example_template_is_recognised_by_its_label():
    """The label is compared as a whole, never as a substring."""
    assert endpoints.classify("www.example.com") == "placeholder"
    assert endpoints.classify("api.facetec.com") == "endpoint"


def test_an_exact_host_beats_a_suffix():
    declared = table("doc .example.org", "endpoint api.example.org")
    assert endpoints.classify("www.example.org", declared) == "doc"
    assert endpoints.classify("api.example.org", declared) == "endpoint"


def test_structure_beats_the_table():
    """No table entry may turn a non-host into an endpoint."""
    assert endpoints.classify("gdpr", table("endpoint gdpr")) == "invalid"


def test_the_table_is_read_with_its_comments(tmp_path: Path):
    path = tmp_path / "host-classes.txt"
    path.write_text("# a comment\ndoc .w3.org\nendpoint adj.st  # inline\n"
                    "unknown-class foo.com\nbroken line right here\n\n", "utf-8")
    assert endpoints.load_classes(path) == {".w3.org": "doc", "adj.st": "endpoint"}


def test_a_missing_table_breaks_nothing(tmp_path: Path):
    assert endpoints.load_classes(tmp_path / "missing.txt") == {}


def test_the_owner_is_read_from_the_domains_brand():
    """An SDK names its classes after its domain, reversed."""
    packages = ["com.braze.push", "com.adjust.sdk", "kotlinx.coroutines"]
    assert endpoints.owners("sdk.iad-01.braze.com", packages) == ["com.braze.push"]


def test_the_brand_is_the_domains_label_not_the_subdomain():
    """`b.applovin.com` belongs to AppLovin, not to package `b`."""
    assert endpoints.owners("b.applovin.com", ["b.applovin", "com.b"]) == ["b.applovin"]


def test_a_brand_too_short_correlates_with_nothing():
    assert endpoints.owners("t.me", ["com.t.sdk"]) == []


def test_the_aggregate_counts_apps_not_evidence():
    docs = [
        {"handle": "com.a", "domains": ["api.vendor.com"],
         "packages": [{"package": "com.vendor.sdk", "classes": 3}]},
        {"handle": "com.b", "domains": ["api.vendor.com", "user.id"], "packages": []},
    ]
    found = endpoints.collect(docs)
    assert [(h["host"], h["app_count"], h["class"]) for h in found] == [
        ("api.vendor.com", 2, "endpoint"), ("user.id", 1, "code")]
    assert found[0]["owner_packages"] == ["com.vendor.sdk"]


def test_a_host_bearing_the_packages_brand_is_first_party():
    docs = [{"handle": "fr.vinted", "domains": ["static-assets.vinted.com",
                                                "api.vendor.com"], "packages": []}]
    found = {h["host"]: h for h in endpoints.collect(docs)}
    assert found["static-assets.vinted.com"]["first_party"] is True
    assert found["api.vendor.com"]["first_party"] is False
    assert [h["host"] for h in endpoints.third_party(found.values())] == ["api.vendor.com"]


def test_a_brand_that_differs_from_the_package_is_not_guessed():
    """Guessing that `www.blablacar.fr` belongs to `com.comuto` would one day mark a third
    party's endpoint as the app's own."""
    docs = [{"handle": "com.comuto", "domains": ["www.blablacar.fr"], "packages": []}]
    assert endpoints.collect(docs)[0]["first_party"] is False


def test_the_count_covers_every_class():
    docs = [{"handle": "com.a", "domains": ["api.vendor.com", "user.id"], "packages": []}]
    assert endpoints.counts(endpoints.collect(docs)) == {
        "endpoint": 1, "doc": 0, "placeholder": 0, "code": 1, "invalid": 0, "infra": 0}


def test_a_time_server_is_not_a_recipient():
    """`pool.ntp.org` is a real domain, but an app only reads the time from it."""
    table = endpoints.load_classes(HOST_CLASSES)
    assert endpoints.classify("0.pool.ntp.org", table) == "infra"
    assert endpoints.classify("2.datadog.pool.ntp.org", table) == "infra"


def test_a_webview_virtual_host_is_not_contacted():
    """WebViewAssetLoader uses `appassets.androidplatform.net` as the origin for files
    bundled in the APK: no request is sent."""
    table = endpoints.load_classes(HOST_CLASSES)
    assert endpoints.classify("appassets.androidplatform.net", table) == "infra"


def test_the_infra_class_never_reaches_the_site():
    hosts = [{"host": "api.vendor.com", "class": "endpoint", "first_party": False},
             {"host": "0.pool.ntp.org", "class": "infra", "first_party": False}]
    assert [h["host"] for h in endpoints.third_party(hosts)] == ["api.vendor.com"]


def test_the_brand_must_open_the_package():
    """`co.reachfive.identity.sdk.google` is an integration module that names Google
    without belonging to it."""
    packages = ["co.reachfive.identity.sdk.google", "com.google.android.gms.auth"]
    assert endpoints.owners("play.google.com", packages) == [
        "com.google.android.gms.auth"]


def test_the_owner_count_does_not_stop_at_the_list():
    """A brand shared by many packages cannot be attributed to one; `len(owner_packages)`
    would say five and hide that."""
    docs = [{"handle": "com.a", "domains": ["play.google.com"],
             "packages": [{"package": f"com.google.p{n}", "classes": 3}
                          for n in range(9)]}]
    found = endpoints.collect(docs)[0]
    assert found["owner_package_count"] == 9
    assert len(found["owner_packages"]) == 5
