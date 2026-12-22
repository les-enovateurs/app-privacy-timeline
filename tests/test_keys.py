"""SDK account identifiers: recognition, and truncation on publication.

A secret must never come out whole; an identifier that is not a secret must, because the
account's name is the fact.
"""

from apklab import keys


def test_a_maps_key_is_recognised_by_its_name():
    found = keys.scan([("manifest-meta-data", "com.google.android.geo.API_KEY",
                        "AIzaSyB" + "x" * 32)])
    assert [(f["id"], f["label"]) for f in found] == [
        ("google-maps", "clé API Google Maps")]


def test_a_secret_is_truncated_and_fingerprinted():
    value = "AIzaSyB" + "x" * 32
    found = keys.scan([("manifest-meta-data", "com.google.android.geo.API_KEY",
                        value)])[0]
    assert "value" not in found
    assert found["value_prefix"] == "AIzaSy"
    assert len(found["value_sha256"]) == keys.DIGEST
    assert found["value_length"] == len(value)


def test_an_account_identifier_stays_whole():
    """The Facebook app id *is* the fact: it names the account."""
    found = keys.scan([("resource-string", "facebook_app_id", "1234567890123456")])[0]
    assert found["secret"] is False
    assert found["value"] == "1234567890123456"


def test_a_value_shape_finds_what_no_name_was_looking_for():
    """`AIza…` is a Google key whatever name it is stored under."""
    found = keys.scan([("resource-string", "custom_key", "AIza" + "b" * 35)])
    assert [f["id"] for f in found] == ["google-api-key"]


def test_a_precise_name_beats_a_generic_shape():
    """Without the order, a Maps key would be reported as just a Google key."""
    found = keys.scan([("manifest-meta-data", "com.google.android.geo.API_KEY",
                        "AIza" + "c" * 35)])
    assert [f["id"] for f in found] == ["google-maps"]


def test_a_sentry_dsn_is_recognised_by_its_shape():
    found = keys.scan([("resource-string", "whatever",
                        "https://" + "a" * 32 + "@o1.ingest.sentry.io/42")])
    assert [f["id"] for f in found] == ["sentry-dsn"]


def test_an_unknown_value_is_not_an_identifier():
    assert keys.scan([("resource-string", "app_name", "My Shop"),
                      ("resource-string", "empty", ""),
                      ("manifest-meta-data", "com.android.vending.splits", "config")]) == []


def test_an_oversized_value_is_ignored():
    """A 4 KB resource is not a key: it is a certificate or some HTML."""
    assert keys.scan([("resource-string", "google_api_key", "A" * 4096)]) == []


def test_one_key_stored_twice_is_one_fact():
    """Build tools write the same key to the manifest and the resources; publishing it
    twice would suggest two accounts."""
    value = "AIzaSyB" + "d" * 32
    found = keys.scan([("resource-string", "custom_key", value),
                       ("manifest-meta-data", "com.google.android.geo.API_KEY", value)])
    assert len(found) == 1
    # The most precise match wins, whatever the reading order.
    assert found[0]["id"] == "google-maps"


def test_two_distinct_keys_of_one_family_stay_two_facts():
    found = keys.scan([("resource-string", "google_api_key", "AIza" + "e" * 35),
                       ("resource-string", "google_crash_reporting_api_key",
                        "AIza" + "f" * 35)])
    assert len(found) == 2


def test_the_digest_reveals_a_rotation():
    """The digest shows that a key changed without republishing it."""
    before = keys.scan([("resource-string", "google_api_key", "AIzaSy" + "g" * 33)])[0]
    after = keys.scan([("resource-string", "google_api_key", "AIzaSy" + "h" * 33)])[0]
    assert before["value_sha256"] != after["value_sha256"]
    assert before["value_prefix"] == after["value_prefix"] == "AIzaSy"
