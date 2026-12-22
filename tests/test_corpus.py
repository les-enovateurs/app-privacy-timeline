"""The corpus has one entry per handle, which keeps each series to a single app."""

from apklab.corpus import CorpusEntry, app_list, seed

from conftest import site_page, write_site_page


def test_a_file_without_a_handle_is_ignored(site):
    """Such files are catalogues, not apps, so they are not an issue either."""
    write_site_page(site, "app", site_page("com.app", "1.0", "2026-01-01T00:00:00Z", ["A"], [1]))
    write_site_page(site, "breaches", [{"name": "not an app"}])
    write_site_page(site, "dpo-directory", {"no": "handle"})

    entries, issues = seed(site)

    assert [e.slug for e in entries] == ["app"]
    assert issues == []


def test_a_duplicate_handle_becomes_an_alias(site):
    write_site_page(site, "alibaba", site_page("com.ali", "8.1", "2026-01-01T00:00:00Z", [], []))
    write_site_page(site, "aliexpress", site_page("com.ali", "8.0", "2026-01-01T00:00:00Z", [], []))

    entries, issues = seed(site)

    assert len(entries) == 1
    assert entries[0].slug == "alibaba"
    assert entries[0].aliases == ["aliexpress"]
    assert [i["reason"] for i in issues] == ["duplicate_handle"]


def test_aliases_are_among_the_paths_to_read(site):
    """Both histories belong to the same series: reading one would lose the other."""
    write_site_page(site, "alibaba", site_page("com.ali", "8.1", "2026-01-01T00:00:00Z", [], []))
    write_site_page(site, "aliexpress", site_page("com.ali", "8.0", "2026-01-01T00:00:00Z", [], []))

    entry = seed(site)[0][0]

    assert entry.compare_relpaths == ["public/data/compare/alibaba.json",
                                      "public/data/compare/aliexpress.json"]


def test_app_name_defaults_to_the_slug(site):
    write_site_page(site, "app", {"handle": "com.app", "version": "1.0"})
    assert seed(site)[0][0].app_name == "app"


def test_invalid_json_is_reported_without_crashing(site):
    (site / "public/data/compare/broken.json").write_text("{not json", "utf-8")
    entries, issues = seed(site)
    assert entries == []
    assert [i["reason"] for i in issues] == ["invalid_json"]


# ------------------------------------------------- the app list of a partial run

CORPUS = [CorpusEntry(slug=s, handle=f"com.{s}", app_name=s.title())
          for s in ("carrefour", "fnac", "lidl")]


def test_app_list_keeps_the_file_order(tmp_path):
    """An interrupted run must have covered the top of the list."""
    (tmp_path / "apps.txt").write_text("lidl\ncarrefour\nfnac\n", "utf-8")
    chosen, unknown = app_list(tmp_path / "apps.txt", CORPUS)

    assert [e.slug for e in chosen] == ["lidl", "carrefour", "fnac"]
    assert unknown == []


def test_app_list_skips_comments_blank_lines_and_duplicates(tmp_path):
    (tmp_path / "apps.txt").write_text(
        "# run of 2026-09-09\n\ncarrefour   # the 155 MB one\n"
        "carrefour\n   \nfnac\n", "utf-8")
    chosen, unknown = app_list(tmp_path / "apps.txt", CORPUS)

    assert [e.slug for e in chosen] == ["carrefour", "fnac"]
    assert unknown == []


def test_app_list_returns_unknown_slugs_instead_of_raising(tmp_path):
    """The caller can then report every typo at once, before the first request."""
    (tmp_path / "apps.txt").write_text("carrefour\ncarrefourr\nfnak\n", "utf-8")
    chosen, unknown = app_list(tmp_path / "apps.txt", CORPUS)

    assert [e.slug for e in chosen] == ["carrefour"]
    assert unknown == ["carrefourr", "fnak"]


def test_reseeding_keeps_hand_added_apps_and_their_source():
    from apklab.corpus import CorpusEntry, merge
    existing = [CorpusEntry("tonies", "com.tonies.app", "Tonies", source="toys-afp-2026-09"),
                CorpusEntry("loona", "com.keyitech.loona", "Loona", source="toys-afp-2026-09")]
    seeded = [CorpusEntry("loona", "com.keyitech.loona", "Loona"),
              CorpusEntry("jowfr", "com.wishop.dev.jow", "Jow")]
    merged = {e.slug: e.source for e in merge(seeded, existing)}
    assert merged == {"loona": "toys-afp-2026-09", "jowfr": "umd-compare",
                      "tonies": "toys-afp-2026-09"}


# ------------------------------------------------- records without a compare file yet

def _manual(site, slug, doc):
    import json
    folder = site / "public/data/manual"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{slug}.json").write_text(json.dumps(doc), "utf-8")


def test_a_draft_fiche_with_a_play_store_id_enters_the_corpus(site):
    _manual(site, "n26", {"name": "N26", "status": "draft",
                          "playstore": {"id": "de.number26.android", "name": "N26"}})
    _manual(site, "no-app", {"name": "No app"})
    _manual(site, "slugs", ["not", "a", "record"])

    entries, issues = seed(site)

    assert [(e.slug, e.handle, e.source) for e in entries] == [
        ("n26", "de.number26.android", "umd-fiche")]
    assert issues == []


def test_a_compare_file_wins_over_the_fiche_for_the_same_handle(site):
    write_site_page(site, "app", site_page("com.app", "1.0", "2026-01-01T00:00:00Z", [], []))
    _manual(site, "app", {"playstore": {"id": "com.app"}})

    assert [(e.slug, e.source) for e in seed(site)[0]] == [("app", "umd-compare")]
