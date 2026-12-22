"""Reading the site's git history, without the false and lost revisions of `--follow`."""

import pytest

from apklab.gitlog import GitError, blob, head, revisions

from conftest import git, init_repo

FNAC = "public/data/compare/fnac.json"
CARREFOUR = "public/data/compare/carrefour.json"


def site_page(handle: str, version: str) -> str:
    """A site record. Near-identical records are what misled `--follow`."""
    return ('{"app_name": "X", "handle": "%s", "version": "%s", '
            '"report_date": "2026-01-01T00:00:00.000Z", '
            '"permissions": ["android.permission.INTERNET"], "trackers": [12, 49]}'
            % (handle, version))


@pytest.fixture
def repo(tmp_path):
    """Three commits on the same record, with no rename."""
    init_repo(tmp_path)
    compare = tmp_path / "public" / "data" / "compare"
    compare.mkdir(parents=True)
    for version in ("1.0", "1.1", "1.2"):
        (compare / "carrefour.json").write_text(site_page("com.carrefour", version), "utf-8")
        git(tmp_path, "add", "-A")
        git(tmp_path, "commit", "-q", "-m", f"update {version}")
    return tmp_path


def test_revisions_are_in_chronological_order(repo):
    revs = revisions(repo, CARREFOUR)
    assert len(revs) == 3
    assert [r.authored_at for r in revs] == sorted(r.authored_at for r in revs)


def test_revisions_carry_the_path_of_the_file(repo):
    revs = revisions(repo, CARREFOUR)
    assert [r.path for r in revs] == [CARREFOUR] * 3


def test_the_blob_is_readable_at_every_revision(repo):
    for rev in revisions(repo, CARREFOUR):
        assert b'"handle": "com.carrefour"' in blob(repo, rev.sha, rev.path)


def test_an_unknown_file_has_no_revisions(repo):
    assert revisions(repo, "public/data/compare/never-committed.json") == []


def test_a_missing_blob_raises_git_error(repo):
    rev = revisions(repo, CARREFOUR)[0]
    with pytest.raises(GitError):
        blob(repo, rev.sha, "public/data/compare/never-committed.json")


def test_head_is_a_short_hash(repo):
    assert len(head(repo)) >= 7


# ------------------------------------------------- why --follow is not used

@pytest.fixture
def two_page_repo(tmp_path):
    """A record replaced by a near-identical one, which `--follow` took for a rename."""
    init_repo(tmp_path)
    compare = tmp_path / "public" / "data" / "compare"
    compare.mkdir(parents=True)

    (compare / "fnac.json").write_text(site_page("fr.fnac.com", "5.5.2"), "utf-8")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-q", "-m", "add a record")

    (compare / "fnac.json").unlink()
    (compare / "carrefour.json").write_text(site_page("com.carrefour", "23.0.0"), "utf-8")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-q", "-m", "replace it")
    return tmp_path


def test_no_revision_is_borrowed_from_a_similar_file(two_page_repo):
    revs = revisions(two_page_repo, CARREFOUR)

    assert len(revs) == 1
    assert b'"handle": "com.carrefour"' in blob(two_page_repo, revs[0].sha,
                                                revs[0].path)


def test_no_revision_is_lost(two_page_repo):
    """`--follow` dropped real revisions without an error. Plain `git log` is the reference."""
    for relpath in (FNAC, CARREFOUR):
        expected = git(two_page_repo, "log", "--format=%H", "--", relpath).split()
        assert len(revisions(two_page_repo, relpath)) == len(expected), relpath
