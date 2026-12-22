"""Cache, polite delay and retries. No test touches the network."""

import urllib.error

import pytest

from apklab import exodusweb


class FakeNet:
    """Canned responses by URL. Every call is recorded."""

    def __init__(self, **responses):
        self.responses = responses
        self.calls: list[str] = []

    def __call__(self, url: str, timeout: float) -> str:
        self.calls.append(url)
        value = self.responses.get(url, "<html></html>")
        if isinstance(value, list):
            value = value.pop(0)
        if isinstance(value, int):
            raise urllib.error.HTTPError(url, value, "error", {}, None)
        return value


@pytest.fixture
def client(tmp_path):
    def make(net, **kwargs):
        slept: list[float] = []
        kwargs.setdefault("delay", 0.0)
        client = exodusweb.Client(tmp_path / "exodus", fetch=net,
                                  sleep=slept.append, **kwargs)
        client.slept = slept
        return client
    return make


def report_url(report_id: int) -> str:
    return exodusweb.REPORT_URL.format(report_id=report_id)


def test_a_report_is_cached_for_good(client, tmp_path):
    """This is what makes an interrupted backfill resumable."""
    net = FakeNet(**{report_url(42): "<html>42</html>"})
    c = client(net)

    assert c.report(42) == "<html>42</html>"
    assert c.report(42) == "<html>42</html>"
    assert len(net.calls) == 1
    assert c.stats["cached"] == 1
    assert (tmp_path / "exodus" / "reports" / "42.html").read_text("utf-8") == "<html>42</html>"


def test_the_cache_is_shared_between_clients(client, tmp_path):
    net = FakeNet(**{report_url(42): "<html>42</html>"})
    client(net).report(42)
    second = FakeNet()
    client(second).report(42)
    assert second.calls == []


def test_list_pages_are_never_cached(client):
    """Lists change with every scan: a cached one would hide recent versions."""
    net = FakeNet()
    c = client(net)
    c.list_page("com.example.app", 1)
    c.list_page("com.example.app", 1)
    assert len(net.calls) == 2


def test_404_is_distinct_from_other_errors(client):
    """A deleted report is skipped; a network failure stops the app."""
    net = FakeNet(**{report_url(7): 404})
    with pytest.raises(exodusweb.NotFound):
        client(net).report(7)


def test_429_is_retried_then_succeeds(client):
    net = FakeNet(**{report_url(7): [429, "<html>ok</html>"]})
    c = client(net)
    assert c.report(7) == "<html>ok</html>"
    assert c.stats["retries"] == 1


def test_a_persistent_error_is_finally_raised(client):
    net = FakeNet(**{report_url(7): [503] * exodusweb.MAX_ATTEMPTS})
    c = client(net)
    with pytest.raises(exodusweb.HttpError):
        c.report(7)
    assert len(net.calls) == exodusweb.MAX_ATTEMPTS


def test_a_persistent_error_leaves_nothing_in_the_cache(client, tmp_path):
    net = FakeNet(**{report_url(7): [503] * exodusweb.MAX_ATTEMPTS})
    with pytest.raises(exodusweb.HttpError):
        client(net).report(7)
    assert not (tmp_path / "exodus" / "reports" / "7.html").exists()


def test_a_non_retryable_error_is_raised_at_once(client):
    net = FakeNet(**{report_url(7): [403, "<html>ok</html>"]})
    c = client(net)
    with pytest.raises(exodusweb.HttpError):
        c.report(7)
    assert len(net.calls) == 1


def test_retries_back_off_exponentially(client):
    net = FakeNet(**{report_url(7): [429, 429, "<html>ok</html>"]})
    c = client(net, delay=1.0)
    c.report(7)
    assert [d for d in c.slept if d >= 1.0] == [2.0, 4.0]


def test_requests_are_spaced_by_the_polite_delay(client):
    net = FakeNet()
    c = client(net, delay=1.0)
    c.list_page("com.example.app", 1)
    c.list_page("com.example.app", 2)
    assert any(0 < d <= 1.0 for d in c.slept)
