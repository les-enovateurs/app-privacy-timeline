"""Network access to Exodus reports: polite delay, retries, cache by report id."""

from __future__ import annotations

import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

BASE = "https://reports.exodus-privacy.eu.org"
LIST_URL = BASE + "/fr/reports/search/{handle}/?page={page}"
REPORT_URL = BASE + "/fr/reports/{report_id}/"

# Exodus is run by a non-profit: say who is collecting and where to reach them.
USER_AGENT = ("umd-apk-lab/0.1 (Unlock My Data research; "
              "https://github.com/les-enovateurs/unlock-my-data)")

# In seconds. About ten requests in quick succession are enough to trigger a 429.
DEFAULT_DELAY = 2.0
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
MAX_ATTEMPTS = 4


class HttpError(Exception):
    pass


class NotFound(HttpError):
    pass


def _urlopen(url: str, timeout: float) -> str:
    request = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept-Language": "fr",
    })
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", "replace")


@dataclass
class Client:
    """One client per run, on a cache that outlives it.

    Reports are cached for good, which makes an interrupted backfill cheap to resume. List
    pages never are: they change with every new scan.
    """
    cache_dir: Path
    delay: float = DEFAULT_DELAY
    timeout: float = 30.0
    fetch: Callable[[str, float], str] = _urlopen
    sleep: Callable[[float], None] = time.sleep
    stats: dict = field(default_factory=lambda: {"requests": 0, "cached": 0, "retries": 0})
    _last_at: float = 0.0

    def get(self, url: str) -> str:
        """Fetch any other URL (the signatures API) at the same polite pace, uncached."""
        return self._get(url)

    def list_page(self, handle: str, page: int = 1) -> str:
        return self._get(LIST_URL.format(handle=handle, page=page))

    def report(self, report_id: int) -> str:
        path = self.cache_dir / "reports" / f"{report_id}.html"
        if path.exists():
            self.stats["cached"] += 1
            return path.read_text("utf-8")
        html = self._get(REPORT_URL.format(report_id=report_id))
        path.parent.mkdir(parents=True, exist_ok=True)
        # Write then rename: a truncated page left by Ctrl-C would never be fetched again.
        tmp = path.with_suffix(".part")
        tmp.write_text(html, "utf-8")
        tmp.replace(path)
        return html

    def _get(self, url: str) -> str:
        for attempt in range(1, MAX_ATTEMPTS + 1):
            self._wait()
            self.stats["requests"] += 1
            try:
                return self.fetch(url, self.timeout)
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    raise NotFound(f"404 on {url}") from exc
                if exc.code not in RETRY_STATUSES or attempt == MAX_ATTEMPTS:
                    raise HttpError(f"HTTP {exc.code} on {url}") from exc
            except urllib.error.URLError as exc:
                if attempt == MAX_ATTEMPTS:
                    raise HttpError(f"{exc.reason} on {url}") from exc
            # Back off exponentially: a 429 means we are already too fast.
            self.stats["retries"] += 1
            self.sleep(self.delay * 2 ** attempt)
        raise HttpError(f"failed after {MAX_ATTEMPTS} attempts on {url}")

    def _wait(self) -> None:
        remaining = self._last_at + self.delay - time.monotonic()
        if remaining > 0:
            self.sleep(remaining)
        self._last_at = time.monotonic()
