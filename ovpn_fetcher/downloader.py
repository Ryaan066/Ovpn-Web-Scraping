"""Download one .ovpn file using the cleared browser session.

Primary path: fetch() inside the already-cleared browser tab, so cookies,
TLS fingerprint and User-Agent stay exactly the same as the listing request.
Fallback path: requests with the same cookies and User-Agent.
"""

from __future__ import annotations

from typing import Any

import requests

from .browser import BrowserFetchError, FetchResult, SessionInfo, UcBrowser
from .challenge import PageState, detect_state
from .config import Settings, normalize_proxy


class DownloadError(RuntimeError):
    """Download failed for a non-challenge reason."""


class ChallengeDetected(DownloadError):
    """The download URL returned a Cloudflare challenge."""


class RateLimitedError(DownloadError):
    def __init__(self, message: str, retry_after: float = 0.0) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class Downloader:
    def __init__(
        self,
        settings: Settings,
        logger: Any,
        browser: UcBrowser,
        session: SessionInfo,
    ) -> None:
        self._settings = settings
        self._log = logger
        self._browser = browser
        self._session = session
        self._http = requests.Session()
        _, proxy_url = normalize_proxy(settings.proxy)
        self._proxies = (
            {"http": proxy_url, "https": proxy_url} if proxy_url else None
        )
        self.update_session(session)

    def update_session(self, session: SessionInfo) -> None:
        """Refresh cookies/User-Agent after the browser passed a challenge again."""
        self._session = session
        self._http.headers.clear()
        headers = {
            "Accept": "*/*",
            "Referer": session.referer,
            "User-Agent": session.user_agent or "Mozilla/5.0",
        }
        if session.cookie_header:
            headers["Cookie"] = session.cookie_header
        self._http.headers.update(headers)

    def close(self) -> None:
        try:
            self._http.close()
        except Exception:
            pass

    def fetch(self, url: str) -> FetchResult:
        # 1) In-browser fetch: stays inside the session that passed Cloudflare.
        try:
            result = self._browser.fetch_via_browser(url)
            return self._check(result, url)
        except BrowserFetchError as exc:
            self._log.warning(
                "In-browser fetch failed (%s). Trying requests fallback.", exc
            )

        # 2) requests fallback with the same cookies and User-Agent.
        try:
            response = self._http.get(
                url,
                timeout=self._settings.request_timeout,
                allow_redirects=True,
                proxies=self._proxies,
            )
        except requests.RequestException as exc:
            raise DownloadError(f"Network error: {exc}") from exc

        result = FetchResult(
            status=response.status_code,
            content=response.content,
            headers={str(k).lower(): str(v) for k, v in response.headers.items()},
            via="requests",
        )
        return self._check(result, url)

    def _check(self, result: FetchResult, url: str) -> FetchResult:
        preview = result.content[:400_000].decode("utf-8", errors="replace")
        state = detect_state(status=result.status, headers=result.headers, body=preview)

        if state == PageState.CHALLENGE:
            raise ChallengeDetected(
                f"Cloudflare challenge returned for {url} (HTTP {result.status})"
            )
        if state == PageState.RATE_LIMITED:
            retry_after = _parse_retry_after(result.headers.get("retry-after"))
            raise RateLimitedError(
                f"HTTP 429 rate limit for {url}", retry_after=retry_after
            )
        if state == PageState.OK:
            return result
        if state == PageState.BLOCKED:
            raise DownloadError(f"Access denied for {url} (HTTP {result.status})")
        raise DownloadError(f"Unexpected HTTP status {result.status} for {url}")


def _parse_retry_after(value: str | None) -> float:
    if not value:
        return 0.0
    try:
        return max(0.0, float(value.strip()))
    except ValueError:
        return 0.0
