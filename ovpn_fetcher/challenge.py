"""Detection of Cloudflare challenge pages and other non-ready responses."""

from __future__ import annotations

from enum import Enum
from typing import Mapping


class PageState(str, Enum):
    OK = "ok"
    CHALLENGE = "challenge"
    RATE_LIMITED = "rate_limited"
    BLOCKED = "blocked"
    UNKNOWN = "unknown"


_TITLE_MARKERS = (
    "just a moment",
    "attention required",
    "checking your browser",
    "please wait",
    "ddos-guard",
)

_BODY_MARKERS = (
    "cf_chl_opt",
    "cf-chl-",
    "/cdn-cgi/challenge-platform",
    "challenge-platform/h/",
    'id="challenge-form"',
    "cf-turnstile",
)


def _is_challenge_html(title: str, body: str) -> bool:
    title_lower = (title or "").strip().lower()
    if title_lower and any(marker in title_lower for marker in _TITLE_MARKERS):
        return True
    body_lower = (body or "")[:300_000].lower()
    return any(marker in body_lower for marker in _BODY_MARKERS)


def detect_state(
    *,
    status: int | None = None,
    headers: Mapping[str, str] | None = None,
    title: str = "",
    body: str = "",
) -> PageState:
    """Classify a response or a live page.

    The order matters: Cloudflare sends ``cf-mitigated: challenge`` with a
    403 status, so the header is checked before the status code.
    """
    lower_headers = {
        str(key).lower(): str(value).lower() for key, value in (headers or {}).items()
    }

    if "challenge" in lower_headers.get("cf-mitigated", ""):
        return PageState.CHALLENGE

    if _is_challenge_html(title, body):
        return PageState.CHALLENGE

    if status == 429:
        return PageState.RATE_LIMITED

    if status is not None:
        if 200 <= status < 300:
            return PageState.OK
        if status in (401, 403):
            return PageState.BLOCKED
        return PageState.UNKNOWN

    # Live page probe: no status code, no challenge markers.
    if title or body:
        return PageState.OK
    return PageState.UNKNOWN
