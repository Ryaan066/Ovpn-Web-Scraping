"""ComputerAndMobile free VPN list web collector (vpn.computerandmobile.com)."""

import re
from html import unescape
from urllib.parse import urljoin, urlparse
import requests

from .config import HEADERS, MAX_OVPN_BYTES, REMOTE_RE
from .providers import _assert_safe_leap_response, _validate_leap_https_url

LISTING_URL = "https://vpn.computerandmobile.com/free-vpn-servers-list/"
CM_MAX_PAGE_BYTES = 2 * 1024 * 1024
CM_MAX_SERVERS_LIMIT = 100

_COUNTRY_BY_NAME = {
    "singapore": ("Singapore", "SG"),
    "japan": ("Japan", "JP"),
    "korea": ("South Korea", "KR"),
    "south-korea": ("South Korea", "KR"),
    "usa": ("United States", "US"),
    "united-states": ("United States", "US"),
    "united-kingdom": ("United Kingdom", "GB"),
    "uk": ("United Kingdom", "GB"),
    "germany": ("Germany", "DE"),
    "france": ("France", "FR"),
    "canada": ("Canada", "CA"),
    "netherlands": ("Netherlands", "NL"),
    "india": ("India", "IN"),
    "turkey": ("Turkey", "TR"),
    "vietnam": ("Vietnam", "VN"),
    "thailand": ("Thailand", "TH"),
    "russia": ("Russia", "RU"),
    "indonesia": ("Indonesia", "ID"),
    "malaysia": ("Malaysia", "MY"),
    "australia": ("Australia", "AU"),
    "brazil": ("Brazil", "BR"),
}

_ARTICLE_RE = re.compile(r"<article\b.*?</article>", re.S | re.I)
_HREF_RE = re.compile(r'href=["\']([^"\']+)["\']', re.I)
_OVPN_LINK_RE = re.compile(r'href=["\']([^"\']+\.ovpn(?:\?[^"\']*)?)["\']', re.I)
_PARA_RE = re.compile(r"<p[^>]*>(.*?)</p>", re.S | re.I)
_TAG_RE = re.compile(r"<[^>]+>")
_HEADING_RE = re.compile(r"<h[1-4][^>]*>(.*?)</h[1-4]>", re.S | re.I)


def _plain(fragment: str) -> str:
    return re.sub(r"\s+", " ", unescape(_TAG_RE.sub(" ", fragment))).strip()


def _cm_fetch_text(url: str, label: str, timeout_sec: float = 25.0) -> str:
    _validate_leap_https_url(url, label)
    resp = requests.get(url, headers=HEADERS, timeout=(8, timeout_sec), verify=True)
    resp.raise_for_status()
    _assert_safe_leap_response(resp, label)
    content = resp.content
    if len(content) > CM_MAX_PAGE_BYTES:
        raise ValueError(f"{label} exceeded max size ({CM_MAX_PAGE_BYTES} bytes)")
    return content.decode("utf-8", errors="ignore")


def _extract_post_links(listing_html: str, listing_url: str) -> list[str]:
    base_host = (urlparse(listing_url).hostname or "").lower()
    links = []
    for block in _ARTICLE_RE.findall(listing_html):
        for raw_href in _HREF_RE.findall(block):
            url = urljoin(listing_url, unescape(raw_href))
            parsed = urlparse(url)
            if parsed.scheme != "https" or (parsed.hostname or "").lower() != base_host:
                continue
            path = parsed.path.lower()
            if any(part in path for part in ("/feed", "/comments/", "/category/", "/tag/", "/author/")):
                continue
            if url.rstrip("/") == listing_url.rstrip("/"):
                continue
            if url not in links:
                links.append(url)
    return links


def _parse_username_password(region_html: str) -> tuple[str, str, bool]:
    """Return (username, password, needs_pass_user_file) from a server block."""
    username = password = ""
    needs_pass_user = False
    pass_user_link = any(
        "pass-user.txt" in href.lower() for href in _HREF_RE.findall(region_html)
    )
    for para in _PARA_RE.findall(region_html):
        text = _plain(para)
        match = re.match(r"(?i)^username\s*:?\s*(.*)$", text)
        if match:
            value = match.group(1).strip()
            if "download" in value.lower() or not value or value.lower() in {"no need", "none", "-"}:
                needs_pass_user = needs_pass_user or pass_user_link
            else:
                username = value
            continue
        match = re.match(r"(?i)^password\s*:?\s*(.*)$", text)
        if match:
            value = match.group(1).strip()
            if "download" in value.lower() or not value or value.lower() in {"no need", "none", "-"}:
                needs_pass_user = needs_pass_user or pass_user_link
            else:
                password = value
    return username, password, needs_pass_user


def _parse_pass_user_file(text: str) -> tuple[str, str]:
    user_match = re.search(r"(?im)^\s*username\s*:\s*(\S+)", text)
    pass_match = re.search(r"(?im)^\s*password\s*:\s*(\S+)", text)
    return (
        user_match.group(1) if user_match else "",
        pass_match.group(1) if pass_match else "",
    )


def _country_for_page(post_url: str, page_html: str) -> tuple[str, str]:
    haystack = (post_url + " " + " ".join(_plain(h) for h in _HEADING_RE.findall(page_html)[:2])).lower()
    for key, (name, code) in _COUNTRY_BY_NAME.items():
        if key in haystack or key.replace("-", " ") in haystack:
            return name, code
    return "Unknown", "XX"


def fetch_computerandmobile():
    """Scrape the ComputerAndMobile free OpenVPN servers list pages."""
    candidates = []
    try:
        listing_html = _cm_fetch_text(LISTING_URL, "ComputerAndMobile listing")
        post_links = _extract_post_links(listing_html, LISTING_URL)
        seen_links = set()
        ovpn_cache = {}

        for post_url in post_links:
            if len(candidates) >= CM_MAX_SERVERS_LIMIT:
                break
            try:
                page_html = _cm_fetch_text(post_url, "ComputerAndMobile post")
            except Exception as exc:
                print(f"ComputerAndMobile page error ({post_url}): {exc}")
                continue

            country, country_code = _country_for_page(post_url, page_html)
            ovpn_matches = list(_OVPN_LINK_RE.finditer(page_html))
            if not ovpn_matches:
                continue

            pass_user_creds = ("", "")
            pass_user_url = None
            for raw_href in _HREF_RE.findall(page_html):
                if "pass-user.txt" in raw_href.lower():
                    pass_user_url = urljoin(post_url, unescape(raw_href))
                    break
            if pass_user_url:
                try:
                    pass_user_text = _cm_fetch_text(pass_user_url, "ComputerAndMobile pass-user")
                    pass_user_creds = _parse_pass_user_file(pass_user_text)
                except Exception as exc:
                    print(f"ComputerAndMobile pass-user error: {exc}")

            previous_end = 0
            for match in ovpn_matches:
                if len(candidates) >= CM_MAX_SERVERS_LIMIT:
                    break
                region_html = page_html[previous_end:match.start()]
                previous_end = match.end()
                download_url = urljoin(post_url, unescape(match.group(1)))
                if download_url in seen_links:
                    continue
                seen_links.add(download_url)

                username, password, needs_pass_user = _parse_username_password(region_html)
                if needs_pass_user or (not username and not password):
                    if pass_user_creds[0] and pass_user_creds[1]:
                        username, password = pass_user_creds

                try:
                    if download_url not in ovpn_cache:
                        ovpn_cache[download_url] = _cm_fetch_text(
                            download_url, "ComputerAndMobile ovpn"
                        )
                    ovpn_text = ovpn_cache[download_url]
                except Exception as exc:
                    print(f"ComputerAndMobile download error ({download_url}): {exc}")
                    continue

                ovpn_text = (
                    ovpn_text.replace("\r\n", "\n")
                    .replace("\r", "\n")
                    .replace("\x00", "")
                    .strip()
                    + "\n"
                )
                if len(ovpn_text.encode("utf-8", errors="ignore")) > MAX_OVPN_BYTES:
                    continue
                if not REMOTE_RE.search(ovpn_text):
                    continue
                requires_auth = bool(
                    re.search(r"(?im)^\s*(?:--)?auth-user-pass(?:\s|$)", ovpn_text)
                )
                candidates.append({
                    "speed_mbps": 0.0,
                    "ovpn_text": ovpn_text,
                    "country": country,
                    "country_code": country_code,
                    "source": "computerandmobile",
                    "username": username if requires_auth else "",
                    "password": password if requires_auth else "",
                    "requires_auth": requires_auth,
                    "publishable": True,
                })

        print(f"ComputerAndMobile: collected {len(candidates)} OpenVPN profiles")
    except Exception as exc:
        print(f"ComputerAndMobile Error: {exc}")
    return candidates
