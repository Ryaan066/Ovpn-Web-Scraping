"""TCPVPN free OpenVPN profile collector (tcpvpn.com)."""

import io
import os
import re
import zipfile
import requests

from .config import HEADERS, MAX_OVPN_BYTES, REMOTE_RE
from .net import normalize_country_code
from .providers import _assert_safe_leap_response, _looks_like_ovpn_config, _validate_leap_https_url

BASE_URL = "https://tcpvpn.com"
MAX_PAGE_BYTES = 4 * 1024 * 1024
MAX_ARCHIVE_BYTES = 512 * 1024
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 4 * 1024 * 1024
MAX_SERVERS = int(os.environ.get("TCPVPN_MAX_SERVERS", "500"))
TCPVPN_VPN_USER = os.environ.get("TCPVPN_VPN_USER", "").strip()
TCPVPN_VPN_PASS = os.environ.get("TCPVPN_VPN_PASS", "").strip()

_DOWNLOAD_RE = re.compile(r"https?://tcpvpn\.com/download-config/[^\s\"'<>]+", re.IGNORECASE)
_PAGE_LINK_RE = re.compile(r"https?://tcpvpn\.com/[A-Za-z0-9_./-]+", re.IGNORECASE)
_COUNTRY_PREFIXES = ("vpn-server-", "free-vpn-", "best-vpn-server-", "free-vpn-server-")


def _fetch_text(url: str, label: str, timeout_sec: float = 25.0) -> str:
    _validate_leap_https_url(url, label)
    resp = requests.get(url, headers=HEADERS, timeout=(8, timeout_sec), verify=True)
    resp.raise_for_status()
    _assert_safe_leap_response(resp, label)
    content = resp.content
    if len(content) > MAX_PAGE_BYTES:
        raise ValueError(f"{label} exceeded max size ({MAX_PAGE_BYTES} bytes)")
    return content.decode("utf-8", errors="ignore")


def list_tcpvpn_pages() -> list[str]:
    """Return deduplicated tcpvpn server-page URLs discovered from the homepage and continent pages."""
    pages = []
    seen = set()
    seed_urls = [BASE_URL + "/"]
    # First pass: collect continent/region hub pages from the homepage.
    hub_pages = []
    try:
        html_text = _fetch_text(BASE_URL + "/", "TCPVPN homepage")
    except Exception as exc:
        print(f"TCPVPN listing error (homepage): {exc}")
        html_text = ""
    for match in _PAGE_LINK_RE.finditer(html_text or ""):
        url = match.group(0).rstrip(".,)")
        lower = url.lower()
        if not any(token in lower for token in ("vpn-server", "free-vpn", "best-vpn-server", "continent", "africa")):
            continue
        if url in seen:
            continue
        seen.add(url)
        if any(token in lower for token in ("continent", "africa", "sgdo")):
            hub_pages.append(url)
        else:
            pages.append(url)
    # Second pass: collect country pages from each hub.
    for hub in hub_pages:
        try:
            hub_html = _fetch_text(hub, f"TCPVPN {hub}")
        except Exception as exc:
            print(f"TCPVPN listing error ({hub}): {exc}")
            continue
        for match in _PAGE_LINK_RE.finditer(hub_html or ""):
            url = match.group(0).rstrip(".,)")
            lower = url.lower()
            if not any(token in lower for token in ("vpn-server", "free-vpn", "best-vpn-server")):
                continue
            if url in seen:
                continue
            seen.add(url)
            pages.append(url)
    return pages


def _country_from_url(url: str) -> str:
    slug = url.rstrip("/").split("/")[-1].lower()
    for prefix in _COUNTRY_PREFIXES:
        if slug.startswith(prefix):
            slug = slug[len(prefix):]
            break
    slug = slug.replace("-", " ").replace("_", " ").strip()
    return slug.title() if slug else "Unknown"


def _fetch_profiles(url: str, page_url: str, timeout_sec: float = 30.0) -> list[tuple[str, str]]:
    """Download a tcpvpn config zip and return its .ovpn members as (name, text)."""
    _validate_leap_https_url(url, "TCPVPN download")
    resp = requests.get(url, headers={**HEADERS, "Referer": page_url}, timeout=(8, timeout_sec), verify=True)
    if resp.status_code != 200:
        return []
    _assert_safe_leap_response(resp, "TCPVPN download")
    if len(resp.content) > MAX_ARCHIVE_BYTES:
        return []
    members = []
    total_uncompressed = 0
    try:
        with zipfile.ZipFile(io.BytesIO(resp.content)) as archive:
            for info in archive.infolist():
                if info.is_dir() or not info.filename.lower().endswith(".ovpn"):
                    continue
                total_uncompressed += info.file_size
                if info.file_size > MAX_OVPN_BYTES or total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                    continue
                text = archive.read(info).decode("utf-8", errors="ignore")
                text = (
                    text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "").strip()
                    + "\n"
                )
                if not _looks_like_ovpn_config(text):
                    continue
                members.append((info.filename.rsplit("/", 1)[-1], text))
    except (zipfile.BadZipFile, OSError, ValueError):
        return []
    return members


def fetch_tcpvpn() -> list[dict]:
    """Collect TCPVPN free OpenVPN profiles from downloadable config zips."""
    candidates = []
    seen_endpoints = set()
    try:
        pages = list_tcpvpn_pages()
        if not pages:
            print("TCPVPN: no server pages found; skipping.")
            return candidates
        for page_url in pages:
            if len(candidates) >= MAX_SERVERS:
                break
            country = _country_from_url(page_url)
            try:
                page_html = _fetch_text(page_url, f"TCPVPN {page_url} listing")
            except Exception as exc:
                print(f"TCPVPN listing error ({page_url}): {exc}")
                continue
            download_urls = []
            seen_urls = set()
            for match in _DOWNLOAD_RE.finditer(page_html or ""):
                u = match.group(0)
                if u in seen_urls:
                    continue
                seen_urls.add(u)
                download_urls.append(u)
            for download_url in download_urls:
                if len(candidates) >= MAX_SERVERS:
                    break
                try:
                    profiles = _fetch_profiles(download_url, page_url)
                except Exception as exc:
                    print(f"TCPVPN download error ({download_url}): {exc}")
                    continue
                for _, ovpn_text in profiles:
                    if len(candidates) >= MAX_SERVERS:
                        break
                    host_match = REMOTE_RE.search(ovpn_text)
                    if not host_match:
                        continue
                    host = host_match.group(1).strip().lower()
                    try:
                        port = int(host_match.group(2))
                    except (TypeError, ValueError):
                        continue
                    if not host or not (1 <= port <= 65535):
                        continue
                    proto = host_match.group(3).lower() if host_match.group(3) else ""
                    if not proto:
                        proto = "udp"
                    proto = "tcp" if proto.startswith("tcp") else "udp"
                    ep_key = (host, port, proto)
                    if ep_key in seen_endpoints:
                        continue
                    seen_endpoints.add(ep_key)

                    requires_auth = bool(
                        re.search(r"(?im)^\s*(?:--)?auth-user-pass(?:\s|$)", ovpn_text)
                    )
                    has_creds = bool(TCPVPN_VPN_USER and TCPVPN_VPN_PASS)
                    candidates.append({
                        "speed_mbps": 0.0,
                        "ovpn_text": ovpn_text,
                        "country": country or "Unknown",
                        "country_code": "XX",
                        "source": "tcpvpn",
                        "username": TCPVPN_VPN_USER if (requires_auth and has_creds) else "",
                        "password": TCPVPN_VPN_PASS if (requires_auth and has_creds) else "",
                        "requires_auth": requires_auth,
                        "publishable": (not requires_auth) or has_creds,
                    })
        print(f"TCPVPN: collected {len(candidates)} OpenVPN profiles from {len(pages)} pages")
    except Exception as exc:
        print(f"TCPVPN Error: {exc}")
    return candidates
