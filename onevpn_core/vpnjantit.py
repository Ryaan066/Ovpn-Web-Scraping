"""VPNJantit free OpenVPN profile collector (vpnjantit.com)."""

import html
import io
import os
import re
import zipfile
import requests

from .config import HEADERS, MAX_OVPN_BYTES, REMOTE_RE
from .net import normalize_country_code
from .providers import _assert_safe_leap_response, _looks_like_ovpn_config, _validate_leap_https_url

BASE_URL = "https://www.vpnjantit.com"
CATALOG_PATHS = (
    "free-openvpn-7-days",
    "free-openvpn-port-443",
    "free-openvpn-port-53",
)
ZIP_URL_TEMPLATE = BASE_URL + "/download-openvpn.php?server={code}"
VPNJANTIT_MAX_PAGE_BYTES = 4 * 1024 * 1024
MAX_ARCHIVE_BYTES = 512 * 1024
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 2 * 1024 * 1024
VPNJANTIT_MAX_SERVERS_LIMIT = int(os.environ.get("VPNJANTIT_MAX_SERVERS", "200"))

_CARD_SPLIT_RE = re.compile(r'<div\s+class="col-lg-3\s+col-md-6">', re.IGNORECASE)
_CODE_RE = re.compile(r"download-openvpn\.php\?server=([A-Za-z0-9]+)")
_COUNTRY_ALT_RE = re.compile(r"""<img[^>]*src=['"]/assets/bendera/[^'"]+['"][^>]*alt=['"]([^'"]+)['"]""", re.IGNORECASE)
_ACTIVE_DAYS_RE = re.compile(r"Active\s*(?:Period:\s*)?(\d+)\s*Days", re.IGNORECASE)


def _vpnjantit_fetch_text(url: str, label: str, timeout_sec: float = 25.0) -> str:
    _validate_leap_https_url(url, label)
    resp = requests.get(url, headers=HEADERS, timeout=(8, timeout_sec), verify=True)
    resp.raise_for_status()
    _assert_safe_leap_response(resp, label)
    content = resp.content
    if len(content) > VPNJANTIT_MAX_PAGE_BYTES:
        raise ValueError(f"{label} exceeded max size ({VPNJANTIT_MAX_PAGE_BYTES} bytes)")
    return content.decode("utf-8", errors="ignore")


def _parse_catalog_page(page_html: str) -> list[dict]:
    """Extract free OpenVPN server cards from a VPNJantit listing page."""
    servers = []
    seen = set()
    for block in _CARD_SPLIT_RE.split(page_html or "")[1:]:
        code_match = _CODE_RE.search(block)
        if not code_match:
            continue
        code = code_match.group(1).strip()
        if not code or code.lower().startswith("premi"):
            continue
        if code in seen:
            continue
        country_match = _COUNTRY_ALT_RE.search(block)
        country = html.unescape(country_match.group(1)).strip() if country_match else "Unknown"
        days_match = _ACTIVE_DAYS_RE.search(block)
        active_days = int(days_match.group(1)) if days_match else 0
        seen.add(code)
        servers.append({
            "code": code,
            "hostname": f"{code}.vpnjantit.com",
            "country": country or "Unknown",
            "country_code": "XX",
            "active_days": active_days,
        })
    return servers


def list_vpnjantit_servers() -> list[dict]:
    """Return the deduplicated free OpenVPN server catalog from VPNJantit category pages."""
    servers = []
    seen = set()
    for path in CATALOG_PATHS:
        try:
            page_html = _vpnjantit_fetch_text(f"{BASE_URL}/{path}", f"VPNJantit {path} listing")
        except Exception as exc:
            print(f"VPNJantit listing error ({path}): {exc}")
            continue
        for server in _parse_catalog_page(page_html):
            if server["code"] in seen:
                continue
            seen.add(server["code"])
            servers.append(server)
            if len(servers) >= VPNJANTIT_MAX_SERVERS_LIMIT:
                return servers
    return servers


def _select_profile(members: list[tuple[str, str]]) -> tuple[str, str] | None:
    """Pick one .ovpn profile per server, preferring UDP 1194 then TCP 1194."""
    ordered = sorted(members, key=lambda item: item[0])
    for needle in ("-udp-1194.ovpn", "-tcp-1194.ovpn", "-udp-", "-tcp-"):
        for name, text in ordered:
            if needle in name.lower():
                return name, text
    return ordered[0] if ordered else None


def _fetch_profiles(code: str, timeout_sec: float = 30.0) -> list[tuple[str, str]]:
    url = ZIP_URL_TEMPLATE.format(code=code)
    _validate_leap_https_url(url, "VPNJantit download")
    resp = requests.get(url, headers=HEADERS, timeout=(8, timeout_sec), verify=True)
    if resp.status_code != 200:
        return []
    _assert_safe_leap_response(resp, "VPNJantit download")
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


def fetch_vpnjantit() -> list[dict]:
    """Collect VPNJantit free OpenVPN profiles that use the shared provisioned free account."""
    candidates = []
    username = os.environ.get("VPNJANTIT_USERNAME", "").strip()
    password = os.environ.get("VPNJANTIT_PASSWORD", "").strip()
    if not username or not password:
        print("VPNJantit: missing VPNJANTIT_USERNAME/VPNJANTIT_PASSWORD; skipping.")
        return candidates
    try:
        servers = list_vpnjantit_servers()
        if not servers:
            print("VPNJantit: no servers found in catalog pages; skipping.")
            return candidates
        for server in servers:
            if len(candidates) >= VPNJANTIT_MAX_SERVERS_LIMIT:
                break
            try:
                profiles = _fetch_profiles(server["code"])
            except Exception as exc:
                print(f"VPNJantit download error ({server['code']}): {exc}")
                continue
            selected = _select_profile(profiles)
            if not selected:
                continue
            _, ovpn_text = selected
            if not REMOTE_RE.search(ovpn_text):
                continue
            requires_auth = bool(
                re.search(r"(?im)^\s*(?:--)?auth-user-pass(?:\s|$)", ovpn_text)
            )
            candidates.append({
                "speed_mbps": 0.0,
                "ovpn_text": ovpn_text,
                "country": server["country"],
                "country_code": normalize_country_code(server["country_code"]),
                "source": "vpnjantit",
                "username": username if requires_auth else "",
                "password": password if requires_auth else "",
                "requires_auth": requires_auth,
                "publishable": True,
            })
        print(f"VPNJantit: collected {len(candidates)} OpenVPN profiles from {len(servers)} servers")
    except Exception as exc:
        print(f"VPNJantit Error: {exc}")
    return candidates
