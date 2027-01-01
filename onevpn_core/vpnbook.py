"""VPNBook free OpenVPN profile collector (vpnbook.com)."""

import json
import re
import requests

from .config import HEADERS, MAX_OVPN_BYTES, REMOTE_RE
from .net import normalize_country_code
from .providers import _assert_safe_leap_response, _looks_like_ovpn_config, _validate_leap_https_url

PAGE_URL = "https://www.vpnbook.com/freevpn/openvpn"
API_URL = "https://www.vpnbook.com/api/openvpn"
PROTOCOLS = ("tcp443", "tcp80", "udp53", "udp25000")
VPNBOOK_MAX_PAGE_BYTES = 2 * 1024 * 1024
VPNBOOK_MAX_SERVERS_LIMIT = 100

_CREDS_RE = re.compile(
    r"Username:\s*([A-Za-z0-9_.-]+)\.\s*Password:\s*([A-Za-z0-9_.-]+)\."
)
_SERVER_OBJECT_RE = re.compile(r'\{[^{}]*?"hostname"\s*:\s*"[^"]+"[^{}]*\}')


def _vpnbook_fetch_text(url: str, label: str, timeout_sec: float = 25.0) -> str:
    _validate_leap_https_url(url, label)
    resp = requests.get(url, headers=HEADERS, timeout=(8, timeout_sec), verify=True)
    resp.raise_for_status()
    _assert_safe_leap_response(resp, label)
    content = resp.content
    if len(content) > VPNBOOK_MAX_PAGE_BYTES:
        raise ValueError(f"{label} exceeded max size ({VPNBOOK_MAX_PAGE_BYTES} bytes)")
    return content.decode("utf-8", errors="ignore")


def _parse_credentials(page_html: str) -> tuple[str, str]:
    match = _CREDS_RE.search(page_html or "")
    if not match:
        return "", ""
    return match.group(1), match.group(2)


def _parse_servers(page_html: str) -> list[dict]:
    """Extract the embedded VPNBook server list from the Next.js flight payload."""
    unescaped = (page_html or "").replace('\\"', '"')
    servers = []
    seen_ids = set()
    for match in _SERVER_OBJECT_RE.finditer(unescaped):
        try:
            obj = json.loads(match.group(0))
        except (ValueError, TypeError):
            continue
        if not isinstance(obj, dict):
            continue
        hostname = str(obj.get("hostname") or "").strip()
        server_id = str(obj.get("id") or hostname).strip()
        if not re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", hostname):
            continue
        if not server_id or server_id in seen_ids:
            continue
        seen_ids.add(server_id)
        servers.append({
            "id": server_id,
            "hostname": hostname,
            "country": str(obj.get("countryName") or "Unknown").strip() or "Unknown",
            "country_code": normalize_country_code(str(obj.get("countryCode") or "")),
        })
    return servers


def _fetch_profile(hostname: str, protocol: str, timeout_sec: float = 25.0) -> str | None:
    _validate_leap_https_url(API_URL, "VPNBook api")
    resp = requests.get(
        API_URL,
        params={"hostname": hostname, "protocol": protocol},
        headers=HEADERS,
        timeout=(8, timeout_sec),
        verify=True,
    )
    if resp.status_code != 200:
        return None
    _assert_safe_leap_response(resp, "VPNBook api")
    if len(resp.content) > MAX_OVPN_BYTES:
        return None
    text = (
        resp.text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "").strip()
        + "\n"
    )
    if not _looks_like_ovpn_config(text):
        return None
    return text


def fetch_vpnbook():
    """Collect public VPNBook OpenVPN profiles (servers x protocols) with shared free credentials."""
    candidates = []
    try:
        page_html = _vpnbook_fetch_text(PAGE_URL, "VPNBook listing")
        username, password = _parse_credentials(page_html)
        if not username or not password:
            print("VPNBook: could not find public credentials on the page; skipping.")
            return candidates
        servers = _parse_servers(page_html)
        if not servers:
            print("VPNBook: no servers found on the page; skipping.")
            return candidates

        for server in servers:
            if len(candidates) >= VPNBOOK_MAX_SERVERS_LIMIT:
                break
            for protocol in PROTOCOLS:
                if len(candidates) >= VPNBOOK_MAX_SERVERS_LIMIT:
                    break
                try:
                    ovpn_text = _fetch_profile(server["hostname"], protocol)
                except Exception as exc:
                    print(f"VPNBook download error ({server['hostname']}/{protocol}): {exc}")
                    continue
                if not ovpn_text or not REMOTE_RE.search(ovpn_text):
                    continue
                requires_auth = bool(
                    re.search(r"(?im)^\s*(?:--)?auth-user-pass(?:\s|$)", ovpn_text)
                )
                candidates.append({
                    "speed_mbps": 0.0,
                    "ovpn_text": ovpn_text,
                    "country": server["country"],
                    "country_code": server["country_code"],
                    "source": "vpnbook",
                    "username": username if requires_auth else "",
                    "password": password if requires_auth else "",
                    "requires_auth": requires_auth,
                    "publishable": True,
                })

        print(f"VPNBook: collected {len(candidates)} OpenVPN profiles")
    except Exception as exc:
        print(f"VPNBook Error: {exc}")
    return candidates
