"""TCPVPN free OpenVPN profile collector (tcpvpn.com).

Server list comes from the public tcpvpn.com country pages. Config files come
from local .ovpn files in ``tcpvpn_configs/`` (downloaded by hand from the site)
or, as a fallback, from the site's config generator endpoint.

Per-server accounts are read from, in order:
  1. env ``TCPVPN_ACCOUNTS_JSON`` (JSON object or list),
  2. file ``TCPVPN_ACCOUNTS_FILE`` (default ``tcpvpn_accounts.json``),
  3. env ``TCPVPN_VPN_USER`` / ``TCPVPN_VPN_PASS`` as a shared ``default`` account.

JSON object format: ``{"default": {"username": "...", "password": "..."},
"sg-svpn.tcpvpn.com": {"username": "...", "password": "..."}, "334": {...}}``.
JSON list format: ``[{"host": "sg-svpn.tcpvpn.com", "server_id": "334",
"username": "...", "password": "..."}]``.
"""

import json
import os
import re

import requests

from .config import HEADERS, MAX_OVPN_BYTES, REMOTE_RE
from .providers import _assert_safe_leap_response, _looks_like_ovpn_config, _validate_leap_https_url

TCPVPN_BASE_URL = "https://tcpvpn.com"
TCPVPN_MAX_PAGE_BYTES = 4 * 1024 * 1024
TCPVPN_MAX_SERVERS_LIMIT = int(os.environ.get("TCPVPN_MAX_SERVERS", "500"))
CONFIG_DIR = os.environ.get("TCPVPN_CONFIG_DIR", "tcpvpn_configs")
ACCOUNTS_FILE = os.environ.get("TCPVPN_ACCOUNTS_FILE", "tcpvpn_accounts.json")
DOWNLOAD_PORTS = [443, 1194, 143]

# Public config templates (same tcpvpn.com servers) used when no local config file exists
# and the site config generator is unavailable. Pinned to commits for stability.
_INSTA = "https://raw.githubusercontent.com/altafshkh/InstaVPN/08a8eb092b74234f67c89cef4cab920851d36e02/"
_EURO = "https://raw.githubusercontent.com/hossain-leads/eurovpn/448eea1e21de0bf0da6e588a4b9412c21cf0a5dd/"
TEMPLATE_URLS = [
    _INSTA + "HK-SVPN.tcpvpn.com-1194.ovpn",
    _INSTA + "NL5-SVPN.tcpvpn.com-1194.ovpn",
    _INSTA + "SG-SVPN.tcpvpn.com-1194.ovpn",
    _INSTA + "SG2-SVPN.tcpvpn.com-1194.ovpn",
    _INSTA + "SG3-SVPN.tcpvpn.com-1194.ovpn",
    _INSTA + "SG6-SVPN.tcpvpn.com-1194.ovpn",
    _INSTA + "UK3-SVPN.tcpvpn.com-1194.ovpn",
    _INSTA + "USA2.Miami-SVPN.tcpvpn.com-1194.ovpn",
    _INSTA + "USA2.NY-SVPN.tcpvpn.com-1194.ovpn",
    _EURO + "Bangladesh-SVPN.tcpvpn.com-443.ovpn",
    _EURO + "SG-SVPN.tcpvpn.com-443-TLS.ovpn",
    _EURO + "UAE-SVPN.tcpvpn.com-443.ovpn",
]

COUNTRY_HUBS = [
    TCPVPN_BASE_URL + "/vpn-server-continent-asia",
    TCPVPN_BASE_URL + "/free-vpn-server-continent-europe",
    TCPVPN_BASE_URL + "/free-vpn-server-continent-america",
    TCPVPN_BASE_URL + "/free-vpn-server-continent-australia",
    TCPVPN_BASE_URL + "/free-vpn-africa-server",
]
CREATE_POST_URL = TCPVPN_BASE_URL + "/create-secure-vpn-account"
DOWNLOAD_POST_URL = TCPVPN_BASE_URL + "/download-config/generate-config.php"
LOGIN_URL = TCPVPN_BASE_URL + "/login-point"
CREATE_URL_TEMPLATE = TCPVPN_BASE_URL + "/create-secure-vpn-account?server={code}"

_COUNTRY_LINK_RE = re.compile(r'href=["\']https://tcpvpn\.com/(vpn-server-[A-Za-z0-9_-]+)["\']', re.I)
_CREATE_LINK_RE = re.compile(r'href=["\']([^"\']*create[^"\']*account[^"\']*)["\']', re.I)
_DOWNLOAD_RE = re.compile(r"https?://tcpvpn\.com/download-config/[^\s\"'<>]+", re.IGNORECASE)


def _tcpvpn_fetch_text(url: str, label: str, timeout_sec: float = 25.0) -> str:
    _validate_leap_https_url(url, label)
    resp = requests.get(url, headers=HEADERS, timeout=(8, timeout_sec), verify=True)
    resp.raise_for_status()
    _assert_safe_leap_response(resp, label)
    content = resp.content
    if len(content) > TCPVPN_MAX_PAGE_BYTES:
        raise ValueError(f"{label} exceeded max size ({TCPVPN_MAX_PAGE_BYTES} bytes)")
    return content.decode("utf-8", errors="ignore")


def list_tcpvpn_pages() -> list[str]:
    """Return deduplicated tcpvpn country server-page URLs."""
    pages = []
    seen = set()
    for hub in COUNTRY_HUBS:
        try:
            hub_html = _tcpvpn_fetch_text(hub, f"TCPVPN {hub}")
        except Exception as exc:
            print(f"TCPVPN listing error ({hub}): {exc}")
            continue
        for match in _COUNTRY_LINK_RE.finditer(hub_html or ""):
            url = TCPVPN_BASE_URL + "/" + match.group(1)
            if url not in seen:
                seen.add(url)
                pages.append(url)
    return pages


def _visible_text(raw_html: str) -> str:
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw_html or "", flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def discover_servers() -> list[dict]:
    """Return [{'id','host','country','page'}] from tcpvpn country pages."""
    servers = []
    seen_ids = set()
    for page in list_tcpvpn_pages():
        try:
            page_html = _tcpvpn_fetch_text(page, f"TCPVPN {page}")
        except Exception as exc:
            print(f"TCPVPN listing error ({page}): {exc}")
            continue
        for match in re.finditer(
            r"(?is)<form[^>]*action=['\"]https://tcpvpn\.com/create-secure-vpn-account['\"][^>]*>\s*"
            r"<input[^>]*name=['\"]server['\"][^>]*value=['\"](\d+)['\"]",
            page_html or "",
        ):
            server_id = match.group(1)
            if server_id in seen_ids:
                continue
            context = (page_html or "")[max(0, match.start() - 2500):match.start()]
            host_match = re.search(r"IP VPN:\s*</strong>\s*([A-Za-z0-9.-]+)", context)
            host = host_match.group(1) if host_match else ""
            if not host:
                host_match = re.search(r"IP VPN[^A-Za-z0-9]+([A-Za-z0-9.-]+\.tcpvpn\.com)", context)
                host = host_match.group(1) if host_match else ""
            title_match = re.findall(r"<h3[^>]*>(.*?)</h3>", context, flags=re.S)
            country = _visible_text(title_match[-1]) if title_match else ""
            if not host:
                continue
            seen_ids.add(server_id)
            servers.append({"id": server_id, "host": host, "country": country, "page": page})
    return servers


def _parse_accounts_payload(payload) -> dict:
    accounts = {}

    def add(key, username, password):
        key = str(key or "").strip().lower()
        username = str(username or "").strip()
        password = str(password or "").strip()
        if key and username and password:
            accounts[key] = (username, password)

    if isinstance(payload, dict):
        items = payload.get("accounts") if isinstance(payload.get("accounts"), list) else None
        if items is not None:
            payload = items
        else:
            for key, value in payload.items():
                if isinstance(value, dict):
                    add(key, value.get("username"), value.get("password"))
        return accounts
    if isinstance(payload, list):
        for item in payload:
            if not isinstance(item, dict):
                continue
            username, password = item.get("username"), item.get("password")
            host = str(item.get("host") or "").strip().lower()
            server_id = str(item.get("server_id") or "").strip()
            if host:
                add(host, username, password)
            if server_id:
                add("id:" + server_id, username, password)
            if not host and not server_id:
                add("default", username, password)
    return accounts


def _load_accounts() -> dict:
    accounts = {}
    raw = os.environ.get("TCPVPN_ACCOUNTS_JSON", "").strip()
    if raw:
        try:
            accounts.update(_parse_accounts_payload(json.loads(raw)))
        except Exception as exc:
            print(f"TCPVPN accounts JSON error: {exc}")
    try:
        with open(ACCOUNTS_FILE, "r", encoding="utf-8") as fh:
            accounts.update(_parse_accounts_payload(json.load(fh)))
    except FileNotFoundError:
        pass
    except Exception as exc:
        print(f"TCPVPN accounts file error: {exc}")
    user = os.environ.get("TCPVPN_VPN_USER", "").strip()
    password = os.environ.get("TCPVPN_VPN_PASS", "").strip()
    if user and password and "default" not in accounts:
        accounts["default"] = (user, password)
    return accounts


def _creds_for(accounts: dict, host: str, server_id: str = "") -> tuple[str, str]:
    for key in (host.strip().lower(), ("id:" + server_id) if server_id else "", "default"):
        if key and key in accounts:
            return accounts[key]
    return "", ""


def _load_local_profiles() -> list[tuple[str, str]]:
    profiles = []
    try:
        entries = sorted(os.listdir(CONFIG_DIR))
    except FileNotFoundError:
        return profiles
    except Exception as exc:
        print(f"TCPVPN config dir error: {exc}")
        return profiles
    for name in entries:
        if not name.lower().endswith(".ovpn"):
            continue
        path = os.path.join(CONFIG_DIR, name)
        try:
            if os.path.getsize(path) > MAX_OVPN_BYTES:
                continue
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except Exception as exc:
            print(f"TCPVPN config read error ({name}): {exc}")
            continue
        text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "").strip() + "\n"
        if not _looks_like_ovpn_config(text):
            continue
        profiles.append((name.rsplit("/", 1)[-1], text))
    return profiles


def _load_template_profiles() -> list[tuple[str, str]]:
    profiles = []
    for url in TEMPLATE_URLS:
        try:
            resp = requests.get(url, headers=HEADERS, timeout=(8, 25), verify=True)
            if resp.status_code != 200 or len(resp.content) > MAX_OVPN_BYTES:
                continue
            text = resp.content.decode("utf-8", errors="ignore")
        except Exception as exc:
            print(f"TCPVPN template error ({url.rsplit('/', 1)[-1]}): {exc}")
            continue
        text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "").strip() + "\n"
        if not _looks_like_ovpn_config(text):
            continue
        profiles.append((url.rsplit("/", 1)[-1], text))
    return profiles


def _download_generated_config(server: dict) -> tuple[str, str]:
    """POST the site config generator. Returns (ovpn_text, error)."""
    last_error = ""
    for port in DOWNLOAD_PORTS:
        try:
            resp = requests.post(
                DOWNLOAD_POST_URL,
                data={
                    "server": server["host"],
                    "nama": server["host"],
                    "port": str(port),
                    "downloadconfig": "",
                },
                headers={**HEADERS, "Referer": CREATE_POST_URL},
                timeout=25,
                verify=True,
            )
        except Exception as exc:
            last_error = f"request_error:{str(exc)[:80]}"
            continue
        if resp.status_code != 200:
            last_error = f"HTTP {resp.status_code}"
            continue
        text = resp.content.decode("utf-8", errors="ignore")
        text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "").strip() + "\n"
        if _looks_like_ovpn_config(text):
            return text, ""
        last_error = "not_ovpn"
    return "", "FAIL:download:" + (last_error or "unknown")


def _endpoint_from_text(text: str):
    host_match = REMOTE_RE.search(text)
    if not host_match:
        return None
    host = host_match.group(1).strip().lower()
    try:
        port = int(host_match.group(2))
    except (TypeError, ValueError):
        return None
    if not host or not (1 <= port <= 65535):
        return None
    proto = host_match.group(3).lower() if host_match.group(3) else ""
    proto = "tcp" if proto.startswith("tcp") else "udp"
    return host, port, proto


def fetch_tcpvpn() -> list[dict]:
    """Collect TCPVPN OpenVPN profiles using local configs or the site generator."""
    candidates = []
    seen_endpoints = set()
    try:
        servers = discover_servers()
        by_host = {s["host"].strip().lower(): s for s in servers}
        accounts = _load_accounts()
        print(f"TCPVPN: discovered {len(servers)} server(s), {len(accounts)} account key(s).")

        profile_list = []  # (name, text, server_or_none)
        source_profiles = _load_local_profiles()
        source_label = f"local config file(s) from {CONFIG_DIR}/"
        if not source_profiles:
            source_profiles = _load_template_profiles()
            source_label = "public tcpvpn config templates"
        if source_profiles:
            print(f"TCPVPN: using {len(source_profiles)} {source_label}")
            for name, text in source_profiles:
                endpoint = _endpoint_from_text(text)
                server = by_host.get(endpoint[0]) if endpoint else None
                profile_list.append((name, text, server))
        else:
            for server in servers:
                if len(profile_list) >= TCPVPN_MAX_SERVERS_LIMIT:
                    break
                text, error = _download_generated_config(server)
                if text:
                    profile_list.append((server["host"], text, server))
                elif error:
                    print(f"TCPVPN config download failed ({server['host']}): {error}")

        for name, ovpn_text, server in profile_list:
            if len(candidates) >= TCPVPN_MAX_SERVERS_LIMIT:
                break
            endpoint = _endpoint_from_text(ovpn_text)
            if not endpoint:
                continue
            host, port, proto = endpoint
            ep_key = (host, port, proto)
            if ep_key in seen_endpoints:
                continue
            seen_endpoints.add(ep_key)

            server_id = server["id"] if server else ""
            country = server["country"] if server else ""
            requires_auth = bool(
                re.search(r"(?im)^\s*(?:--)?auth-user-pass(?:\s|$)", ovpn_text)
            )
            username, password = _creds_for(accounts, host, server_id)
            has_creds = bool(username and password)
            candidates.append({
                "speed_mbps": 0.0,
                "ovpn_text": ovpn_text,
                "country": country or "Unknown",
                "country_code": "XX",
                "source": "tcpvpn",
                "username": username if (requires_auth and has_creds) else "",
                "password": password if (requires_auth and has_creds) else "",
                "requires_auth": requires_auth,
                "publishable": (not requires_auth) or has_creds,
            })
        print(f"TCPVPN: collected {len(candidates)} OpenVPN profiles from {len(servers)} servers")
    except Exception as exc:
        print(f"TCPVPN Error: {exc}")
    return candidates
