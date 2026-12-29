"""Registry of public .ovpn sources and lightweight collectors.

Each source has a key, a status (active / fallback / pending) and a kind that
tells the pipeline how to collect its .ovpn entries:

* ``ipspeed``    - handled by the existing browser pipeline (Cloudflare).
* ``vpngate``    - public CSV API with base64-encoded OpenVPN profiles.
* ``github_tree``- files listed through the GitHub tree API, downloaded from
                   raw.githubusercontent.com.
* ``html_scan``  - plain HTTPS page scan for links that point to ``.ovpn``.
* ``coopvpn``    - LEAP/Menshen API: builds .ovpn files from healthy gateways
                   and a short-lived anonymous client certificate.
* ``pending``    - known source without a public direct feed. It is listed
                   for completeness and logs a note when selected.
"""

from __future__ import annotations

import base64
import csv
import re
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import quote, unquote, urljoin, urlsplit

import requests

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

_LINK_RE = re.compile(r"""(?:href|src)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_BAD_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(frozen=True)
class SourceSpec:
    key: str
    label: str
    status: str  # active | fallback | pending
    kind: str  # ipspeed | vpngate | github_tree | html_scan | pending
    description: str
    url: str = ""
    pages: tuple[str, ...] = ()
    repos: tuple[tuple[str, str, str], ...] = ()  # (owner/repo, branch hint, path prefix)
    note: str = ""


@dataclass
class SourceEntry:
    source: str
    country: str
    filename: str
    url: str
    subdir: str = ""
    content: bytes | None = None


# Registry order matches the overview: active sources first, then fallbacks.
SOURCES: dict[str, SourceSpec] = {
    # ------------------------------------------------------------ active
    "autoovpn": SourceSpec(
        key="autoovpn",
        label="AutoOVPN",
        status="active",
        kind="github_tree",
        description="Auto-generated OpenVPN list from the 9xN/auto-ovpn GitHub project.",
        repos=(("9xN/auto-ovpn", "main", "configs"),),
    ),
    "vpngate": SourceSpec(
        key="vpngate",
        label="VPNGate",
        status="active",
        kind="vpngate",
        description="Public CSV/API source with embedded OpenVPN profile data from the VPN Gate academic project.",
        url="https://www.vpngate.net/api/iphone/",
    ),
    "ipspeed": SourceSpec(
        key="ipspeed",
        label="IPSpeed",
        status="active",
        kind="ipspeed",
        description="Public IPSpeed feed (Cloudflare-protected, downloaded through the UC Mode browser).",
        url="https://ipspeed.info/free-openvpn.php",
    ),
    "zoult": SourceSpec(
        key="zoult",
        label="ZoultOVPN",
        status="active",
        kind="github_tree",
        description="Zoult/.ovpn GitHub archive of free OpenVPN profiles.",
        repos=(("Zoult/.ovpn", "main", ""),),
    ),
    "cynegeirus": SourceSpec(
        key="cynegeirus",
        label="CynegeirusOVPN",
        status="active",
        kind="github_tree",
        description="cynegeirus/public-openvpn-servers GitHub archive of OpenVPN profiles.",
        repos=(("cynegeirus/public-openvpn-servers", "main", ""),),
    ),
    "uploadovpn": SourceSpec(
        key="uploadovpn",
        label="UploadOVPN",
        status="active",
        kind="pending",
        description="UploadOVPN feed.",
        note="No stable public endpoint was found for UploadOVPN. Nothing to fetch.",
    ),
    "mytaditya": SourceSpec(
        key="mytaditya",
        label="MYTAdityaOVPN",
        status="active",
        kind="github_tree",
        description="MYTAditya/OVPN-Collection GitHub archive of OpenVPN profiles.",
        repos=(("MYTAditya/OVPN-Collection", "main", ""),),
    ),
    # --------------------------------------------- configured and fallback
    "vpnbook": SourceSpec(
        key="vpnbook",
        label="VPNBook",
        status="fallback",
        kind="html_scan",
        description="Small official source with a limited number of public OpenVPN profiles.",
        pages=("https://www.vpnbook.com/freevpn/openvpn",),
    ),
    "riseup": SourceSpec(
        key="riseup",
        label="RiseupVPN",
        status="fallback",
        kind="pending",
        description="Public LEAP/Bitmask gateway metadata used to build temporary OpenVPN profiles from the official Riseup API.",
        url="https://api.riseup.net/provider.json",
        note="Riseup profiles need a per-user client certificate from a Riseup account. Use the official Riseup VPN app.",
    ),
    "coopvpn": SourceSpec(
        key="coopvpn",
        label="CoopVPN",
        status="fallback",
        kind="coopvpn",
        description="Official anonymous LEAP API; healthy beta gateways are imported with short-lived credentials.",
        url="https://beta.coopvpn.net",
        note="Profiles are built from the LEAP API with a short-lived anonymous client certificate. Use --overwrite to get a fresh certificate.",
    ),
    "freeopenvpn": SourceSpec(
        key="freeopenvpn",
        label="FreeOpenVPN",
        status="fallback",
        kind="pending",
        description="Public OpenVPN profile pool used as fallback coverage.",
        url="https://freeopenvpn.org/",
        note="freeopenvpn.org now redirects to IPSpeed. Use the 'ipspeed' source instead.",
    ),
    "freevpnme": SourceSpec(
        key="freevpnme",
        label="FreeVPN.me",
        status="fallback",
        kind="html_scan",
        description="Small public source used as an extra profile pool.",
        pages=("https://freevpn.me/",),
    ),
    "opentunnel": SourceSpec(
        key="opentunnel",
        label="OpenTunnel",
        status="fallback",
        kind="html_scan",
        description="Country and temporary-server source imported for broader coverage.",
        pages=("https://opentunnel.net/",),
    ),
    "vpnjantit": SourceSpec(
        key="vpnjantit",
        label="VPN Jantit",
        status="fallback",
        kind="html_scan",
        description="Temporary public OpenVPN profiles used when direct profiles are available.",
        pages=("https://sql2.vpnjantit.com/free-openvpn-7-days",),
    ),
    "tcpvpn": SourceSpec(
        key="tcpvpn",
        label="TcpVPN",
        status="fallback",
        kind="html_scan",
        description="Temporary public OpenVPN profiles used when direct profiles are available.",
        pages=("https://tcpvpn.com/free-vpn-server-continent-asia",),
    ),
    "hidessh": SourceSpec(
        key="hidessh",
        label="HideSSH",
        status="fallback",
        kind="html_scan",
        description="Temporary public OpenVPN profiles imported only when direct downloadable configs are available.",
        pages=("https://www.hidessh.com/",),
    ),
    "serverssh": SourceSpec(
        key="serverssh",
        label="ServerSSH",
        status="fallback",
        kind="html_scan",
        description="Temporary public OpenVPN profiles imported only when direct downloadable configs are available.",
        pages=("https://www.serverssh.net/",),
    ),
    "computerandmobile": SourceSpec(
        key="computerandmobile",
        label="ComputerAndMobile",
        status="fallback",
        kind="html_scan",
        description="Small public OpenVPN source used as additional Asia-region coverage.",
        pages=(
            "https://vpn.computerandmobile.com/free-vpn-servers-list/",
            "https://vpn.computerandmobile.com/get-free-openvpn-servers-in-singapore/",
            "https://vpn.computerandmobile.com/japan-free-vpn-server-for-openvpn/",
            "https://vpn.computerandmobile.com/openvpn-korea-vpn-server/",
            "https://vpn.computerandmobile.com/connect-openvpn-server/",
        ),
    ),
    "github_archives": SourceSpec(
        key="github_archives",
        label="GitHub archives",
        status="fallback",
        kind="github_tree",
        description="tain03/ovpn and similar .ovpn archives used as fallback pools.",
        repos=(
            ("tain03/ovpn", "main", ""),
            ("lowflowgyt/vpn-config-files", "main", ""),
            ("AbdulAlimMahir/OpenVPN-Profiles", "main", ""),
            ("ayaz345/.ovpn-Configs", "main", ""),
            ("maxpankov/OpenVPN-Profiles", "main", ""),
            ("AlexSwanRu/ovpn", "main", ""),
            ("gr33n37/ovpn", "main", ""),
        ),
    ),
}


def resolve_sources(
    names: Iterable[str], include_fallback: bool = False
) -> list[SourceSpec]:
    """Turn source names (or ``all`` / ``fallback``) into SourceSpec objects."""
    wanted = [str(n).strip().lower() for n in names if n and str(n).strip()]
    if not wanted or "all" in wanted:
        chosen = [
            spec
            for spec in SOURCES.values()
            if spec.status == "active" or (include_fallback and spec.status == "fallback")
        ]
    else:
        keys: list[str] = []
        for name in wanted:
            if name == "fallback":
                keys.extend(
                    key for key, spec in SOURCES.items() if spec.status == "fallback"
                )
            elif name in SOURCES:
                keys.append(name)
            else:
                raise ValueError(
                    f"Unknown source {name!r}. Use 'all', 'fallback' or one of: "
                    f"{', '.join(SOURCES)}"
                )
        if "github_archives" in keys and include_fallback is False:
            pass
        # Keep registry order and drop duplicates.
        chosen = [
            spec for key, spec in SOURCES.items() if key in set(keys)
        ]
    return chosen


# --------------------------------------------------------------------- helpers
def _safe_part(text: str, max_len: int = 70) -> str:
    cleaned = _BAD_CHARS_RE.sub("_", (text or "").strip()).strip("._-")
    if not cleaned:
        cleaned = "config"
    if not cleaned[0].isalnum():
        cleaned = "c" + cleaned
    return cleaned[:max_len]


def _make_filename(parts: Iterable[str]) -> str:
    """Build a safe file name that ends with ``.ovpn``."""
    pieces = [_safe_part(p) for p in parts if p]
    if not pieces:
        pieces = ["config"]
    body = "__".join(pieces)[:94]
    if not body.endswith(".ovpn"):
        body = body + ".ovpn"
    return body


def _dedupe(entries: list[SourceEntry]) -> list[SourceEntry]:
    seen: dict[str, int] = {}
    for entry in entries:
        count = seen.get(entry.filename, 0)
        seen[entry.filename] = count + 1
        if count:
            stem = entry.filename[:-5]
            entry.filename = f"{stem[:85]}_{count}.ovpn"
    return entries


def _session(proxy_url: str = "") -> requests.Session:
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
    if proxy_url:
        session.proxies.update({"http": proxy_url, "https": proxy_url})
    return session


# --------------------------------------------------------------- collectors
def _collect_vpngate(
    spec: SourceSpec, session: requests.Session, timeout: float
) -> list[SourceEntry]:
    response = session.get(spec.url, timeout=timeout)
    if response.status_code != 200:
        raise RuntimeError(f"VPNGate API returned HTTP {response.status_code}")
    text = response.content.decode("utf-8", errors="replace")
    rows = csv.reader(
        line for line in text.splitlines() if line and line[0] not in "*#"
    )
    entries: list[SourceEntry] = []
    for fields in rows:
        if len(fields) < 15:
            continue
        host, ip = fields[0].strip(), fields[1].strip()
        country = fields[5].strip() or fields[6].strip() or "Unknown"
        encoded = fields[14].strip()
        if not ip or not encoded:
            continue
        try:
            padded = encoded + "=" * (-len(encoded) % 4)
            content = base64.b64decode(padded)
        except Exception:
            continue
        if not content.strip():
            continue
        filename = _make_filename(["vpngate", ip, host])
        entries.append(
            SourceEntry(
                source=spec.key,
                country=country,
                filename=filename,
                url=f"vpngate://{ip}/{filename}",
                content=content,
            )
        )
    return _dedupe(entries)


def _github_headers(token: str = "") -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _github_tree(
    repo: str,
    branch_hint: str,
    prefix: str,
    session: requests.Session,
    timeout: float,
    token: str,
) -> tuple[str, list[str]] | None:
    """Return (branch, all blob paths) for one repository, or None."""
    branches = [branch_hint] if branch_hint else []
    for extra in ("main", "master"):
        if extra not in branches:
            branches.append(extra)

    for branch in branches:
        api_url = f"https://api.github.com/repos/{repo}/git/trees/{quote(branch)}?recursive=1"
        try:
            response = session.get(api_url, headers=_github_headers(token), timeout=timeout)
        except requests.RequestException:
            return None
        if response.status_code == 200:
            try:
                data = response.json()
            except ValueError:
                return None
            paths: list[str] = []
            for item in data.get("tree") or []:
                if not isinstance(item, dict) or item.get("type") != "blob":
                    continue
                path = str(item.get("path") or "")
                if not path.lower().endswith(".ovpn"):
                    continue
                if prefix and not path.startswith(prefix.rstrip("/") + "/"):
                    continue
                paths.append(path)
            return branch, paths
        if response.status_code in (404, 409, 422):
            continue
        # Rate limit, auth or server error: stop probing this repo.
        return None
    return None


def _collect_github_tree(
    spec: SourceSpec,
    session: requests.Session,
    timeout: float,
    token: str,
    log: Any,
) -> list[SourceEntry]:
    multi = len(spec.repos) > 1
    entries: list[SourceEntry] = []
    for repo, branch_hint, prefix in spec.repos:
        result = _github_tree(repo, branch_hint, prefix, session, timeout, token)
        if result is None:
            if log is not None:
                log.warning(
                    "%s: repository %s is not reachable (missing, private or API limit).",
                    spec.label,
                    repo,
                )
            continue
        branch, paths = result
        if log is not None:
            log.info("%s: %s has %d .ovpn file(s).", spec.label, repo, len(paths))
        repo_tag = repo.replace("/", "_")
        for path in paths:
            rel = path
            if prefix and rel.startswith(prefix.rstrip("/") + "/"):
                rel = rel[len(prefix.rstrip("/") + "/") :]
            raw_url = (
                f"https://raw.githubusercontent.com/{repo}/{quote(branch, safe='')}/"
                f"{quote(path, safe='/')}"
            )
            stem_parts = [seg for seg in rel[:-5].split("/") if seg]
            name_parts = ([repo_tag] if multi else []) + stem_parts
            filename = _make_filename(name_parts)
            country = "Unknown"
            if len(stem_parts) >= 2:
                country = stem_parts[0]
            else:
                tail = stem_parts[-1] if stem_parts else ""
                match = re.search(r"_([A-Z]{2})$", tail)
                if match:
                    country = match.group(1)
            entries.append(
                SourceEntry(
                    source=spec.key,
                    country=country,
                    filename=filename,
                    url=raw_url,
                    subdir=repo_tag if multi else "",
                )
            )
    return _dedupe(entries)


def _ovpn_path_from_url(url: str) -> str | None:
    """Pick the .ovpn path part of a link (path or query value)."""
    parts = urlsplit(url)
    decoded_path = unquote(parts.path)
    if decoded_path.lower().endswith(".ovpn"):
        return decoded_path
    for piece in unquote(parts.query).replace("&", ";").split(";"):
        if "=" not in piece:
            continue
        value = piece.split("=", 1)[1]
        if value.lower().endswith(".ovpn"):
            return value
    return None


def _extract_inline_blocks(text: str) -> str:
    """Keep the <ca>, <cert> and <key> blocks from a LEAP credential response."""
    blocks: list[str] = []
    for tag in ("ca", "cert", "key"):
        match = re.search(
            rf"<{tag}>\s*(.*?)\s*</{tag}>", text or "", re.DOTALL | re.IGNORECASE
        )
        if not match:
            continue
        body = match.group(1).strip()
        if body:
            blocks.append(f"<{tag}>\n{body}\n</{tag}>")
    return "\n".join(blocks)


def _build_coopvpn_profile(
    gateway: dict[str, Any],
    openvpn_cfg: dict[str, Any],
    credentials: str,
) -> str:
    """Build a client .ovpn file from a LEAP gateway and anonymous credentials."""
    host = str(gateway.get("ip_addr") or gateway.get("host") or "").strip()
    port = str(gateway.get("port") or "").strip()
    transport = str(gateway.get("transport") or "udp").strip().lower()
    if transport not in ("tcp", "udp", "tcp4", "udp4", "tcp6", "udp6"):
        transport = "udp"
    dev = str(openvpn_cfg.get("dev") or "tun").strip() or "tun"
    auth = str(openvpn_cfg.get("auth") or "SHA512").strip()
    data_ciphers = str(
        openvpn_cfg.get("data-ciphers") or openvpn_cfg.get("cipher") or "AES-256-GCM"
    ).strip()

    lines = [
        "client",
        f"dev {dev}",
        f"proto {transport}",
        f"remote {host} {port}",
        "remote-cert-tls server",
        "resolv-retry infinite",
        "nobind",
        "persist-key",
        "persist-tun",
        f"auth {auth}",
        f"data-ciphers {data_ciphers}",
    ]
    for key in ("tls-cipher", "tls-version-min"):
        value = str(openvpn_cfg.get(key) or "").strip()
        if value:
            lines.append(f"{key} {value}")
    keepalive = str(openvpn_cfg.get("keepalive") or "").strip()
    if keepalive:
        lines.append(f"keepalive {keepalive}")
    lines.extend(["verb 3", credentials])
    return "\n".join(lines) + "\n"


def _collect_coopvpn(
    spec: SourceSpec, session: requests.Session, timeout: float, log: Any
) -> list[SourceEntry]:
    """Build .ovpn profiles for healthy CoopVPN gateways from the LEAP API."""
    base = (spec.url or "https://beta.coopvpn.net").rstrip("/")
    service = session.get(f"{base}/api/5/service", timeout=timeout)
    if service.status_code != 200:
        if log is not None:
            log.warning("%s: service info returned HTTP %d.", spec.label, service.status_code)
        return []
    service_json = service.json()

    cert_response = session.get(f"{base}/api/5/openvpn/cert", timeout=timeout)
    if cert_response.status_code != 200:
        if log is not None:
            log.warning("%s: certificate endpoint returned HTTP %d.", spec.label, cert_response.status_code)
        return []
    credentials = _extract_inline_blocks(cert_response.text)
    if "<ca>" not in credentials or "<cert>" not in credentials or "<key>" not in credentials:
        if log is not None:
            log.warning("%s: certificate response did not contain ca, cert and key.", spec.label)
        return []

    gateways_response = session.get(f"{base}/api/5/gateways", timeout=timeout)
    if gateways_response.status_code != 200:
        if log is not None:
            log.warning("%s: gateway list returned HTTP %d.", spec.label, gateways_response.status_code)
        return []
    gateways = gateways_response.json()
    if not isinstance(gateways, list):
        return []

    locations = service_json.get("locations") or {}
    openvpn_cfg = service_json.get("openvpn_configuration") or {}
    entries: list[SourceEntry] = []
    for gateway in gateways:
        if not isinstance(gateway, dict):
            continue
        if gateway.get("healthy") is False or gateway.get("overloaded") is True:
            continue
        if str(gateway.get("type") or "openvpn").lower() != "openvpn":
            continue
        host = str(gateway.get("ip_addr") or gateway.get("host") or "").strip()
        port = str(gateway.get("port") or "").strip()
        transport = str(gateway.get("transport") or "").strip().lower()
        if not host or not port or not transport:
            continue
        location_key = str(gateway.get("location") or "").strip()
        loc = locations.get(location_key) or {}
        cc = str(loc.get("country_code") or "").strip()
        display = str(loc.get("display_name") or location_key or "Unknown").strip()
        country = f"{cc} {display}".strip() if cc else display
        profile = _build_coopvpn_profile(gateway, openvpn_cfg, credentials)
        filename = _make_filename(
            ["coopvpn", cc or location_key, location_key, host, f"{transport}_{port}"]
        )
        entries.append(
            SourceEntry(
                source=spec.key,
                country=country,
                filename=filename,
                url=f"coopvpn://{host}:{port}/{transport}/{filename}",
                content=profile.encode("utf-8"),
            )
        )
    return _dedupe(entries)


def _collect_html_scan(
    spec: SourceSpec, session: requests.Session, timeout: float, log: Any
) -> list[SourceEntry]:
    entries: list[SourceEntry] = []
    seen_urls: set[str] = set()
    for page in spec.pages:
        try:
            response = session.get(page, timeout=timeout)
        except requests.RequestException as exc:
            if log is not None:
                log.warning("%s: could not fetch %s (%s).", spec.label, page, exc)
            continue
        if response.status_code != 200:
            if log is not None:
                log.warning(
                    "%s: %s returned HTTP %d.", spec.label, page, response.status_code
                )
            continue
        found = 0
        for match in _LINK_RE.finditer(response.text or ""):
            href = match.group(1).replace("&amp;", "&").strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "data:")):
                continue
            try:
                absolute = urljoin(page, href)
                parts = urlsplit(absolute)
            except ValueError:
                continue
            if parts.scheme != "https" or not parts.hostname:
                continue
            ovpn_path = _ovpn_path_from_url(absolute)
            if not ovpn_path or absolute in seen_urls:
                continue
            seen_urls.add(absolute)
            segments = [seg for seg in ovpn_path.split("/") if seg]
            base = segments[-1] if segments else "config.ovpn"
            parent = segments[-2] if len(segments) >= 2 else ""
            stem = base[:-5] if base.lower().endswith(".ovpn") else base
            parts_name = [spec.key]
            if parent:
                parts_name.append(parent)
            parts_name.append(stem)
            filename = _make_filename(parts_name)
            country = parent or "Unknown"
            entries.append(
                SourceEntry(
                    source=spec.key,
                    country=country,
                    filename=filename,
                    url=absolute,
                )
            )
            found += 1
        if log is not None:
            log.info("%s: %s produced %d .ovpn link(s).", spec.label, page, found)
    return _dedupe(entries)


def collect_entries(
    spec: SourceSpec,
    *,
    timeout: float = 30.0,
    proxy_url: str = "",
    github_token: str = "",
    log: Any = None,
) -> list[SourceEntry]:
    """Collect .ovpn entries for one non-IPSpeed source."""
    if spec.kind == "pending":
        if log is not None:
            log.info("%s: %s %s", spec.label, spec.description, spec.note or "")
        return []
    if spec.kind == "ipspeed":
        return []

    session = _session(proxy_url)
    try:
        if spec.kind == "vpngate":
            try:
                entries = _collect_vpngate(spec, session, timeout)
            except Exception as exc:
                if log is not None:
                    log.warning("%s: could not fetch the feed (%s).", spec.label, exc)
                return []
        elif spec.kind == "coopvpn":
            try:
                entries = _collect_coopvpn(spec, session, timeout, log)
            except Exception as exc:
                if log is not None:
                    log.warning("%s: could not build profiles (%s).", spec.label, exc)
                return []
        elif spec.kind == "github_tree":
            entries = _collect_github_tree(spec, session, timeout, github_token, log)
        elif spec.kind == "html_scan":
            entries = _collect_html_scan(spec, session, timeout, log)
        else:
            if log is not None:
                log.warning("%s: unsupported source kind %r.", spec.label, spec.kind)
            return []
    finally:
        session.close()

    if log is not None:
        log.info("%s: %d .ovpn entr%s found.", spec.label, len(entries), "y" if len(entries) == 1 else "ies")
    return entries


def select_source_entries(
    entries: list[SourceEntry],
    countries: tuple[str, ...] = (),
    limit: int = 0,
) -> list[SourceEntry]:
    """Apply the country filter (case-insensitive substring) and a hard limit."""
    selected = list(entries)
    needles = [c.strip().casefold() for c in countries if c and c.strip()]
    if needles:
        selected = [
            entry
            for entry in selected
            if any(needle in entry.country.casefold() for needle in needles)
        ]
    if limit and limit > 0:
        selected = selected[:limit]
    return selected
