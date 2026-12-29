import re
import time
from dataclasses import dataclass
from typing import Iterable, List, Tuple

# --------------------------------------------------------------------- dataclasses

@dataclass(frozen=True)
class SourceSpec:
    key: str
    label: str
    status: str            # "active" | "fallback"
    kind: str              # "ipspeed" | "vpngate" | "autoovpn" | "github_tree" | "html_scan" | "coopvpn"
    description: str
    url: str = ""
    pages: tuple = ()
    repos: tuple = ()

@dataclass(frozen=True)
class SourceEntry:
    source: str            # source key
    country: str
    filename: str
    url: str
    subdir: str = ""

# --------------------------------------------------------------------- registry

SOURCES = {
    "autoovpn": SourceSpec(
        key="autoovpn",
        label="AutoOVPN",
        status="active",
        kind="autoovpn",
        description="Auto-generated OpenVPN list from the 9xN/auto-ovpn GitHub project.",
        url="https://raw.githubusercontent.com/9xN/auto-ovpn/master/",
    ),
    "vpngate": SourceSpec(
        key="vpngate",
        label="VPNGate",
        status="active",
        kind="vpngate",
        description="Public CSV/API source with embedded OpenVPN profile data from the VPN Gate academic project.",
        url="http://www.vpngate.net/api/iphone/",
    ),
    "ipspeed": SourceSpec(
        key="ipspeed",
        label="IPSpeed",
        status="active",
        kind="ipspeed",
        description="Public IPSpeed feed (Cloudflare-protected, downloaded through the UC Mode browser).",
        url="https://ipspeed.info/free-openvpn.php",
    ),
    "coopvpn": SourceSpec(
        key="coopvpn",
        label="CoopVPN",
        status="fallback",
        kind="coopvpn",
        description="Official anonymous LEAP API; healthy beta gateways are imported with short-lived credentials.",
        url="https://beta.coopvpn.net/api/5/service",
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
        # Keep registry order and drop duplicates.
        chosen = [
            spec for key, spec in SOURCES.items() if key in set(keys)
        ]
    return chosen
