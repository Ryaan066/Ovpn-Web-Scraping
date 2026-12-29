"""Configuration loading and command-line parsing."""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlsplit

from .sources import SOURCES, resolve_sources

ALLOWED_CAPTCHA_METHODS = ("auto", "cf", "click", "handle", "none")

_PATH_FIELDS = {"output_dir", "logs_dir", "debug_dir", "state_file", "clearance_file"}
_TUPLE_FIELDS = {"allowed_hosts", "countries", "sources"}


@dataclass
class Settings:
    """All tunable values for one run."""

    listing_url: str = "https://ipspeed.info/free-openvpn.php"
    allowed_hosts: tuple[str, ...] = ("ipspeed.info", "www.ipspeed.info")
    allowed_path_prefix: str = "/ovpn/"

    output_dir: Path = Path("ovpn_files")
    logs_dir: Path = Path("logs")
    debug_dir: Path = Path("debug")
    state_file: Path = Path("state/download_state.json")
    clearance_file: Path = Path("state/clearance.json")

    # Rate limiting. IPSpeed allows one download every 10 seconds.
    min_delay: float = 12.0
    jitter: float = 3.0

    # Retries for network / HTTP / validation failures.
    max_retries: int = 3
    retry_backoff: float = 6.0

    # Browser / Cloudflare challenge handling.
    reconnect_time: float = 4.0
    challenge_timeout: float = 45.0
    max_challenge_rounds: int = 2
    captcha_method: str = "auto"

    # Optional proxy. A clean residential IP avoids most Cloudflare challenges.
    # Format: HOST:PORT or USER:PASS@HOST:PORT (scheme prefix is allowed).
    proxy: str = ""
    # Reuse the saved Cloudflare clearance cookies between runs.
    reuse_cookies: bool = True
    # Optional Chrome/Chromium binary path, or "cft" for Chrome for Testing.
    binary_location: str = ""

    request_timeout: float = 40.0
    min_file_bytes: int = 80
    max_file_bytes: int = 262_144

    # Sources: "all" = every active source, "fallback" = fallback pool only,
    # or one or more keys from ovpn_fetcher.sources.SOURCES.
    sources: tuple[str, ...] = ("all",)
    include_fallback: bool = False
    # Delay between requests to non-IPSpeed sources (IPSpeed keeps min_delay).
    source_delay: float = 1.0

    # Selection.
    limit: int = 0  # 0 means "all"
    countries: tuple[str, ...] = ()
    overwrite: bool = False
    list_only: bool = False
    list_sources: bool = False
    verbose: bool = False

    def validate(self) -> None:
        """Reject unsafe or contradictory values early."""
        parts = urlsplit(self.listing_url)
        if parts.scheme != "https" or not parts.hostname:
            raise ValueError("listing_url must be an https:// URL")
        if parts.hostname.lower() not in {h.lower() for h in self.allowed_hosts}:
            raise ValueError("listing_url host is not in allowed_hosts")
        if self.min_delay < 10.0:
            raise ValueError(
                "min_delay must be at least 10 seconds: IPSpeed allows only one "
                "download every 10 seconds."
            )
        if self.jitter < 0:
            raise ValueError("jitter must be 0 or greater")
        if self.max_retries < 0:
            raise ValueError("max_retries must be 0 or greater")
        if self.retry_backoff < 0:
            raise ValueError("retry_backoff must be 0 or greater")
        if self.reconnect_time < 0:
            raise ValueError("reconnect_time must be 0 or greater")
        if self.challenge_timeout <= 0:
            raise ValueError("challenge_timeout must be greater than 0")
        if self.max_challenge_rounds < 0:
            raise ValueError("max_challenge_rounds must be 0 or greater")
        if self.request_timeout <= 0:
            raise ValueError("request_timeout must be greater than 0")
        if self.captcha_method not in ALLOWED_CAPTCHA_METHODS:
            raise ValueError(
                f"captcha_method must be one of: {', '.join(ALLOWED_CAPTCHA_METHODS)}"
            )
        if self.proxy:
            bare = str(self.proxy).strip()
            if "://" in bare:
                bare = bare.split("://", 1)[1]
            if any(ch.isspace() for ch in bare) or ":" not in bare:
                raise ValueError(
                    "proxy must look like HOST:PORT or USER:PASS@HOST:PORT"
                )
        if self.source_delay < 0:
            raise ValueError("source_delay must be 0 or greater")
        # Raises ValueError for unknown source names.
        resolve_sources(self.sources, self.include_fallback)
        if self.limit < 0:
            raise ValueError("limit must be 0 or greater")
        if self.min_file_bytes <= 0 or self.max_file_bytes <= self.min_file_bytes:
            raise ValueError("file size limits are not valid")
        if not self.allowed_path_prefix.startswith("/"):
            raise ValueError("allowed_path_prefix must start with '/'")

    def ensure_dirs(self) -> None:
        for directory in (
            self.output_dir,
            self.logs_dir,
            self.debug_dir,
            self.state_file.parent,
            self.clearance_file.parent,
        ):
            directory.mkdir(parents=True, exist_ok=True)


def normalize_proxy(proxy: str) -> tuple[str, str]:
    """Split a proxy value into (browser form, requests URL).

    Accepted inputs: ``HOST:PORT``, ``USER:PASS@HOST:PORT``, or the same with
    an ``http://`` / ``https://`` / ``socks5://`` prefix.
    SeleniumBase wants the bare form; requests wants a scheme.
    """
    raw = (proxy or "").strip()
    if not raw:
        return "", ""
    scheme = "http"
    if "://" in raw:
        scheme, raw = raw.split("://", 1)
    raw = raw.rstrip("/")
    return raw, f"{scheme}://{raw}"


def _settings_from_dict(raw: dict[str, Any]) -> Settings:
    known = {f.name for f in fields(Settings)}
    unknown = sorted(set(raw) - known)
    if unknown:
        raise ValueError(f"Unknown config key(s): {', '.join(unknown)}")
    kwargs: dict[str, Any] = {}
    for key, value in raw.items():
        if key in _PATH_FIELDS:
            kwargs[key] = Path(value)
        elif key in _TUPLE_FIELDS:
            if not isinstance(value, (list, tuple)):
                raise ValueError(f"Config key {key!r} must be a list")
            kwargs[key] = tuple(str(item) for item in value)
        else:
            kwargs[key] = value
    return Settings(**kwargs)


def load_settings(argv: Sequence[str] | None = None) -> Settings:
    """Read config.json (if present), then apply command-line overrides."""
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--config", default=None)
    pre_args, _ = pre.parse_known_args(argv)

    if pre_args.config:
        config_path = Path(pre_args.config)
        if not config_path.is_file():
            raise FileNotFoundError(f"Config file not found: {config_path}")
    else:
        config_path = Path("config.json")

    if config_path.is_file():
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Config file must contain a JSON object")
        settings = _settings_from_dict(raw)
    else:
        settings = Settings()

    parser = argparse.ArgumentParser(
        prog="main.py",
        description=(
            "Download public .ovpn files from the configured OpenVPN sources "
            "(IPSpeed uses SeleniumBase UC Mode)."
        ),
    )
    parser.add_argument("--config", default=None, help="Path to a JSON config file.")
    parser.add_argument("--url", dest="listing_url", default=None, help="Listing page URL.")
    parser.add_argument("--out", dest="output_dir", default=None, help="Output directory.")
    parser.add_argument("--limit", type=int, default=None, help="Download at most N files (0 = all).")
    parser.add_argument(
        "--country",
        dest="countries",
        action="append",
        default=None,
        help="Only entries whose country contains this text. Repeatable.",
    )
    parser.add_argument("--min-delay", type=float, default=None, help="Seconds between downloads (>= 10).")
    parser.add_argument("--max-retries", type=int, default=None, help="Retries per file after a failure.")
    parser.add_argument("--overwrite", action="store_true", default=None, help="Replace valid existing files.")
    parser.add_argument("--list-only", action="store_true", default=None, help="Print matching entries and exit.")
    parser.add_argument(
        "--captcha-method",
        choices=ALLOWED_CAPTCHA_METHODS,
        default=None,
        help="Challenge click method: auto, cf, click, handle, none.",
    )
    parser.add_argument(
        "--proxy",
        default=None,
        help="Optional proxy, e.g. HOST:PORT or USER:PASS@HOST:PORT.",
    )
    parser.add_argument(
        "--fresh",
        dest="reuse_cookies",
        action="store_false",
        default=None,
        help="Ignore saved Cloudflare clearance cookies and start clean.",
    )
    parser.add_argument(
        "--binary-location",
        dest="binary_location",
        default=None,
        help='Chrome/Chromium binary path, or "cft" for Chrome for Testing.',
    )
    parser.add_argument(
        "--source",
        dest="sources",
        action="append",
        default=None,
        help=(
            "Source key, 'fallback' or 'all'. Repeatable. Keys: "
            + ", ".join(SOURCES)
        ),
    )
    parser.add_argument(
        "--include-fallback",
        dest="include_fallback",
        action="store_true",
        default=None,
        help="Also use the fallback sources when 'all' is selected.",
    )
    parser.add_argument(
        "--source-delay",
        dest="source_delay",
        type=float,
        default=None,
        help="Seconds between requests to non-IPSpeed sources (default 1.0).",
    )
    parser.add_argument(
        "--list-sources",
        dest="list_sources",
        action="store_true",
        default=None,
        help="Print the source registry and exit.",
    )
    parser.add_argument("--state-file", dest="state_file", default=None, help="State file path.")
    parser.add_argument("--verbose", action="store_true", default=None, help="Show debug logs on the console.")
    args = parser.parse_args(argv)

    for key in (
        "listing_url",
        "output_dir",
        "limit",
        "min_delay",
        "max_retries",
        "overwrite",
        "list_only",
        "captcha_method",
        "proxy",
        "reuse_cookies",
        "binary_location",
        "include_fallback",
        "source_delay",
        "list_sources",
        "state_file",
        "verbose",
    ):
        value = getattr(args, key)
        if value is not None:
            setattr(settings, key, Path(value) if key in _PATH_FIELDS else value)
    if args.countries is not None:
        settings.countries = tuple(args.countries)
    if args.sources is not None:
        settings.sources = tuple(args.sources)

    settings.validate()
    return settings
