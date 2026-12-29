"""Parse the IPSpeed listing page into safe .ovpn entries."""

from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,98}\.ovpn$")


@dataclass(frozen=True)
class OvpnEntry:
    index: int
    country: str
    filename: str
    url: str
    source: str = "ipspeed"
    subdir: str = ""


class _ListingHTMLParser(HTMLParser):
    """Collect table rows as lists of cells, and links inside each cell."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.rows: list[list[dict]] = []
        self._row: list[dict] | None = None
        self._cell: dict | None = None
        self._link: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag == "tr":
            self._row = []
        elif tag in ("td", "th") and self._row is not None:
            self._cell = {"text": [], "links": []}
        elif tag == "a" and self._cell is not None:
            href = dict(attrs).get("href")
            if href:
                self._link = {"href": href, "text": []}
        elif tag == "br" and self._cell is not None and self._link is None:
            self._cell["text"].append(" ")

    def handle_data(self, data: str) -> None:
        if self._link is not None:
            self._link["text"].append(data)
        elif self._cell is not None:
            self._cell["text"].append(data)
        elif self._row is not None:
            # Bare text between cells (rare); keep it out of the way.
            pass

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "a":
            if self._link is not None and self._cell is not None:
                link_text = " ".join("".join(self._link["text"]).split())
                self._cell["links"].append({"href": self._link["href"], "text": link_text})
            self._link = None
        elif tag in ("td", "th"):
            if self._cell is not None and self._row is not None:
                cell_text = " ".join("".join(self._cell["text"]).split())
                self._row.append(
                    {
                        "text": cell_text,
                        "links": self._cell["links"],
                    }
                )
            self._cell = None
        elif tag == "tr":
            if self._row is not None:
                if self._row:
                    self.rows.append(self._row)
                self._row = None


def _safe_ovpn_url(
    href: str,
    base_url: str,
    allowed_hosts: tuple[str, ...],
    allowed_path_prefix: str,
) -> str | None:
    """Return an absolute, allow-listed URL or None."""
    try:
        absolute = urljoin(base_url, href.strip())
        parts = urlsplit(absolute)
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname:
        return None
    if parts.hostname.lower() not in {h.lower() for h in allowed_hosts}:
        return None
    if parts.username or parts.password:
        return None

    # Use the raw path: no percent-decoding, so encoded traversal such as
    # "..%2F..%2Fetc.ovpn" cannot slip through as a file name.
    path = parts.path
    if not path.startswith(allowed_path_prefix):
        return None
    filename = path[len(allowed_path_prefix):]
    if ".." in filename or not FILENAME_RE.fullmatch(filename):
        return None

    # Drop fragments; keep the URL as plain as possible.
    return urlunsplit((parts.scheme, parts.netloc.lower(), path, parts.query, ""))


def parse_listing(
    html: str,
    listing_url: str,
    allowed_hosts: tuple[str, ...] = ("ipspeed.info", "www.ipspeed.info"),
    allowed_path_prefix: str = "/ovpn/",
) -> list[OvpnEntry]:
    """Extract unique, validated .ovpn entries from the listing HTML."""
    parser = _ListingHTMLParser()
    try:
        parser.feed(html or "")
        parser.close()
    except Exception:
        # A broken page must not crash the run; return what was parsed.
        pass

    entries: list[OvpnEntry] = []
    seen_urls: set[str] = set()
    next_index = 1

    for row in parser.rows:
        country = "Unknown"
        for cell in row:
            text = cell["text"]
            if text and not cell["links"] and not text.isdigit():
                country = text
                break

        for cell in row:
            for link in cell["links"]:
                url = _safe_ovpn_url(
                    link["href"], listing_url, allowed_hosts, allowed_path_prefix
                )
                if not url or url in seen_urls:
                    continue
                filename = urlsplit(url).path.rsplit("/", 1)[-1]
                seen_urls.add(url)
                entries.append(
                    OvpnEntry(
                        index=next_index,
                        country=country,
                        filename=filename,
                        url=url,
                    )
                )
                next_index += 1

    return entries


def select_entries(
    entries: list[OvpnEntry],
    countries: tuple[str, ...] = (),
    limit: int = 0,
) -> list[OvpnEntry]:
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
