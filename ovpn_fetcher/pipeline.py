"""Main download loop: list, filter, rate-limit, download, validate, save."""

from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

from .browser import ChallengeNotPassed, UcBrowser
from .challenge import PageState, detect_state
from .config import Settings, normalize_proxy
from .downloader import (
    ChallengeDetected,
    Downloader,
    DownloadError,
    RateLimitedError,
)
from .parser import OvpnEntry, parse_listing, select_entries
from .rate_limit import RateLimiter
from .sources import (
    USER_AGENT,
    SourceEntry,
    SourceSpec,
    _make_filename,
    collect_entries,
    resolve_sources,
    select_source_entries,
)
from .state import StateStore
from .validator import save_ovpn, validate_ovpn


@dataclass
class RunSummary:
    listed: int = 0
    selected: int = 0
    downloaded: int = 0
    skipped: int = 0
    failed: int = 0
    remaining: int = 0
    aborted: bool = False
    challenge_failed: bool = False
    failures: list[tuple[str, str]] = field(default_factory=list)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _consume(remaining: int, used: int) -> int:
    """Reduce a global limit (0 means unlimited)."""
    if not remaining:
        return 0
    return max(0, remaining - used)


class Fetcher:
    def __init__(self, settings: Settings, logger: Any) -> None:
        self.settings = settings
        self.log = logger

    # ------------------------------------------------------------------ run
    def run(self) -> RunSummary:
        settings = self.settings
        summary = RunSummary()

        state_store = StateStore(settings.state_file)
        state = state_store.load()
        selected_sources = resolve_sources(settings.sources, settings.include_fallback)
        self.log.info(
            "Selected source(s): %s",
            ", ".join(f"{spec.key} ({spec.status})" for spec in selected_sources),
        )
        remaining = settings.limit

        # Plain HTTPS sources first: they do not need a browser.
        for spec in selected_sources:
            if spec.kind == "ipspeed":
                continue
            remaining = self._run_plain_source(
                spec, summary, state, state_store, remaining
            )

        # IPSpeed (Cloudflare) last, through the UC Mode browser.
        ipspeed_spec = next(
            (spec for spec in selected_sources if spec.kind == "ipspeed"), None
        )
        if ipspeed_spec is not None:
            try:
                self._run_ipspeed(
                    ipspeed_spec, summary, state, state_store, remaining
                )
            except ChallengeNotPassed:
                if len(selected_sources) == 1:
                    raise
                summary.challenge_failed = True
                summary.aborted = True
                self.log.error(
                    "IPSpeed challenge could not be passed. Other sources already finished."
                )

        self.log.info(
            "Run finished: downloaded=%d skipped=%d failed=%d%s",
            summary.downloaded,
            summary.skipped,
            summary.failed,
            " (aborted early)" if summary.aborted else "",
        )
        for filename, reason in summary.failures:
            self.log.error("Failed: %s - %s", filename, reason)
        return summary

    # ----------------------------------------------------------- plain HTTPS
    def _run_plain_source(
        self,
        spec: SourceSpec,
        summary: RunSummary,
        state: dict[str, Any],
        state_store: StateStore,
        remaining: int,
    ) -> int:
        if not getattr(spec, "verify_ssl", True):
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        settings = self.settings
        _, proxy_url = normalize_proxy(settings.proxy)
        token = os.environ.get("GITHUB_TOKEN", "").strip()

        entries = collect_entries(
            spec,
            timeout=settings.request_timeout,
            proxy_url=proxy_url,
            github_token=token,
            log=self.log,
            verify_ssl=getattr(spec, "verify_ssl", True),
        )
        summary.listed += len(entries)
        selected = select_source_entries(entries, settings.countries, remaining)
        summary.selected += len(selected)
        self.log.info(
            "%s: %d .ovpn link(s); %d selected for this run.",
            spec.label,
            len(entries),
            len(selected),
        )

        if not selected:
            if entries:
                self.log.info(
                    "%s: every entry was filtered out by the country filter or the limit.",
                    spec.label,
                )
            return remaining

        if settings.list_only:
            for entry in selected:
                print(
                    f"{spec.key:<18} {entry.country:<18} "
                    f"{entry.filename:<36} {entry.url}"
                )
            return _consume(remaining, len(selected))

        session = requests.Session()
        session.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
        session.verify = getattr(spec, "verify_ssl", True)
        if proxy_url:
            session.proxies.update({"http": proxy_url, "https": proxy_url})
        limiter = RateLimiter(
            settings.source_delay,
            min(0.5, settings.source_delay * 0.25),
            (state.get("source_last_ts") or {}).get(spec.key),
        )
        try:
            for entry in selected:
                self._process_direct_entry(
                    entry, summary, session, limiter, state, state_store
                )
        finally:
            session.close()

        return _consume(remaining, len(selected))

    def _destination(self, entry: Any) -> Path:
        """IPSpeed keeps the flat output folder; other sources get subfolders."""
        base = self.settings.output_dir
        source = getattr(entry, "source", "ipspeed") or "ipspeed"
        subdir = getattr(entry, "subdir", "") or ""
        if source != "ipspeed":
            base = base / source
            if subdir:
                base = base / subdir
        return base / entry.filename

    def _process_direct_entry(
        self,
        entry: SourceEntry,
        summary: RunSummary,
        session: requests.Session,
        limiter: RateLimiter,
        state: dict[str, Any],
        state_store: StateStore,
    ) -> None:
        settings = self.settings
        log = self.log
        destination = self._destination(entry)
        log.info("[%s] %s (%s)", entry.source, entry.filename, entry.country)

        existing = self._existing_valid_file(destination)
        if existing is not None and not settings.overwrite:
            summary.skipped += 1
            if entry.url not in state["files"]:
                content = existing.read_bytes()
                state["files"][entry.url] = {
                    "filename": entry.filename,
                    "country": entry.country,
                    "source": entry.source,
                    "size": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "downloaded_at": None,
                    "via": "existing",
                }
                state_store.save(state)
            log.info("  Skipped: a valid file already exists at %s", destination)
            return

        max_attempts = settings.max_retries + 1
        attempts_used = 0
        last_error = "unknown error"

        while attempts_used < max_attempts:
            attempts_used += 1
            try:
                if entry.content is not None:
                    # Profile came embedded in the feed (for example VPNGate).
                    content = entry.content
                    via = "embedded"
                else:
                    limiter.wait()
                    state.setdefault("source_last_ts", {})[entry.source] = (
                        limiter.last_download_ts
                    )
                    state_store.save(state)
                    log.info("  Download attempt %d/%d ...", attempts_used, max_attempts)
                    response = session.get(
                        entry.url,
                        timeout=settings.request_timeout,
                        allow_redirects=True,
                    )
                    headers = {
                        str(key).lower(): str(value)
                        for key, value in response.headers.items()
                    }
                    preview = response.content[:400_000].decode(
                        "utf-8", errors="replace"
                    )
                    page_state = detect_state(
                        status=response.status_code, headers=headers, body=preview
                    )
                    if page_state == PageState.CHALLENGE:
                        raise DownloadError(
                            f"a challenge page was returned (HTTP {response.status_code})"
                        )
                    if page_state == PageState.RATE_LIMITED:
                        wait = 10.0
                        retry_after = headers.get("retry-after")
                        if retry_after:
                            try:
                                wait = max(1.0, float(retry_after))
                            except ValueError:
                                wait = 10.0
                        raise RateLimitedError(
                            "HTTP 429 rate limit", retry_after=wait
                        )
                    if page_state != PageState.OK:
                        raise DownloadError(f"HTTP {response.status_code}")
                    content = response.content
                    via = "requests"

                # Handle .zip payloads (e.g. vpnjantit): extract and save every .ovpn member.
                if content[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
                    import io as _io
                    import zipfile as _zipfile
                    try:
                        archive = _zipfile.ZipFile(_io.BytesIO(content))
                    except _zipfile.BadZipFile:
                        archive = None
                    if archive is not None:
                        saved_count = 0
                        for info in archive.infolist():
                            if info.is_dir():
                                continue
                            member_name = info.filename
                            if not member_name.lower().endswith(".ovpn"):
                                continue
                            try:
                                member_content = archive.read(info)
                            except Exception:
                                continue
                            if not member_content.strip():
                                continue
                            member_validation = validate_ovpn(
                                member_content,
                                min_bytes=settings.min_file_bytes,
                                max_bytes=settings.max_file_bytes,
                            )
                            if not member_validation.ok:
                                log.warning("  Skipping %s: %s", member_name, member_validation.reason)
                                continue
                            member_base = member_name.replace("\\", "/").split("/")[-1]
                            member_stem = (
                                member_base[:-5]
                                if member_base.lower().endswith(".ovpn")
                                else member_base
                            )
                            member_filename = _make_filename([entry.source, member_stem])
                            try:
                                saved_member = save_ovpn(
                                    member_content,
                                    destination.parent,
                                    member_filename,
                                    overwrite=True,
                                )
                            except Exception as exc:
                                log.warning("  Could not save %s: %s", member_name, exc)
                                continue
                            member_digest = hashlib.sha256(member_content).hexdigest()
                            member_url = f"{entry.url}#{member_name}"
                            state["files"][member_url] = {
                                "filename": member_filename,
                                "country": entry.country,
                                "source": entry.source,
                                "size": len(member_content),
                                "sha256": member_digest,
                                "downloaded_at": _utc_now(),
                                "via": via,
                            }
                            state_store.save(state)
                            summary.downloaded += 1
                            saved_count += 1
                            log.info(
                                "  Saved %s (%d bytes, sha256=%s, via %s)",
                                saved_member,
                                len(member_content),
                                member_digest[:12],
                                via,
                            )
                            for w in member_validation.warnings:
                                log.warning("  Note: %s", w)
                        if saved_count > 0:
                            return
                        raise DownloadError("zip archive contained no valid .ovpn files")

                validation = validate_ovpn(
                    content,
                    min_bytes=settings.min_file_bytes,
                    max_bytes=settings.max_file_bytes,
                )
                if not validation.ok:
                    raise DownloadError(f"validation failed: {validation.reason}")

                saved = save_ovpn(
                    content,
                    destination.parent,
                    destination.name,
                    overwrite=True,
                )
                digest = hashlib.sha256(content).hexdigest()
                state["files"][entry.url] = {
                    "filename": entry.filename,
                    "country": entry.country,
                    "source": entry.source,
                    "size": len(content),
                    "sha256": digest,
                    "downloaded_at": _utc_now(),
                    "via": via,
                }
                state_store.save(state)
                summary.downloaded += 1
                log.info(
                    "  Saved %s (%d bytes, sha256=%s, via %s)",
                    saved,
                    len(content),
                    digest[:12],
                    via,
                )
                for warning in validation.warnings:
                    log.warning("  Note: %s", warning)
                return

            except RateLimitedError as exc:
                last_error = str(exc)
                wait_seconds = min(max(exc.retry_after or settings.retry_backoff, 1.0), 300.0)
                log.warning(
                    "  Rate limited (HTTP 429). Waiting %.1f seconds before a retry.",
                    wait_seconds,
                )
                if attempts_used < max_attempts:
                    limiter.pause(wait_seconds)

            except (DownloadError, requests.RequestException, OSError) as exc:
                last_error = str(exc)
                log.warning("  Attempt %d failed: %s", attempts_used, exc)
                if attempts_used < max_attempts:
                    backoff = settings.retry_backoff * (2 ** (attempts_used - 1))
                    log.info("  Retrying after %.1f seconds ...", backoff)
                    time.sleep(backoff)

        summary.failed += 1
        summary.failures.append(
            (f"{entry.source}/{entry.filename}", last_error)
        )
        log.error("  Gave up on %s: %s", entry.filename, last_error)

    # --------------------------------------------------------------- IPSpeed
    def _run_ipspeed(
        self,
        spec: SourceSpec,
        summary: RunSummary,
        state: dict[str, Any],
        state_store: StateStore,
        remaining: int,
    ) -> None:
        settings = self.settings
        limiter = RateLimiter(
            settings.min_delay,
            settings.jitter,
            state.get("last_download_ts"),
        )

        with UcBrowser(settings, self.log) as browser:
            probe = browser.open_listing(settings.listing_url)

            entries = parse_listing(
                probe.body,
                settings.listing_url,
                settings.allowed_hosts,
                settings.allowed_path_prefix,
            )
            summary.listed += len(entries)
            selected = select_entries(entries, settings.countries, remaining)
            summary.selected += len(selected)
            self.log.info(
                "IPSpeed: parsed %d .ovpn link(s); %d selected for this run.",
                len(entries),
                len(selected),
            )

            if not selected:
                self.log.warning(
                    "No .ovpn entries matched. The page layout may have changed, "
                    "or the country filter is too narrow."
                )
                return

            if settings.list_only:
                for entry in selected:
                    print(
                        f"{'ipspeed':<18} {entry.country:<18} "
                        f"{entry.filename:<36} {entry.url}"
                    )
                return

            downloader = Downloader(
                settings, self.log, browser, browser.session_info()
            )
            try:
                for position, entry in enumerate(selected, start=1):
                    self._process_entry(
                        entry,
                        position,
                        len(selected),
                        summary,
                        browser,
                        downloader,
                        limiter,
                        state,
                        state_store,
                    )
                    if summary.aborted:
                        summary.remaining += len(selected) - position
                        break
            finally:
                downloader.close()

    # -------------------------------------------------------------- helpers
    def _existing_valid_file(self, destination: Path) -> Path | None:
        if not destination.is_file():
            return None
        try:
            if destination.stat().st_size > self.settings.max_file_bytes + 1:
                return None
            content = destination.read_bytes()
        except OSError:
            return None
        result = validate_ovpn(
            content,
            min_bytes=self.settings.min_file_bytes,
            max_bytes=self.settings.max_file_bytes,
        )
        return destination if result.ok else None

    def _process_entry(
        self,
        entry: OvpnEntry,
        position: int,
        total: int,
        summary: RunSummary,
        browser: UcBrowser,
        downloader: Downloader,
        limiter: RateLimiter,
        state: dict[str, Any],
        state_store: StateStore,
    ) -> None:
        settings = self.settings
        log = self.log
        destination = self._destination(entry)
        log.info(
            "[%d/%d] %s (%s)", position, total, entry.filename, entry.country
        )

        existing = self._existing_valid_file(destination)
        if existing is not None and not settings.overwrite:
            summary.skipped += 1
            if entry.url not in state["files"]:
                content = existing.read_bytes()
                state["files"][entry.url] = {
                    "filename": entry.filename,
                    "country": entry.country,
                    "size": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "downloaded_at": None,
                    "via": "existing",
                }
                state_store.save(state)
            log.info("  Skipped: a valid file already exists at %s", destination)
            return
        if settings.overwrite and destination.exists():
            log.info("  Overwrite is enabled; the existing file will be replaced.")
        elif destination.exists():
            log.info("  Existing file is not a valid .ovpn config; it will be replaced.")

        max_attempts = settings.max_retries + 1
        attempts_used = 0
        clears_left = settings.max_challenge_rounds
        last_error = "unknown error"

        while attempts_used < max_attempts:
            attempts_used += 1

            # Respect the site's 10-second rule before every download request.
            limiter.wait()
            state["last_download_ts"] = limiter.last_download_ts
            state_store.save(state)
            log.info("  Download attempt %d/%d ...", attempts_used, max_attempts)

            try:
                result = downloader.fetch(entry.url)

                validation = validate_ovpn(
                    result.content,
                    min_bytes=settings.min_file_bytes,
                    max_bytes=settings.max_file_bytes,
                )
                if not validation.ok:
                    raise DownloadError(f"validation failed: {validation.reason}")

                saved = save_ovpn(
                    result.content, destination.parent, destination.name, overwrite=True
                )
                digest = hashlib.sha256(result.content).hexdigest()
                state["files"][entry.url] = {
                    "filename": entry.filename,
                    "country": entry.country,
                    "size": len(result.content),
                    "sha256": digest,
                    "downloaded_at": _utc_now(),
                    "via": result.via,
                }
                state_store.save(state)
                summary.downloaded += 1
                log.info(
                    "  Saved %s (%d bytes, sha256=%s, via %s)",
                    saved,
                    len(result.content),
                    digest[:12],
                    result.via,
                )
                for warning in validation.warnings:
                    log.warning("  Note: %s", warning)
                return

            except ChallengeDetected as exc:
                last_error = str(exc)
                log.warning("  Cloudflare challenge on download: %s", exc)
                if clears_left <= 0:
                    log.error("  No challenge retries left for this file.")
                    break

                clears_left -= 1
                log.info("  Re-opening the listing page to pass the challenge again ...")
                try:
                    browser.open_listing(settings.listing_url)
                except ChallengeNotPassed as fail_exc:
                    last_error = f"challenge could not be passed: {fail_exc}"
                    log.error("  %s", last_error)
                    log.error("  Stopping the run instead of retrying in a loop.")
                    summary.aborted = True
                    summary.failed += 1
                    summary.failures.append((entry.filename, last_error))
                    return

                downloader.update_session(browser.session_info())
                limiter.pause(settings.retry_backoff)
                # A challenge re-clear is not a normal download failure.
                attempts_used -= 1

            except RateLimitedError as exc:
                last_error = str(exc)
                wait_seconds = exc.retry_after or (
                    settings.retry_backoff * (2 ** max(0, attempts_used - 1))
                )
                wait_seconds = min(max(wait_seconds, 1.0), 300.0)
                log.warning(
                    "  Rate limited (HTTP 429). Waiting %.1f seconds before a retry.",
                    wait_seconds,
                )
                if attempts_used < max_attempts:
                    limiter.pause(wait_seconds)

            except (DownloadError, OSError) as exc:
                last_error = str(exc)
                log.warning("  Attempt %d failed: %s", attempts_used, exc)
                if attempts_used < max_attempts:
                    backoff = settings.retry_backoff * (2 ** (attempts_used - 1))
                    log.info("  Retrying after %.1f seconds ...", backoff)
                    time.sleep(backoff)

        summary.failed += 1
        summary.failures.append((entry.filename, last_error))
        log.error("  Gave up on %s: %s", entry.filename, last_error)
