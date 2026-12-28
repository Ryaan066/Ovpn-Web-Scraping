"""Main download loop: list, filter, rate-limit, download, validate, save."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .browser import ChallengeNotPassed, UcBrowser
from .config import Settings
from .downloader import (
    ChallengeDetected,
    Downloader,
    DownloadError,
    RateLimitedError,
)
from .parser import OvpnEntry, parse_listing, select_entries
from .rate_limit import RateLimiter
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
    failures: list[tuple[str, str]] = field(default_factory=list)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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
            summary.listed = len(entries)
            selected = select_entries(entries, settings.countries, settings.limit)
            summary.selected = len(selected)
            self.log.info(
                "Parsed %d .ovpn link(s); %d selected for this run.",
                summary.listed,
                summary.selected,
            )

            if not selected:
                self.log.warning(
                    "No .ovpn entries matched. The page layout may have changed, "
                    "or the country filter is too narrow."
                )
                return summary

            if settings.list_only:
                for entry in selected:
                    print(
                        f"{entry.index:>3}  {entry.country:<18}  "
                        f"{entry.filename:<28}  {entry.url}"
                    )
                return summary

            downloader = Downloader(
                settings, self.log, browser, browser.session_info()
            )
            try:
                for position, entry in enumerate(selected, start=1):
                    self._process_entry(
                        entry,
                        position,
                        summary,
                        browser,
                        downloader,
                        limiter,
                        state,
                        state_store,
                    )
                    if summary.aborted:
                        summary.remaining = summary.selected - position
                        break
            finally:
                downloader.close()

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
        summary: RunSummary,
        browser: UcBrowser,
        downloader: Downloader,
        limiter: RateLimiter,
        state: dict[str, Any],
        state_store: StateStore,
    ) -> None:
        settings = self.settings
        log = self.log
        destination = settings.output_dir / entry.filename
        log.info(
            "[%d/%d] %s (%s)", position, summary.selected, entry.filename, entry.country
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
                    result.content, settings.output_dir, entry.filename, overwrite=True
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
