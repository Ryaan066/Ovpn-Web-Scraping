"""Command-line entry point for the multi-source .ovpn fetcher."""

from __future__ import annotations

import sys
from typing import Sequence

from ovpn_fetcher.browser import BrowserUnavailable, ChallengeNotPassed
from ovpn_fetcher.config import load_settings
from ovpn_fetcher.logger import setup_logging
from ovpn_fetcher.pipeline import Fetcher
from ovpn_fetcher.sources import SOURCES


def main(argv: Sequence[str] | None = None) -> int:
    try:
        settings = load_settings(argv)
    except (ValueError, FileNotFoundError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    if settings.list_sources:
        for spec in SOURCES.values():
            print(f"{spec.key:<18} {spec.status:<9} {spec.label:<18} {spec.description}")
            if spec.note:
                print(f"{'':<18} {'':<9} note: {spec.note}")
        return 0

    settings.ensure_dirs()
    log = setup_logging(settings.logs_dir, verbose=settings.verbose)
    log.info(
        "OpenVPN .ovpn fetcher started. Output directory: %s", settings.output_dir
    )

    try:
        summary = Fetcher(settings, log).run()
    except BrowserUnavailable as exc:
        log.error("Browser setup failed: %s", exc)
        return 2
    except ChallengeNotPassed as exc:
        log.error("%s", exc)
        log.error(
            "The challenge was not passed. Do not loop or retry quickly. "
            "Check debug/ artifacts, try again later, or use a clean IP "
            "(for example --proxy HOST:PORT or a home/mobile connection)."
        )
        return 3
    except KeyboardInterrupt:
        log.warning("Stopped by the user.")
        return 130
    except Exception:
        log.exception("Unexpected error")
        return 1

    if settings.list_only:
        return 0
    if summary.challenge_failed:
        return 3
    if summary.aborted:
        return 4
    return 0 if summary.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
