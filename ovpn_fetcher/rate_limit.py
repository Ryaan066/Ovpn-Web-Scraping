"""Simple rate limiter that spaces downloads and supports explicit pauses."""

from __future__ import annotations

import random
import time
from typing import Callable


class RateLimiter:
    """Keep at least ``min_delay`` seconds between two downloads.

    A random jitter is added so requests do not land on an exact 10-second
    boundary. The last download timestamp can be restored from the state
    file, so the limit also holds across restarts.
    """

    def __init__(
        self,
        min_delay: float,
        jitter: float = 0.0,
        last_download_ts: float | None = None,
        *,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        rand: Callable[[float, float], float] = random.uniform,
    ) -> None:
        if min_delay < 0:
            raise ValueError("min_delay must be 0 or greater")
        self.min_delay = float(min_delay)
        self.jitter = max(0.0, float(jitter))
        self.last_download_ts: float | None = (
            float(last_download_ts) if last_download_ts else None
        )
        self._clock = clock
        self._sleep = sleep
        self._rand = rand

    def wait(self) -> float:
        """Block until the next download is allowed, then mark it as started.

        Returns the number of seconds that were slept.
        """
        waited = 0.0
        if self.last_download_ts is not None:
            required = self.min_delay + self._rand(0.0, self.jitter)
            remaining = self.last_download_ts + required - self._clock()
            if remaining > 0:
                self._sleep(remaining)
                waited = remaining
        self.last_download_ts = self._clock()
        return waited

    def pause(self, seconds: float) -> None:
        """Sleep for an explicit time (for example after HTTP 429)."""
        seconds = max(0.0, float(seconds))
        if seconds > 0:
            self._sleep(seconds)
        self.last_download_ts = self._clock()
