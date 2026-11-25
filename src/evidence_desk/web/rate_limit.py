"""In-memory sliding-window rate limiting (D-26).

State lives in process memory only, so every limit resets when the app
restarts. That is a documented property of the design, not a defect: no test
may assume the limiter state survives a restart.

The limiter is generic. Callers choose what to count:

- Login counts only *failed* attempts: ``is_limited`` before checking the
  password, ``record`` after a failure and ``reset`` after a success.
- Uploads (S06b) count every attempt: ``try_acquire`` checks and records in
  one atomic step.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable, Hashable
from dataclasses import dataclass

Clock = Callable[[], float]

LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 300.0
UPLOAD_MAX_ATTEMPTS = 10
UPLOAD_WINDOW_SECONDS = 600.0

# When the number of tracked keys passes this value, keys whose events have
# all left the window are swept, so memory stays bounded by recent traffic.
DEFAULT_SWEEP_THRESHOLD = 10_000


class SlidingWindowLimiter:
    """Allow at most ``limit`` events per key within ``window_seconds``.

    Thread-safe: FastAPI runs synchronous routes in a thread pool. The clock is
    injectable (any monotonic ``() -> float`` in seconds) so tests do not sleep.
    """

    def __init__(
        self,
        *,
        limit: int,
        window_seconds: float,
        clock: Clock = time.monotonic,
        sweep_threshold: int = DEFAULT_SWEEP_THRESHOLD,
    ) -> None:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.limit = limit
        self.window_seconds = window_seconds
        self._clock = clock
        self._sweep_threshold = max(1, sweep_threshold)
        self._events: dict[Hashable, deque[float]] = {}
        self._lock = threading.Lock()

    def is_limited(self, key: Hashable) -> bool:
        """Return True when ``key`` already has ``limit`` events in the window."""
        with self._lock:
            return self._count(key, self._clock()) >= self.limit

    def record(self, key: Hashable) -> None:
        """Record one event for ``key`` at the current time."""
        with self._lock:
            now = self._clock()
            self._count(key, now)
            self._append(key, now)

    def try_acquire(self, key: Hashable) -> bool:
        """Record an event and return True, or return False if ``key`` is limited."""
        with self._lock:
            now = self._clock()
            if self._count(key, now) >= self.limit:
                return False
            self._append(key, now)
            return True

    def reset(self, key: Hashable) -> None:
        """Forget every event for ``key`` (for example after a successful login)."""
        with self._lock:
            self._events.pop(key, None)

    def retry_after(self, key: Hashable) -> float:
        """Seconds until ``key`` is no longer limited; 0.0 when it is not limited."""
        with self._lock:
            now = self._clock()
            if self._count(key, now) < self.limit:
                return 0.0
            events = self._events[key]
            # The key becomes free once enough of its oldest events expire.
            unblocking_event = events[len(events) - self.limit]
            return max(0.0, unblocking_event + self.window_seconds - now)

    def tracked_keys(self) -> int:
        """Number of keys currently held in memory (for tests and diagnostics)."""
        with self._lock:
            return len(self._events)

    # The helpers below must be called with ``self._lock`` held.

    def _count(self, key: Hashable, now: float) -> int:
        events = self._events.get(key)
        if events is None:
            return 0
        cutoff = now - self.window_seconds
        while events and events[0] <= cutoff:
            events.popleft()
        if not events:
            del self._events[key]
            return 0
        return len(events)

    def _append(self, key: Hashable, now: float) -> None:
        events = self._events.get(key)
        if events is None:
            if len(self._events) >= self._sweep_threshold:
                self._sweep(now)
            # Older events beyond ``limit`` never change the outcome, so the
            # deque is capped to keep each key's memory constant.
            events = deque(maxlen=self.limit)
            self._events[key] = events
        events.append(now)

    def _sweep(self, now: float) -> None:
        cutoff = now - self.window_seconds
        expired = [
            key for key, events in self._events.items() if not events or events[-1] <= cutoff
        ]
        for key in expired:
            del self._events[key]


def login_key(client_ip: str | None, username: str) -> tuple[str, str]:
    """Key failed logins by (client IP, case-folded username)."""
    return (client_ip or "unknown", username.strip().casefold())


@dataclass(slots=True)
class RateLimits:
    """The app's limiters, held on ``app.state.rate_limits``.

    ``login`` counts failed logins per (IP, username); ``upload`` counts every
    evidence upload attempt per user ID (10 in 10 minutes, D-26).
    """

    login: SlidingWindowLimiter
    upload: SlidingWindowLimiter

    @classmethod
    def create(cls, clock: Clock = time.monotonic) -> RateLimits:
        return cls(
            login=SlidingWindowLimiter(
                limit=LOGIN_MAX_FAILURES,
                window_seconds=LOGIN_WINDOW_SECONDS,
                clock=clock,
            ),
            upload=SlidingWindowLimiter(
                limit=UPLOAD_MAX_ATTEMPTS,
                window_seconds=UPLOAD_WINDOW_SECONDS,
                clock=clock,
            ),
        )
