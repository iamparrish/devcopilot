"""Sliding-window per-IP rate limiter and trusted-hop proxy IP extraction."""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    """Result of evaluating a request against the sliding window limiter."""

    allowed: bool
    retry_after: int


def extract_client_ip(
    headers: Mapping[str, str],
    client_host: str | None,
    trusted_proxy_hops: int = 1,
) -> str:
    """Resolve client IP without trusting spoofable leftmost X-Forwarded-For entries.

    When running behind Cloud Run or reverse proxies, the trusted proxy layer appends
    the actual connecting IP on the right side of X-Forwarded-For. Taking the entry
    `trusted_proxy_hops` from the right ignores client-injected leftmost entries.
    Falls back to the TCP socket peer address if hops == 0 or header has too few entries.
    """
    if trusted_proxy_hops > 0:
        xff = ""
        for key, val in headers.items():
            if key.lower() == "x-forwarded-for":
                xff = val
                break
        if xff:
            parts = [part.strip() for part in xff.split(",") if part.strip()]
            if len(parts) >= trusted_proxy_hops:
                return parts[-trusted_proxy_hops]
    return client_host or "unknown"


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window per-IP rate limiter with bounded memory."""

    def __init__(
        self,
        max_requests: int = 10,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        purge_interval: int = 64,
    ) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be at least 1.")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive.")
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._clock = clock
        self._purge_interval = max(1, purge_interval)
        self._calls_since_purge = 0
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    @property
    def tracked_ips(self) -> int:
        """Return the number of IP keys currently held in memory."""
        with self._lock:
            return len(self._buckets)

    def _purge_stale(self, cutoff: float) -> None:
        stale_ips: list[str] = []
        for ip, timestamps in self._buckets.items():
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()
            if not timestamps:
                stale_ips.append(ip)
        for ip in stale_ips:
            del self._buckets[ip]

    def check_and_record(self, ip: str) -> RateLimitDecision:
        """Check whether an IP may proceed and record the request timestamp if allowed."""
        now = self._clock()
        cutoff = now - self._window_seconds

        with self._lock:
            self._calls_since_purge += 1
            if self._calls_since_purge >= self._purge_interval:
                self._purge_stale(cutoff)
                self._calls_since_purge = 0

            timestamps = self._buckets.get(ip)
            if timestamps is None:
                timestamps = deque()
                self._buckets[ip] = timestamps

            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()

            if len(timestamps) >= self._max_requests:
                oldest = timestamps[0]
                retry_after = max(1, math.ceil((oldest + self._window_seconds) - now))
                return RateLimitDecision(allowed=False, retry_after=retry_after)

            timestamps.append(now)
            return RateLimitDecision(allowed=True, retry_after=0)

    def purge_stale_now(self) -> None:
        """Explicitly purge all expired IP buckets."""
        cutoff = self._clock() - self._window_seconds
        with self._lock:
            self._purge_stale(cutoff)

    def reset(self) -> None:
        """Clear all rate-limit tracking state."""
        with self._lock:
            self._buckets.clear()
            self._calls_since_purge = 0
