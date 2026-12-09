"""Thread-safe LRU + TTL cache keyed by SHA-256."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import TypeVar

T = TypeVar("T")


@dataclass(slots=True)
class _CacheEntry[T]:
    value: T
    expires_at: float


def make_cache_key(
    *,
    mode: str,
    language: str,
    code: str,
    error_log: str | None,
    use_ai: bool,
    model: str,
) -> str:
    """Compute a deterministic SHA-256 cache key for an analysis request."""
    payload = json.dumps(
        {
            "mode": mode,
            "language": language,
            "code": code,
            "error_log": error_log or "",
            "use_ai": use_ai,
            "model": model if use_ai else "static",
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class LRUTTLCache[T]:
    """Thread-safe bounded LRU cache with per-entry TTL expiration."""

    def __init__(
        self,
        max_size: int = 128,
        ttl_seconds: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_size < 1:
            raise ValueError("max_size must be at least 1.")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive.")
        self._max_size = max_size
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, _CacheEntry[T]] = OrderedDict()

    @property
    def size(self) -> int:
        """Return current number of stored entries (including unexpired ones)."""
        with self._lock:
            return len(self._entries)

    def get(self, key: str) -> T | None:
        """Retrieve an unexpired entry and mark it recently used."""
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if now >= entry.expires_at:
                del self._entries[key]
                return None
            self._entries.move_to_end(key)
            return entry.value

    def set(self, key: str, value: T) -> None:
        """Store an entry, evicting expired or least-recently-used entries if full."""
        now = self._clock()
        expires_at = now + self._ttl_seconds
        with self._lock:
            if key in self._entries:
                self._entries.move_to_end(key)
            self._entries[key] = _CacheEntry(value=value, expires_at=expires_at)

            # Purge expired entries first
            expired_keys = [k for k, v in self._entries.items() if now >= v.expires_at]
            for expired_key in expired_keys:
                del self._entries[expired_key]

            while len(self._entries) > self._max_size:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        """Remove all entries from the cache."""
        with self._lock:
            self._entries.clear()
