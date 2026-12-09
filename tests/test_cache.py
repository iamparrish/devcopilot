"""Tests for thread-safe LRU + TTL cache."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from app.cache import LRUTTLCache, make_cache_key


def test_cache_key_stability_and_sensitivity() -> None:
    k1 = make_cache_key(
        mode="review",
        language="python",
        code="x = 1",
        error_log=None,
        use_ai=True,
        model="gemini-2.5-flash",
    )
    k2 = make_cache_key(
        mode="review",
        language="python",
        code="x = 1",
        error_log=None,
        use_ai=True,
        model="gemini-2.5-flash",
    )
    k3 = make_cache_key(
        mode="security",
        language="python",
        code="x = 1",
        error_log=None,
        use_ai=True,
        model="gemini-2.5-flash",
    )
    assert k1 == k2
    assert k1 != k3


def test_cache_lru_eviction() -> None:
    now = 100.0
    cache: LRUTTLCache[str] = LRUTTLCache(max_size=2, ttl_seconds=60.0, clock=lambda: now)
    cache.set("a", "1")
    cache.set("b", "2")
    assert cache.get("a") == "1"  # 'a' is now MRU, 'b' is LRU
    cache.set("c", "3")
    assert cache.get("b") is None
    assert cache.get("a") == "1"
    assert cache.get("c") == "3"


def test_cache_ttl_expiry() -> None:
    now = 10.0
    cache: LRUTTLCache[str] = LRUTTLCache(max_size=4, ttl_seconds=5.0, clock=lambda: now)
    cache.set("k", "val")
    assert cache.get("k") == "val"
    now = 15.0
    assert cache.get("k") is None


def test_cache_thread_safety_smoke() -> None:
    cache: LRUTTLCache[int] = LRUTTLCache(max_size=32, ttl_seconds=60.0)

    def worker(idx: int) -> None:
        key = f"key-{idx % 20}"
        cache.set(key, idx)
        _ = cache.get(key)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, range(200)))

    assert cache.size <= 32
