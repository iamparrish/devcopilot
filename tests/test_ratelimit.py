"""Tests for sliding-window rate limiter and trusted-hop IP extraction."""

from __future__ import annotations

from app.ratelimit import SlidingWindowRateLimiter, extract_client_ip


def test_rate_limiter_limit_block_and_window_expiry() -> None:
    now = 1000.0
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60.0, clock=lambda: now)

    d1 = limiter.check_and_record("1.2.3.4")
    d2 = limiter.check_and_record("1.2.3.4")
    d3 = limiter.check_and_record("1.2.3.4")
    assert d1.allowed is True
    assert d2.allowed is True
    assert d3.allowed is False
    assert d3.retry_after == 60

    now = 1061.0
    d4 = limiter.check_and_record("1.2.3.4")
    assert d4.allowed is True


def test_rate_limiter_per_ip_isolation_and_stale_cleanup() -> None:
    now = 0.0
    limiter = SlidingWindowRateLimiter(
        max_requests=1, window_seconds=10.0, clock=lambda: now, purge_interval=2
    )
    assert limiter.check_and_record("10.0.0.1").allowed is True
    assert limiter.check_and_record("10.0.0.2").allowed is True
    assert limiter.tracked_ips == 2

    now = 25.0
    limiter.purge_stale_now()
    assert limiter.tracked_ips == 0


def test_extract_client_ip_ignores_spoofed_leftmost_xff() -> None:
    # Client sent spoofed leftmost IP 9.9.9.9; trusted Cloud Run hop appended 203.0.113.5
    headers = {"X-Forwarded-For": "9.9.9.9, 203.0.113.5"}
    ip = extract_client_ip(headers, client_host="10.0.0.2", trusted_proxy_hops=1)
    assert ip == "203.0.113.5"

    # With 2 trusted proxy hops (e.g. LB + Cloud Run)
    headers_two = {"X-Forwarded-For": "9.9.9.9, 203.0.113.5, 172.16.0.1"}
    ip_two = extract_client_ip(headers_two, client_host="10.0.0.2", trusted_proxy_hops=2)
    assert ip_two == "203.0.113.5"

    # Zero hops ignores XFF and uses direct socket peer
    ip_direct = extract_client_ip(headers, client_host="198.51.100.7", trusted_proxy_hops=0)
    assert ip_direct == "198.51.100.7"
