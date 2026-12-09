"""Shared test fixtures for DevCopilot test suite."""

from __future__ import annotations

import pytest

from app.config import Settings


@pytest.fixture
def static_settings() -> Settings:
    """Return Settings with no Gemini API key for static-only tests."""
    return Settings(
        gemini_api_key=None,
        gemini_model="gemini-2.5-flash",
        gemini_fallback_model="gemini-2.5-flash-lite",
        gemini_timeout_seconds=10.0,
        gemini_concurrency_limit=2,
        rate_limit_per_minute=10,
        trusted_proxy_hops=1,
        enable_docs=False,
        log_level="INFO",
    )


@pytest.fixture
def ai_settings() -> Settings:
    """Return Settings configured with a dummy Gemini API key for mocked AI tests."""
    return Settings(
        gemini_api_key="test-fake-gemini-key-for-mocked-tests",
        gemini_model="gemini-2.5-flash",
        gemini_fallback_model="gemini-2.5-flash-lite",
        gemini_timeout_seconds=10.0,
        gemini_concurrency_limit=2,
        rate_limit_per_minute=10,
        trusted_proxy_hops=1,
        enable_docs=False,
        log_level="INFO",
    )
