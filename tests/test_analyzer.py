"""Tests for HybridAnalyzer with fully mocked Gemini responses."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest
from google.genai import errors as genai_errors
from google.genai import types

from app.analyzer import HybridAnalyzer
from app.cache import LRUTTLCache
from app.config import Settings
from app.schemas import (
    AnalysisMode,
    AnalyzeRequest,
    EngineType,
    IssueCategory,
    IssueSource,
    Severity,
    VerdictLabel,
)


def _make_fake_client(handler):
    async def generate_content(*, model, contents, config):
        return await handler(model=model, contents=contents, config=config)

    aio = SimpleNamespace(models=SimpleNamespace(generate_content=generate_content))
    return SimpleNamespace(aio=aio)


def _fake_response(
    text: str, finish_reason: types.FinishReason = types.FinishReason.STOP
) -> SimpleNamespace:
    return SimpleNamespace(
        text=text,
        candidates=[SimpleNamespace(finish_reason=finish_reason)],
    )


async def _noop_sleep(_seconds: float) -> None:
    return None


@pytest.mark.anyio
async def test_hybrid_valid_parse_merge_dedupe_and_normalization(ai_settings: Settings) -> None:
    ai_payload = {
        "summary": "Found SQL injection and an unhandled edge case.",
        "detected_language": "python",
        "security_score": 150,  # will be clamped + constrained by scanner criticals
        "maintainability_score": -10,  # will be clamped to >= 0
        "performance_score": 85,
        "testability_score": 70,
        "issues": [
            {
                "severity": "BOGUS_SEV",  # normalizes to info
                "category": "BOGUS_CAT",  # normalizes to maintainability
                "line": 0,  # normalizes to None
                "title": "Missing input validation",
                "explanation": "Add bounds checks.",
                "suggested_fix": "Validate user_id before querying.",
            },
            {
                # Duplicate of scanner SQL injection on line 2
                "severity": "critical",
                "category": "security",
                "line": 2,
                "title": "Potential SQL injection via dynamic string construction",
                "explanation": "Duplicate from AI",
                "suggested_fix": "Parameterize",
            },
            {
                "severity": "high",
                "category": "bug",
                "line": 999,  # out of range -> None
                "title": "Unhandled DB connection error",
                "explanation": "Connection may fail.",
                "suggested_fix": "Wrap in context manager.",
            },
        ],
        "root_cause": "",
        "unit_tests": "def test_safe(): assert True",
        "untested_scenarios": ["empty user_id"],
        "improved_code": "cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))",
        "pr_title": "",
        "pr_description": "",
        "pr_risk_level": "low",
        "pr_review_comments": [],
    }

    async def handler(*, model, contents, config):
        return _fake_response(json.dumps(ai_payload))

    analyzer = HybridAnalyzer(
        ai_settings,
        client_factory=lambda _k: _make_fake_client(handler),
        sleep_fn=_noop_sleep,
    )
    req = AnalyzeRequest(
        mode=AnalysisMode.REVIEW,
        code=(
            "def get_user(cursor, user_id):\n"
            "    cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')\n"
        ),
    )
    res = await analyzer.analyze(req, request_id="req-1")

    assert res.engine == EngineType.HYBRID
    assert res.ship_verdict.label == VerdictLabel.BLOCKED
    assert res.scores.overall <= 45
    assert 0 <= res.scores.maintainability <= 100
    assert res.pr is None
    assert res.unit_tests == "def test_safe(): assert True"

    # Scanner SQLi + 2 non-duplicate AI issues = 3 total
    assert len(res.issues) == 3
    assert res.issues[0].source == IssueSource.SCANNER
    assert res.issues[0].severity == Severity.CRITICAL
    ai_issues = [i for i in res.issues if i.source == IssueSource.AI]
    assert any(
        i.severity == Severity.INFO
        and i.category == IssueCategory.MAINTAINABILITY
        and i.line is None
        for i in ai_issues
    )
    assert any(i.severity == Severity.HIGH and i.line is None for i in ai_issues)


@pytest.mark.anyio
async def test_missing_key_degrades_to_static_only(static_settings: Settings) -> None:
    analyzer = HybridAnalyzer(static_settings)
    req = AnalyzeRequest(
        mode=AnalysisMode.DIFF,
        code=(
            "diff --git a/app.py b/app.py\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1 +1 @@\n-x=1\n+eval(inp)\n"
        ),
    )
    res = await analyzer.analyze(req, request_id="req-static")
    assert res.engine == EngineType.STATIC_ONLY
    assert res.ai_notice is not None and "not configured" in res.ai_notice
    assert res.ship_verdict.label == VerdictLabel.BLOCKED
    assert res.pr is not None
    assert res.pr.risk_level.value == "high"
    assert "+1/-1" in res.pr.title


@pytest.mark.anyio
async def test_malformed_json_and_truncated_output_degrade(ai_settings: Settings) -> None:
    async def bad_json_handler(*, model, contents, config):
        return _fake_response("{not valid json")

    analyzer1 = HybridAnalyzer(
        ai_settings,
        client_factory=lambda _k: _make_fake_client(bad_json_handler),
        sleep_fn=_noop_sleep,
    )
    res1 = await analyzer1.analyze(AnalyzeRequest(code="x = 1"), request_id="r1")
    assert res1.engine == EngineType.STATIC_ONLY
    assert res1.ai_notice is not None and "invalid" in res1.ai_notice.lower()

    async def truncated_handler(*, model, contents, config):
        return _fake_response('{"summary": "cut', finish_reason=types.FinishReason.MAX_TOKENS)

    analyzer2 = HybridAnalyzer(
        ai_settings,
        client_factory=lambda _k: _make_fake_client(truncated_handler),
        sleep_fn=_noop_sleep,
    )
    res2 = await analyzer2.analyze(AnalyzeRequest(code="x = 2"), request_id="r2")
    assert res2.engine == EngineType.STATIC_ONLY
    assert res2.ai_notice is not None and "truncated" in res2.ai_notice.lower()


@pytest.mark.anyio
async def test_transient_retry_uses_fallback_model_and_succeeds(ai_settings: Settings) -> None:
    models_called: list[str] = []

    async def flaky_handler(*, model, contents, config):
        models_called.append(model)
        if len(models_called) < 3:
            raise genai_errors.APIError(429, {"error": {"message": "rate limited"}}, None)
        return _fake_response(json.dumps({"summary": "Recovered on fallback model.", "issues": []}))

    analyzer = HybridAnalyzer(
        ai_settings,
        client_factory=lambda _k: _make_fake_client(flaky_handler),
        sleep_fn=_noop_sleep,
    )
    res = await analyzer.analyze(AnalyzeRequest(code="x = 1"), request_id="r-retry")
    assert res.engine == EngineType.HYBRID
    assert models_called == [
        "gemini-3.5-flash-lite",
        "gemini-3.5-flash-lite",
        "gemini-3.5-flash",
    ]


@pytest.mark.anyio
async def test_retry_exhaustion_degrades_gracefully(ai_settings: Settings) -> None:
    async def timeout_handler(*, model, contents, config):
        raise TimeoutError("upstream timeout")

    analyzer = HybridAnalyzer(
        ai_settings,
        client_factory=lambda _k: _make_fake_client(timeout_handler),
        sleep_fn=_noop_sleep,
    )
    res = await analyzer.analyze(AnalyzeRequest(code="x = 1"), request_id="r-fail")
    assert res.engine == EngineType.STATIC_ONLY
    assert res.ai_notice is not None and res.ai_notice.startswith("timeout:")
    assert res.ship_verdict.label == VerdictLabel.UNVERIFIED
    assert (
        res.summary == "No known risky patterns detected. This does not mean the code is correct."
    )


@pytest.mark.anyio
async def test_degraded_static_fallback_is_never_cached(ai_settings: Settings) -> None:
    calls = 0

    async def fail_then_succeed(*, model, contents, config):
        nonlocal calls
        calls += 1
        if calls <= 3:
            raise TimeoutError("transient outage")
        return _fake_response(json.dumps({"summary": "AI succeeded on retry.", "issues": []}))

    cache: LRUTTLCache = LRUTTLCache(max_size=16, ttl_seconds=60.0)
    analyzer = HybridAnalyzer(
        ai_settings,
        cache=cache,
        client_factory=lambda _k: _make_fake_client(fail_then_succeed),
        sleep_fn=_noop_sleep,
    )
    req = AnalyzeRequest(code="def add(a, b):\n    return a + b\n", use_ai=True)
    first = await analyzer.analyze(req, request_id="r-degraded")
    assert first.engine == EngineType.STATIC_ONLY
    assert cache.size == 0

    second = await analyzer.analyze(req, request_id="r-recovered")
    assert second.engine == EngineType.HYBRID
    assert cache.size == 1


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("exc_factory", "expected_prefix"),
    [
        (
            lambda: genai_errors.APIError(401, {"error": {"message": "bad key"}}, None),
            "auth_failed:",
        ),
        (
            lambda: genai_errors.APIError(404, {"error": {"message": "missing model"}}, None),
            "model_not_found:",
        ),
        (
            lambda: genai_errors.APIError(429, {"error": {"message": "quota"}}, None),
            "quota_exceeded:",
        ),
        (lambda: TimeoutError("timed out"), "timeout:"),
        (lambda: ConnectionError("dns failed"), "network_error:"),
    ],
)
async def test_all_ai_notice_categories_from_failures(
    ai_settings: Settings, exc_factory, expected_prefix: str
) -> None:
    async def failing_handler(*, model, contents, config):
        raise exc_factory()

    analyzer = HybridAnalyzer(
        ai_settings,
        client_factory=lambda _k: _make_fake_client(failing_handler),
        sleep_fn=_noop_sleep,
    )
    res = await analyzer.analyze(AnalyzeRequest(code="x = 1"), request_id="r-cat")
    assert res.engine == EngineType.STATIC_ONLY
    assert res.ai_notice is not None and res.ai_notice.startswith(expected_prefix)
    assert res.ship_verdict.label == VerdictLabel.UNVERIFIED


@pytest.mark.anyio
async def test_safety_blocked_and_disabled_by_user_categories(ai_settings: Settings) -> None:
    async def safety_handler(*, model, contents, config):
        return _fake_response("", finish_reason=types.FinishReason.SAFETY)

    analyzer = HybridAnalyzer(
        ai_settings,
        client_factory=lambda _k: _make_fake_client(safety_handler),
        sleep_fn=_noop_sleep,
    )
    blocked = await analyzer.analyze(AnalyzeRequest(code="x = 1"), request_id="r-safe")
    assert blocked.ai_notice is not None and blocked.ai_notice.startswith("safety_blocked:")

    disabled = await analyzer.analyze(
        AnalyzeRequest(code="x = 1", use_ai=False), request_id="r-off"
    )
    assert disabled.ai_notice is not None and disabled.ai_notice.startswith("disabled_by_user:")
    assert disabled.ship_verdict.label == VerdictLabel.UNVERIFIED


@pytest.mark.anyio
async def test_cache_hit_calls_model_once_and_assigns_fresh_request_id(
    ai_settings: Settings,
) -> None:
    call_count = 0

    async def ok_handler(*, model, contents, config):
        nonlocal call_count
        call_count += 1
        return _fake_response(json.dumps({"summary": "Clean code.", "issues": []}))

    cache: LRUTTLCache = LRUTTLCache(max_size=16, ttl_seconds=60.0)
    analyzer = HybridAnalyzer(
        ai_settings,
        cache=cache,
        client_factory=lambda _k: _make_fake_client(ok_handler),
        sleep_fn=_noop_sleep,
    )
    req = AnalyzeRequest(code="def ok():\n    return 42\n")
    first = await analyzer.analyze(req, request_id="req-first")
    second = await analyzer.analyze(req, request_id="req-second")

    assert call_count == 1
    assert first.request_id == "req-first"
    assert second.request_id == "req-second"
    assert second.summary == first.summary


@pytest.mark.anyio
async def test_semaphore_limits_concurrent_gemini_calls(ai_settings: Settings) -> None:
    active = 0
    peak_active = 0

    async def slow_handler(*, model, contents, config):
        nonlocal active, peak_active
        active += 1
        peak_active = max(peak_active, active)
        await asyncio.sleep(0.03)
        active -= 1
        return _fake_response(json.dumps({"summary": "Done.", "issues": []}))

    analyzer = HybridAnalyzer(
        ai_settings,
        client_factory=lambda _k: _make_fake_client(slow_handler),
        sleep_fn=_noop_sleep,
    )
    tasks = [
        analyzer.analyze(AnalyzeRequest(code=f"x = {i}"), request_id=f"req-{i}") for i in range(5)
    ]
    await asyncio.gather(*tasks)
    assert peak_active <= ai_settings.gemini_concurrency_limit
