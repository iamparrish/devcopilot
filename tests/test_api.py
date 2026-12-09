"""API endpoint, security header, rate-limit, and error-handling tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.analyzer import HybridAnalyzer
from app.config import Settings
from app.main import create_app
from app.ratelimit import SlidingWindowRateLimiter
from app.schemas import AnalysisMode


@pytest.mark.anyio
async def test_health_ready_meta_and_docs_disabled(static_settings: Settings) -> None:
    app = create_app(static_settings)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        health = await client.get("/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok"}

        ready = await client.get("/ready")
        assert ready.status_code == 200
        assert ready.json() == {
            "status": "ready",
            "ai_available": False,
            "model": "gemini-3.5-flash-lite",
        }

        meta = await client.get("/api/meta")
        assert meta.status_code == 200
        meta_json = meta.json()
        assert len(meta_json["modes"]) == 5
        assert meta_json["limits"]["max_code_chars"] == 20000
        assert meta_json["ai_available"] is False

        assert (await client.get("/docs")).status_code == 404
        assert (await client.get("/redoc")).status_code == 404
        assert (await client.get("/openapi.json")).status_code == 404


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("mode", "extra"),
    [
        (AnalysisMode.REVIEW, {}),
        (AnalysisMode.SECURITY, {}),
        (AnalysisMode.DEBUG, {"error_log": "ZeroDivisionError: division by zero"}),
        (AnalysisMode.DIFF, {}),
        (AnalysisMode.TESTS, {}),
    ],
)
async def test_analyze_all_modes_static_only_and_security_headers(
    static_settings: Settings, mode: AnalysisMode, extra: dict[str, str]
) -> None:
    app = create_app(static_settings)
    transport = ASGITransport(app=app)
    code = (
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x=1\n+eval(y)\n"
        if mode == AnalysisMode.DIFF
        else "def calc(x):\n    return eval(x)\n"
    )
    payload = {"mode": mode.value, "code": code, "use_ai": False, **extra}
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post("/api/analyze", json=payload)

    assert res.status_code == 200
    body = res.json()
    assert body["mode"] == mode.value
    assert body["engine"] == "static-only"
    assert body["ship_verdict"]["label"] == "blocked"
    assert res.headers["x-request-id"] == body["request_id"]
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["referrer-policy"] == "no-referrer"
    assert res.headers["cross-origin-opener-policy"] == "same-origin"
    assert res.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in res.headers["content-security-policy"]


@pytest.mark.anyio
async def test_analyze_validation_error_never_echoes_user_input(
    static_settings: Settings,
) -> None:
    app = create_app(static_settings)
    transport = ASGITransport(app=app)
    secret_marker = "UNIQUE_USER_PAYLOAD_SHOULD_NOT_ECHO"
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/api/analyze",
            json={"mode": "debug", "code": secret_marker},
        )
    assert res.status_code == 422
    data = res.json()
    assert data["request_id"] == res.headers["x-request-id"]
    assert secret_marker not in res.text
    assert "error_log" in data["error"]


@pytest.mark.anyio
async def test_analyze_rate_limit_429_and_retry_after(static_settings: Settings) -> None:
    limiter = SlidingWindowRateLimiter(max_requests=1, window_seconds=60.0)
    app = create_app(static_settings, rate_limiter=limiter)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        first = await client.post(
            "/api/analyze",
            json={"mode": "review", "code": "x = 1", "use_ai": False},
            headers={"X-Forwarded-For": "1.1.1.1, 203.0.113.10"},
        )
        assert first.status_code == 200

        # Spoofed leftmost IP changes, trusted rightmost hop stays the same -> 429
        second = await client.post(
            "/api/analyze",
            json={"mode": "review", "code": "x = 2", "use_ai": False},
            headers={"X-Forwarded-For": "9.9.9.9, 203.0.113.10"},
        )
        assert second.status_code == 429
        assert int(second.headers["retry-after"]) >= 1
        assert second.json()["request_id"] == second.headers["x-request-id"]


@pytest.mark.anyio
async def test_analyze_body_size_limit_413(static_settings: Settings) -> None:
    small_settings = Settings(
        gemini_api_key=None,
        max_body_bytes=120,
        rate_limit_per_minute=10,
    )
    app = create_app(small_settings)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/api/analyze",
            json={"mode": "review", "code": "x = '" + ("a" * 200) + "'"},
        )
    assert res.status_code == 413
    assert res.json()["request_id"] == res.headers["x-request-id"]


@pytest.mark.anyio
async def test_unhandled_exception_returns_generic_500_without_trace(
    static_settings: Settings,
) -> None:
    class BrokenAnalyzer(HybridAnalyzer):
        async def analyze(self, request, request_id):
            raise RuntimeError("secret-db-password-leak")

    app = create_app(static_settings, analyzer=BrokenAnalyzer(static_settings))
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/api/analyze",
            json={"mode": "review", "code": "x = 1", "use_ai": False},
        )
    assert res.status_code == 500
    assert "secret-db-password-leak" not in res.text
    assert res.json()["error"] == "An internal server error occurred."
    assert res.json()["request_id"] == res.headers["x-request-id"]


@pytest.mark.anyio
async def test_static_js_mime_type_and_gzip_compression(
    static_settings: Settings, tmp_path: Path
) -> None:
    js_dir = tmp_path / "js"
    js_dir.mkdir(parents=True)
    # Large enough (> 500 bytes) to trigger GZipMiddleware
    (js_dir / "main.js").write_text("export const x = '" + ("a" * 800) + "';\n", encoding="utf-8")
    (tmp_path / "index.html").write_text("<!doctype html><html></html>", encoding="utf-8")

    app = create_app(static_settings, static_dir=tmp_path)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        js_res = await client.get("/js/main.js", headers={"Accept-Encoding": "gzip"})
        html_res = await client.get("/")

    assert js_res.status_code == 200
    assert "javascript" in js_res.headers["content-type"]
    assert js_res.headers.get("content-encoding") == "gzip"
    assert html_res.status_code == 200
    assert "script-src 'self'" in html_res.headers["content-security-policy"]


@pytest.mark.anyio
async def test_favicon_routes_return_svg_with_security_headers(static_settings: Settings) -> None:
    app = create_app(static_settings)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        svg_res = await client.get("/favicon.svg")
        ico_res = await client.get("/favicon.ico")

    assert svg_res.status_code == 200
    assert "image/svg+xml" in svg_res.headers["content-type"]
    assert "x-content-type-options" in svg_res.headers

    assert ico_res.status_code == 200
    assert "image/svg+xml" in ico_res.headers["content-type"]
    assert "content-security-policy" in ico_res.headers
