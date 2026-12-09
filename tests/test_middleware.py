"""Tests for pure ASGI middleware and log redaction."""

from __future__ import annotations

import json
import logging

import pytest
from httpx import ASGITransport, AsyncClient

from app.logging_setup import JsonFormatter, redact_secrets
from app.middleware import BodySizeLimitMiddleware, RequestContextMiddleware


async def _echo_app(scope, receive, send):
    body = b""
    while True:
        message = await receive()
        if message["type"] == "http.request":
            body += message.get("body", b"")
            if not message.get("more_body", False):
                break
    resp = json.dumps({"received": len(body)}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": 200,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(resp)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": resp, "more_body": False})


@pytest.mark.anyio
async def test_middleware_adds_security_headers_and_request_id() -> None:
    app = RequestContextMiddleware(BodySizeLimitMiddleware(_echo_app, max_body_bytes=128))
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post("/api/echo", json={"ok": True})
    assert res.status_code == 200
    assert res.headers["x-request-id"]
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["cache-control"] == "no-store"
    assert "script-src 'self'" in res.headers["content-security-policy"]


@pytest.mark.anyio
async def test_body_size_limit_rejects_content_length_and_streamed_payload() -> None:
    app = RequestContextMiddleware(BodySizeLimitMiddleware(_echo_app, max_body_bytes=64))
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post("/api/echo", content=b"x" * 100)
        assert res.status_code == 413
        payload = res.json()
        assert "exceeds maximum size" in payload["error"]
        assert payload["request_id"] == res.headers["x-request-id"]

        # Streamed request without Content-Length header
        async def stream_chunks():
            yield b"a" * 40
            yield b"b" * 40

        stream_res = await client.post("/api/echo", content=stream_chunks())
        assert stream_res.status_code == 413


def test_logging_redacts_secrets_in_json() -> None:
    fake_gkey = "AIza" + "SyD1234567890abcdef"
    raw = f"key={fake_gkey} token=secret123 Bearer mySecretJwt"
    redacted = redact_secrets(raw)
    assert "AIza" not in redacted
    assert "secret123" not in redacted
    assert "mySecretJwt" not in redacted

    formatter = JsonFormatter()
    record = logging.LogRecord(
        name="devcopilot.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=f"failed with {fake_gkey}",
        args=(),
        exc_info=None,
    )
    record.request_id = "req-1"
    parsed = json.loads(formatter.format(record))
    assert parsed["request_id"] == "req-1"
    assert "AIza" not in parsed["message"]
