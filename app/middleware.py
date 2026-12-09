"""Pure ASGI middleware for request IDs, security headers, access logs, and body size caps."""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from app.config import MAX_BODY_BYTES

ASGIApp = Callable[
    [
        MutableMapping[str, Any],
        Callable[[], Awaitable[MutableMapping[str, Any]]],
        Callable[[MutableMapping[str, Any]], Awaitable[None]],
    ],
    Awaitable[None],
]

_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"content-security-policy", _CSP_HEADER.encode("ascii")),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
)


def build_security_headers(request_id: str, path: str = "/api") -> dict[str, str]:
    """Return security headers as a plain string dict for exception responses."""
    headers = {k.decode("ascii"): v.decode("ascii") for k, v in _SECURITY_HEADERS}
    headers["x-request-id"] = request_id
    if path.startswith("/api"):
        headers["cache-control"] = "no-store"
    return headers


_access_logger = logging.getLogger("devcopilot.access")


def _extract_header(headers: list[tuple[bytes, bytes]], name: bytes) -> bytes | None:
    target = name.lower()
    for key, value in headers:
        if key.lower() == target:
            return value
    return None


def _upsert_header(headers: list[tuple[bytes, bytes]], name: bytes, value: bytes) -> None:
    target = name.lower()
    for idx, (existing_key, _) in enumerate(headers):
        if existing_key.lower() == target:
            headers[idx] = (existing_key, value)
            return
    headers.append((name, value))


class _PayloadTooLarge(Exception):
    """Internal signal raised when streamed body exceeds the size cap."""


class RequestContextMiddleware:
    """Pure ASGI middleware adding request IDs, security headers, and access logging."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(
        self,
        scope: MutableMapping[str, Any],
        receive: Callable[[], Awaitable[MutableMapping[str, Any]]],
        send: Callable[[MutableMapping[str, Any]], Awaitable[None]],
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = uuid.uuid4().hex
        state = scope.setdefault("state", {})
        state["request_id"] = request_id

        path: str = scope.get("path", "/")
        method: str = scope.get("method", "GET")
        start_time = time.monotonic()
        status_code = 500

        async def send_with_headers(message: MutableMapping[str, Any]) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 500))
                headers = list(message.get("headers", []))
                _upsert_header(headers, b"x-request-id", request_id.encode("ascii"))
                for header_name, header_value in _SECURITY_HEADERS:
                    _upsert_header(headers, header_name, header_value)

                if path.startswith("/api"):
                    _upsert_header(headers, b"cache-control", b"no-store")
                elif path == "/" or path.startswith(("/css/", "/js/")):
                    if _extract_header(headers, b"cache-control") is None:
                        _upsert_header(headers, b"cache-control", b"no-cache")

                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, receive, send_with_headers)
        finally:
            duration_ms = round((time.monotonic() - start_time) * 1000, 2)
            _access_logger.info(
                "request completed",
                extra={
                    "request_id": request_id,
                    "method": method,
                    "path": path,
                    "status": status_code,
                    "duration_ms": duration_ms,
                },
            )


class BodySizeLimitMiddleware:
    """Pure ASGI middleware rejecting oversized request payloads with HTTP 413."""

    def __init__(self, app: ASGIApp, max_body_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def _send_413(
        self,
        scope: MutableMapping[str, Any],
        send: Callable[[MutableMapping[str, Any]], Awaitable[None]],
    ) -> None:
        request_id = str(scope.get("state", {}).get("request_id") or uuid.uuid4().hex)
        body = json.dumps(
            {
                "error": f"Request payload exceeds maximum size of {self.max_body_bytes} bytes.",
                "request_id": request_id,
            }
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"x-request-id", request_id.encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})

    async def __call__(
        self,
        scope: MutableMapping[str, Any],
        receive: Callable[[], Awaitable[MutableMapping[str, Any]]],
        send: Callable[[MutableMapping[str, Any]], Awaitable[None]],
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = list(scope.get("headers", []))
        content_length_raw = _extract_header(headers, b"content-length")
        if content_length_raw is not None:
            try:
                content_length = int(content_length_raw.decode("ascii").strip())
            except ValueError:
                content_length = -1
            if content_length > self.max_body_bytes:
                await self._send_413(scope, send)
                return

        bytes_received = 0
        response_started = False

        async def guarded_receive() -> MutableMapping[str, Any]:
            nonlocal bytes_received
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                bytes_received += len(chunk)
                if bytes_received > self.max_body_bytes:
                    raise _PayloadTooLarge()
            return message

        async def tracked_send(message: MutableMapping[str, Any]) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, guarded_receive, tracked_send)
        except _PayloadTooLarge:
            if not response_started:
                await self._send_413(scope, send)
