"""FastAPI application factory, routes, error handlers, and static asset serving."""

from __future__ import annotations

import logging
import mimetypes
import sys
from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

_ROOT_DIR = Path(__file__).resolve().parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

from app.analyzer import HybridAnalyzer  # noqa: E402
from app.config import (  # noqa: E402
    APP_NAME,
    APP_VERSION,
    MAX_CODE_CHARS,
    MAX_LOG_CHARS,
    SUPPORTED_MODES,
    Settings,
    load_settings,
)
from app.logging_setup import configure_logging  # noqa: E402
from app.middleware import (  # noqa: E402
    BodySizeLimitMiddleware,
    RequestContextMiddleware,
    build_security_headers,
)
from app.ratelimit import SlidingWindowRateLimiter, extract_client_ip  # noqa: E402
from app.schemas import (  # noqa: E402
    AnalyzeRequest,
    AnalyzeResponse,
    ErrorResponse,
    HealthResponse,
    LimitsInfo,
    MetaResponse,
    ModeInfo,
    ReadyResponse,
)

_logger = logging.getLogger("devcopilot.api")
_STATIC_DIR = Path(__file__).resolve().parent / "static"
_GZIP_MIN_BYTES = 500
_RATE_LIMIT_WINDOW_SECONDS = 60.0


def _register_mime_types() -> None:
    """Ensure ES modules load properly even on Windows registries mapping .js to text/plain."""
    mimetypes.add_type("text/javascript", ".js")
    mimetypes.add_type("text/javascript", ".mjs")
    mimetypes.add_type("text/css", ".css")


def _get_request_id(request: Request) -> str:
    """Return the per-request UUID assigned by RequestContextMiddleware."""
    return str(getattr(request.state, "request_id", "unknown"))


def _format_validation_error(exc: RequestValidationError) -> str:
    """Produce a concise validation error message without echoing user input."""
    messages: list[str] = []
    for err in exc.errors():
        loc_parts = [str(part) for part in err.get("loc", ()) if part != "body"]
        field = ".".join(loc_parts) if loc_parts else "request"
        raw_msg = str(err.get("msg", "Invalid value."))
        cleaned = raw_msg.removeprefix("Value error, ").strip()
        messages.append(cleaned if field == "request" else f"{field}: {cleaned}")
    return "; ".join(messages) if messages else "Invalid request payload."


def _register_exception_handlers(application: FastAPI) -> None:
    """Attach safe, non-leaking JSON error handlers to the FastAPI instance."""

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        """Return HTTP 422 with formatted field errors and request_id."""
        request_id = _get_request_id(request)
        payload = ErrorResponse(error=_format_validation_error(exc), request_id=request_id)
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content=payload.model_dump(mode="json"),
        )

    @application.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        """Return standard HTTP errors wrapped in ErrorResponse with request_id."""
        request_id = _get_request_id(request)
        payload = ErrorResponse(error=str(exc.detail), request_id=request_id)
        return JSONResponse(status_code=exc.status_code, content=payload.model_dump(mode="json"))

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        """Catch unexpected errors without leaking stack traces or secrets."""
        del exc
        request_id = _get_request_id(request)
        _logger.error("unhandled server error", extra={"request_id": request_id, "status": 500})
        payload = ErrorResponse(error="An internal server error occurred.", request_id=request_id)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=payload.model_dump(mode="json"),
            headers=build_security_headers(request_id, path=request.url.path),
        )


def _enforce_rate_limit(
    request: Request,
    rate_limiter: SlidingWindowRateLimiter,
    trusted_proxy_hops: int,
    request_id: str,
) -> JSONResponse | None:
    """Return an HTTP 429 response if the client IP has exhausted its window quota."""
    client_host = request.client.host if request.client else None
    client_ip = extract_client_ip(
        request.headers,
        client_host,
        trusted_proxy_hops=trusted_proxy_hops,
    )
    decision = rate_limiter.check_and_record(client_ip)
    if decision.allowed:
        return None
    err = ErrorResponse(
        error="Rate limit exceeded. Please wait before submitting another request.",
        request_id=request_id,
    )
    return JSONResponse(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        content=err.model_dump(mode="json"),
        headers={"Retry-After": str(decision.retry_after)},
    )


def _register_routes(
    application: FastAPI,
    settings: Settings,
    analyzer: HybridAnalyzer,
    rate_limiter: SlidingWindowRateLimiter,
    resolved_static: Path,
) -> None:
    """Register health probes, API metadata, analysis endpoint, and favicon route."""

    @application.get("/health", response_model=HealthResponse, tags=["system"])
    async def health() -> HealthResponse:
        """Liveness probe endpoint."""
        return HealthResponse(status="ok")

    @application.get("/ready", response_model=ReadyResponse, tags=["system"])
    async def ready() -> ReadyResponse:
        """Readiness probe reporting AI availability and configured model."""
        return ReadyResponse(
            status="ready",
            ai_available=analyzer.ai_available,
            model=settings.gemini_model,
        )

    @application.get("/api/meta", response_model=MetaResponse, tags=["meta"])
    async def meta() -> MetaResponse:
        """Return API version, supported modes, input limits, and AI status."""
        return MetaResponse(
            version=APP_VERSION,
            modes=[ModeInfo(**item) for item in SUPPORTED_MODES],
            limits=LimitsInfo(
                max_code_chars=MAX_CODE_CHARS,
                max_log_chars=MAX_LOG_CHARS,
                max_body_bytes=settings.max_body_bytes,
                rate_per_minute=settings.rate_limit_per_minute,
            ),
            ai_available=analyzer.ai_available,
        )

    @application.post("/api/analyze", response_model=AnalyzeResponse, tags=["analyze"])
    async def analyze(request: Request, body: AnalyzeRequest) -> AnalyzeResponse | JSONResponse:
        """Run deterministic static scanning and optional Gemini AI lifecycle analysis."""
        request_id = _get_request_id(request)
        rate_limit_response = _enforce_rate_limit(
            request,
            rate_limiter,
            settings.trusted_proxy_hops,
            request_id,
        )
        if rate_limit_response is not None:
            return rate_limit_response
        return await analyzer.analyze(body, request_id=request_id)

    @application.get("/favicon.ico", include_in_schema=False)
    async def favicon_ico() -> FileResponse:
        """Serve the SVG brand mark for legacy /favicon.ico requests without 404."""
        return FileResponse(path=str(resolved_static / "favicon.svg"), media_type="image/svg+xml")


def create_app(
    settings: Settings | None = None,
    *,
    analyzer: HybridAnalyzer | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
    static_dir: Path | None = None,
) -> FastAPI:
    """Construct and configure the DevCopilot FastAPI application."""
    _register_mime_types()
    resolved_settings = settings or load_settings()
    configure_logging(resolved_settings.log_level)

    app_analyzer = analyzer or HybridAnalyzer(resolved_settings)
    app_limiter = rate_limiter or SlidingWindowRateLimiter(
        max_requests=resolved_settings.rate_limit_per_minute,
        window_seconds=_RATE_LIMIT_WINDOW_SECONDS,
    )

    docs_url = "/docs" if resolved_settings.enable_docs else None
    redoc_url = "/redoc" if resolved_settings.enable_docs else None
    openapi_url = "/openapi.json" if resolved_settings.enable_docs else None

    application = FastAPI(
        title=APP_NAME,
        version=APP_VERSION,
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
    )
    application.state.settings = resolved_settings
    application.state.analyzer = app_analyzer
    application.state.rate_limiter = app_limiter

    # Middleware order (Starlette wraps last-added as outermost):
    # RequestContextMiddleware -> BodySizeLimitMiddleware -> GZipMiddleware -> router
    application.add_middleware(GZipMiddleware, minimum_size=_GZIP_MIN_BYTES)
    application.add_middleware(
        BodySizeLimitMiddleware, max_body_bytes=resolved_settings.max_body_bytes
    )
    application.add_middleware(RequestContextMiddleware)

    resolved_static = static_dir or _STATIC_DIR
    _register_exception_handlers(application)
    _register_routes(application, resolved_settings, app_analyzer, app_limiter, resolved_static)

    if resolved_static.is_dir():
        # Mounted LAST so API routes and probes always take precedence.
        application.mount(
            "/",
            StaticFiles(directory=str(resolved_static), html=True),
            name="static",
        )

    return application


app = create_app()
