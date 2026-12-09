"""Configuration, constants, safe .env loading, and custom exceptions for DevCopilot."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from pathlib import Path

APP_NAME = "DevCopilot"
APP_VERSION = "1.0.0"

# Input and payload limits
MAX_CODE_CHARS = 20_000
MAX_LOG_CHARS = 5_000
MAX_LANGUAGE_CHARS = 30
MAX_BODY_BYTES = 100 * 1024  # 100 KB

# Scanner and caching bounds
MAX_SCANNER_ISSUES = 50
CACHE_MAX_SIZE = 128
CACHE_TTL_SECONDS = 3600

# Gemini defaults (verified against live Gemini API & google-genai SDK)
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_GEMINI_FALLBACK_MODEL = "gemini-3.5-flash"
DEFAULT_GEMINI_TIMEOUT_SECONDS = 45.0
DEFAULT_GEMINI_CONCURRENCY_LIMIT = 4
AI_TEMPERATURE = 0.2
AI_MAX_OUTPUT_TOKENS = 8192

# Rate limiting and proxy defaults
# Cloud Run appends the client IP and edge proxy hops to X-Forwarded-For;
# taking TRUSTED_PROXY_HOPS (default 1) from the right resists spoofed leftmost headers.
DEFAULT_RATE_LIMIT_PER_MINUTE = 10
DEFAULT_TRUSTED_PROXY_HOPS = 1

_DEFAULT_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
_MIN_QUOTED_VALUE_LEN = 2

SUPPORTED_MODES: tuple[dict[str, str], ...] = (
    {
        "id": "review",
        "label": "Code Review",
        "description": "General review covering bugs, performance, maintainability, and style.",
    },
    {
        "id": "security",
        "label": "Security Audit",
        "description": (
            "OWASP-style audit for injection, secrets, unsafe deserialization, and weak crypto."
        ),
    },
    {
        "id": "debug",
        "label": "Debug & Fix",
        "description": "Correlate code with an error log or stack trace to pinpoint root cause.",
    },
    {
        "id": "diff",
        "label": "PR / Diff Review",
        "description": "Analyze a unified git diff for risk, PR metadata, and review comments.",
    },
    {
        "id": "tests",
        "label": "Test Generation",
        "description": "Generate edge-case unit tests and identify untested code paths.",
    },
)


class ConfigError(Exception):
    """Raised when application configuration is invalid."""


class AnalysisError(Exception):
    """Raised when analysis encounters an unexpected unrecoverable error."""


@dataclass(frozen=True, slots=True)
class Settings:
    """Immutable runtime settings loaded from environment variables."""

    gemini_api_key: str | None = None
    gemini_model: str = DEFAULT_GEMINI_MODEL
    gemini_fallback_model: str | None = DEFAULT_GEMINI_FALLBACK_MODEL
    gemini_timeout_seconds: float = DEFAULT_GEMINI_TIMEOUT_SECONDS
    gemini_concurrency_limit: int = DEFAULT_GEMINI_CONCURRENCY_LIMIT
    rate_limit_per_minute: int = DEFAULT_RATE_LIMIT_PER_MINUTE
    trusted_proxy_hops: int = DEFAULT_TRUSTED_PROXY_HOPS
    enable_docs: bool = False
    log_level: str = "INFO"
    max_body_bytes: int = MAX_BODY_BYTES
    cache_max_size: int = CACHE_MAX_SIZE
    cache_ttl_seconds: int = CACHE_TTL_SECONDS


def _parse_dotenv_line(raw_line: str) -> tuple[str, str] | None:
    """Parse one KEY=VALUE line from a .env file, returning None for comments/blanks."""
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return None
    if line.startswith("export "):
        line = line[7:].strip()
    if "=" not in line:
        return None
    key, raw_value = line.split("=", 1)
    key = key.strip()
    if not key:
        return None
    value = raw_value.strip()
    if len(value) >= _MIN_QUOTED_VALUE_LEN and value[0] == value[-1] and value[0] in {"'", '"'}:
        value = value[1:-1]
    return key, value


def load_dotenv_file(env_path: Path | None = None) -> None:
    """Load KEY=VALUE pairs from a local .env file without overriding os.environ."""
    path = env_path if env_path is not None else _DEFAULT_ENV_PATH
    if not path.is_file():
        return

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        parsed = _parse_dotenv_line(raw_line)
        if parsed is None:
            continue
        key, value = parsed
        if key not in os.environ:
            os.environ[key] = value


def _parse_int_env(name: str, default: int, *, minimum: int, maximum: int) -> int:
    """Parse a bounded integer environment variable, raising ConfigError if invalid."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer.") from exc
    if value < minimum or value > maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}.")
    return value


def _parse_float_env(name: str, default: float, *, minimum: float, maximum: float) -> float:
    """Parse a bounded floating-point environment variable, raising ConfigError if invalid."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number.") from exc
    if value < minimum or value > maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}.")
    return value


def _load_gemini_models() -> tuple[str, str | None]:
    """Read primary and optional fallback Gemini model names from the environment."""
    model = (os.getenv("GEMINI_MODEL") or DEFAULT_GEMINI_MODEL).strip()
    if not model:
        raise ConfigError("GEMINI_MODEL cannot be empty.")

    fallback_raw = os.getenv("GEMINI_FALLBACK_MODEL")
    if fallback_raw is None:
        return model, DEFAULT_GEMINI_FALLBACK_MODEL
    return model, fallback_raw.strip() or None


def _parse_log_level() -> str:
    """Validate and normalize the LOG_LEVEL environment variable."""
    log_level = (os.getenv("LOG_LEVEL") or "INFO").strip().upper()
    if log_level not in logging.getLevelNamesMapping():
        raise ConfigError(f"Unsupported LOG_LEVEL: {log_level}")
    return log_level


def load_settings(env_path: Path | None = None) -> Settings:
    """Load and validate application settings from .env and environment variables."""
    load_dotenv_file(env_path)

    api_key_raw = os.getenv("GEMINI_API_KEY")
    api_key = api_key_raw.strip() if api_key_raw and api_key_raw.strip() else None
    model, fallback_model = _load_gemini_models()
    enable_docs_raw = (os.getenv("ENABLE_DOCS") or "0").strip().lower()

    return Settings(
        gemini_api_key=api_key,
        gemini_model=model,
        gemini_fallback_model=fallback_model,
        gemini_timeout_seconds=_parse_float_env(
            "GEMINI_TIMEOUT_SECONDS", DEFAULT_GEMINI_TIMEOUT_SECONDS, minimum=1.0, maximum=300.0
        ),
        gemini_concurrency_limit=_parse_int_env(
            "GEMINI_CONCURRENCY_LIMIT", DEFAULT_GEMINI_CONCURRENCY_LIMIT, minimum=1, maximum=64
        ),
        rate_limit_per_minute=_parse_int_env(
            "RATE_LIMIT_PER_MINUTE", DEFAULT_RATE_LIMIT_PER_MINUTE, minimum=1, maximum=10_000
        ),
        trusted_proxy_hops=_parse_int_env(
            "TRUSTED_PROXY_HOPS", DEFAULT_TRUSTED_PROXY_HOPS, minimum=0, maximum=10
        ),
        enable_docs=enable_docs_raw in {"1", "true", "yes"},
        log_level=_parse_log_level(),
    )
