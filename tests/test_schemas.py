"""Tests for request/response Pydantic schemas and configuration loading."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.config import MAX_CODE_CHARS, MAX_LOG_CHARS, ConfigError, load_settings
from app.schemas import AnalysisMode, AnalyzeRequest


def test_analyze_request_defaults_and_trimming() -> None:
    req = AnalyzeRequest(code="  print('hello')  ", language="  python  ")
    assert req.mode == AnalysisMode.REVIEW
    assert req.code == "print('hello')"
    assert req.language == "python"
    assert req.error_log is None
    assert req.use_ai is True


def test_analyze_request_empty_language_falls_back_to_auto() -> None:
    req = AnalyzeRequest(code="x = 1", language="   ")
    assert req.language == "auto"


@pytest.mark.parametrize("bad_code", ["", "   \n\t  "])
def test_analyze_request_rejects_empty_or_whitespace_code(bad_code: str) -> None:
    with pytest.raises(ValidationError):
        AnalyzeRequest(code=bad_code)


def test_analyze_request_rejects_oversized_code() -> None:
    with pytest.raises(ValidationError):
        AnalyzeRequest(code="a" * (MAX_CODE_CHARS + 1))


def test_analyze_request_rejects_nul_bytes() -> None:
    with pytest.raises(ValidationError):
        AnalyzeRequest(code="x = 1\x00y = 2")
    with pytest.raises(ValidationError):
        AnalyzeRequest(code="x = 1", language="py\x00thon")
    with pytest.raises(ValidationError):
        AnalyzeRequest(code="x = 1", error_log="err\x00or")


def test_analyze_request_rejects_oversized_log_and_language() -> None:
    with pytest.raises(ValidationError):
        AnalyzeRequest(code="x = 1", error_log="e" * (MAX_LOG_CHARS + 1))
    with pytest.raises(ValidationError):
        AnalyzeRequest(code="x = 1", language="x" * 31)


def test_debug_mode_requires_error_log() -> None:
    with pytest.raises(ValidationError):
        AnalyzeRequest(mode=AnalysisMode.DEBUG, code="x = 1", error_log=None)
    with pytest.raises(ValidationError):
        AnalyzeRequest(mode=AnalysisMode.DEBUG, code="x = 1", error_log="   ")
    req = AnalyzeRequest(mode=AnalysisMode.DEBUG, code="x = 1", error_log="ZeroDivisionError")
    assert req.error_log == "ZeroDivisionError"


def test_analyze_request_rejects_invalid_mode_and_extra_fields() -> None:
    with pytest.raises(ValidationError):
        AnalyzeRequest(mode="unknown", code="x = 1")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        AnalyzeRequest(code="x = 1", extra_field="bad")  # type: ignore[call-arg]


def test_load_settings_validation(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    empty_env = tmp_path / ".env"
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "not-an-int")
    with pytest.raises(ConfigError):
        load_settings(env_path=empty_env)

    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    with pytest.raises(ConfigError):
        load_settings(env_path=empty_env)

    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "15")
    monkeypatch.setenv("LOG_LEVEL", "INVALID_LEVEL")
    with pytest.raises(ConfigError):
        load_settings(env_path=empty_env)


def test_dotenv_loader_parses_quotes_comments_and_preserves_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# Comment line\n"
        "\n"
        "GEMINI_API_KEY='quoted-test-key'\n"
        'GEMINI_MODEL="gemini-3.5-flash"\n'
        "export RATE_LIMIT_PER_MINUTE=25\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("GEMINI_MODEL", "existing-env-model")
    monkeypatch.delenv("RATE_LIMIT_PER_MINUTE", raising=False)

    settings = load_settings(env_path=env_file)
    assert settings.gemini_api_key == "quoted-test-key"
    # Existing real environment variable must NOT be overridden by .env
    assert settings.gemini_model == "existing-env-model"
    assert settings.rate_limit_per_minute == 25
