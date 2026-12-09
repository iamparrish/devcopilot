"""Pydantic schemas and enums serving as the single API contract source of truth."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.config import MAX_CODE_CHARS, MAX_LANGUAGE_CHARS, MAX_LOG_CHARS


class AnalysisMode(StrEnum):
    """Supported engineering lifecycle analysis modes."""

    REVIEW = "review"
    SECURITY = "security"
    DEBUG = "debug"
    DIFF = "diff"
    TESTS = "tests"


class EngineType(StrEnum):
    """Execution engine that produced the analysis response."""

    HYBRID = "hybrid"
    STATIC_ONLY = "static-only"


class IssueSource(StrEnum):
    """Origin of a detected issue."""

    SCANNER = "scanner"
    AI = "ai"


class Severity(StrEnum):
    """Standardized issue severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class IssueCategory(StrEnum):
    """Standardized issue categories."""

    BUG = "bug"
    SECURITY = "security"
    PERFORMANCE = "performance"
    STYLE = "style"
    MAINTAINABILITY = "maintainability"
    TESTING = "testing"


class VerdictLabel(StrEnum):
    """Deterministic ship-gate verdict labels."""

    READY = "ready"
    NEEDS_FIXES = "needs_fixes"
    BLOCKED = "blocked"
    UNVERIFIED = "unverified"


class RiskLevel(StrEnum):
    """Pull request risk classification."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class AnalyzeRequest(BaseModel):
    """Validated payload for POST /api/analyze."""

    model_config = ConfigDict(extra="forbid")

    mode: AnalysisMode = AnalysisMode.REVIEW
    code: str
    language: str = "auto"
    error_log: str | None = None
    use_ai: bool = True

    @field_validator("code")
    @classmethod
    def validate_code(cls, value: str) -> str:
        """Reject NUL bytes and enforce trimmed code length bounds."""
        if "\x00" in value:
            raise ValueError("Code must not contain NUL bytes.")
        trimmed = value.strip()
        if not trimmed:
            raise ValueError("Code cannot be empty or whitespace only.")
        if len(trimmed) > MAX_CODE_CHARS:
            raise ValueError(f"Code exceeds maximum length of {MAX_CODE_CHARS} characters.")
        return trimmed

    @field_validator("language")
    @classmethod
    def validate_language(cls, value: str) -> str:
        """Normalize language identifier and reject NUL bytes or excessive length."""
        if "\x00" in value:
            raise ValueError("Language must not contain NUL bytes.")
        trimmed = value.strip()
        if not trimmed:
            return "auto"
        if len(trimmed) > MAX_LANGUAGE_CHARS:
            raise ValueError(f"Language exceeds maximum length of {MAX_LANGUAGE_CHARS} characters.")
        return trimmed

    @field_validator("error_log")
    @classmethod
    def validate_error_log(cls, value: str | None) -> str | None:
        """Reject NUL bytes and enforce trimmed error log length bounds."""
        if value is None:
            return None
        if "\x00" in value:
            raise ValueError("Error log must not contain NUL bytes.")
        trimmed = value.strip()
        if not trimmed:
            return None
        if len(trimmed) > MAX_LOG_CHARS:
            raise ValueError(f"Error log exceeds maximum length of {MAX_LOG_CHARS} characters.")
        return trimmed

    @model_validator(mode="after")
    def validate_debug_requires_log(self) -> AnalyzeRequest:
        """Ensure debug mode includes an error log or stack trace."""
        if self.mode == AnalysisMode.DEBUG and not self.error_log:
            raise ValueError("An error_log is required when mode is 'debug'.")
        return self


class Scores(BaseModel):
    """Quality and risk scores from 0 to 100."""

    overall: int = Field(ge=0, le=100)
    security: int = Field(ge=0, le=100)
    maintainability: int = Field(ge=0, le=100)
    performance: int = Field(ge=0, le=100)
    testability: int = Field(ge=0, le=100)


class ShipVerdict(BaseModel):
    """Deterministic CI/CD ship-gate verdict."""

    label: VerdictLabel
    reason: str


class Issue(BaseModel):
    """Single code issue detected by static scanner or AI."""

    id: str
    source: IssueSource
    severity: Severity
    category: IssueCategory
    line: int | None = Field(default=None, ge=1)
    title: str
    explanation: str
    suggested_fix: str


class PRReviewComment(BaseModel):
    """Inline or file-level comment generated for diff/PR review."""

    file: str | None = None
    line: int | None = Field(default=None, ge=1)
    comment: str


class PRMetadata(BaseModel):
    """Pull request metadata and inline comments for diff mode."""

    title: str
    description: str
    risk_level: RiskLevel
    review_comments: list[PRReviewComment] = Field(default_factory=list)


class TimingsMs(BaseModel):
    """Execution timings in milliseconds."""

    scanner: int = Field(ge=0)
    ai: int | None = Field(default=None, ge=0)


class AnalyzeResponse(BaseModel):
    """Canonical response schema for POST /api/analyze."""

    request_id: str
    mode: AnalysisMode
    engine: EngineType
    ai_notice: str | None = None
    summary: str
    detected_language: str
    scores: Scores
    ship_verdict: ShipVerdict
    issues: list[Issue]
    root_cause: str | None = None
    unit_tests: str | None = None
    untested_scenarios: list[str] = Field(default_factory=list)
    improved_code: str | None = None
    pr: PRMetadata | None = None
    timings_ms: TimingsMs


class ErrorResponse(BaseModel):
    """Standardized API error envelope."""

    error: str
    request_id: str


class HealthResponse(BaseModel):
    """Response for GET /health."""

    status: str


class ReadyResponse(BaseModel):
    """Response for GET /ready."""

    status: str
    ai_available: bool
    model: str


class ModeInfo(BaseModel):
    """Metadata describing an analysis mode."""

    id: str
    label: str
    description: str


class LimitsInfo(BaseModel):
    """Public request limits returned by GET /api/meta."""

    max_code_chars: int
    max_log_chars: int
    max_body_bytes: int
    rate_per_minute: int


class MetaResponse(BaseModel):
    """Response for GET /api/meta."""

    version: str
    modes: list[ModeInfo]
    limits: LimitsInfo
    ai_available: bool
