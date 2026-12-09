"""Hybrid analysis engine combining deterministic scanning with Gemini structured output."""

from __future__ import annotations

import asyncio
import json
import logging
import random
import re
import time
from collections.abc import Awaitable, Callable, Sequence
from typing import Protocol

from google import genai
from google.genai import errors as genai_errors
from google.genai import types
from pydantic import BaseModel, Field, ValidationError

from app.cache import LRUTTLCache, make_cache_key
from app.config import (
    AI_MAX_OUTPUT_TOKENS,
    AI_TEMPERATURE,
    MAX_LANGUAGE_CHARS,
    AnalysisError,
    Settings,
)
from app.prompts import BuiltPrompt, build_analysis_prompt
from app.scanner import baseline_scores, detect_language, scan_code, summarize_diff
from app.schemas import (
    AnalysisMode,
    AnalyzeRequest,
    AnalyzeResponse,
    EngineType,
    Issue,
    IssueCategory,
    IssueSource,
    PRMetadata,
    PRReviewComment,
    RiskLevel,
    Scores,
    Severity,
    TimingsMs,
)
from app.verdict import compute_ship_verdict

_logger = logging.getLogger("devcopilot.analyzer")

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

_VALID_SEVERITIES = {s.value: s for s in Severity}
_VALID_CATEGORIES = {c.value: c for c in IssueCategory}
_VALID_RISK_LEVELS = {r.value: r for r in RiskLevel}
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")

_API_ERROR_CATEGORIES: dict[int, str] = {
    401: "auth_failed",
    403: "auth_failed",
    404: "model_not_found",
    429: "quota_exceeded",
    408: "timeout",
    504: "timeout",
}
_HTTP_NOT_FOUND = 404
_TRANSIENT_API_CODES = frozenset({429, 500, 502, 503, 504})
_SAFETY_FINISH_REASONS = frozenset(
    {
        types.FinishReason.SAFETY,
        types.FinishReason.RECITATION,
        types.FinishReason.BLOCKLIST,
        types.FinishReason.PROHIBITED_CONTENT,
        types.FinishReason.SPII,
    }
)

_MAX_GEMINI_ATTEMPTS = 3
_RETRY_BASE_SECONDS = 0.4
_RETRY_MAX_JITTER_SECONDS = 0.25

_MAX_AI_ISSUES = 30
_MAX_TITLE_CHARS = 160
_MAX_DETAIL_CHARS = 1000
_MAX_SUMMARY_CHARS = 2000
_MAX_ROOT_CAUSE_CHARS = 2500
_MAX_UNIT_TESTS_CHARS = 12_000
_MAX_IMPROVED_CODE_CHARS = 20_000
_MAX_PR_COMMENTS = 25
_MAX_PR_COMMENT_CHARS = 800
_MAX_UNTESTED_SCENARIOS = 15
_MAX_SCENARIO_CHARS = 300

_STATIC_PR_HIGH_CHURN = 300
_STATIC_PR_MEDIUM_CHURN = 80
_STATIC_PR_MAX_FILES_IN_DESC = 5
_STATIC_PR_MAX_COMMENTS = 10

_SCORE_WEIGHTS: dict[str, float] = {
    "security": 0.35,
    "maintainability": 0.30,
    "performance": 0.20,
    "testability": 0.15,
}
_SECURITY_AI_HEADROOM = 10
_CRITICAL_OVERALL_CAP = 45
_HIGH_OVERALL_CAP = 74

_NOTICE_MESSAGES: dict[str, str] = {
    "missing_key": "Gemini API key is not configured.",
    "auth_failed": "Gemini API authentication or permission failed.",
    "model_not_found": "Configured Gemini model was not found.",
    "quota_exceeded": "Gemini API quota or rate limit was exceeded.",
    "timeout": "Gemini API request timed out.",
    "truncated_output": "Gemini response was truncated at max output tokens.",
    "safety_blocked": "Gemini response was blocked by safety filters.",
    "invalid_output": "Gemini returned malformed or incomplete structured output.",
    "network_error": "Network or upstream service error contacting Gemini API.",
    "disabled_by_user": "AI review was disabled in request settings.",
}


class AsyncModelsProtocol(Protocol):
    """Minimal async models interface required from a GenAI client."""

    async def generate_content(
        self,
        *,
        model: str,
        contents: str,
        config: types.GenerateContentConfig,
    ) -> object: ...


class AsyncGenAIProtocol(Protocol):
    """Minimal async namespace required from a GenAI client."""

    @property
    def models(self) -> AsyncModelsProtocol: ...


class GenAIClientProtocol(Protocol):
    """Protocol satisfied by google.genai.Client and test doubles."""

    @property
    def aio(self) -> AsyncGenAIProtocol: ...


# Flat, union-free, enum-free schema dedicated to Gemini structured JSON output.
class AIIssueItem(BaseModel):
    """Single issue returned by the Gemini model."""

    severity: str
    category: str
    line: int = 0
    title: str
    explanation: str
    suggested_fix: str


class AIPRComment(BaseModel):
    """Single PR review comment returned by the Gemini model."""

    file: str = ""
    line: int = 0
    comment: str


class AIAnalysisOutput(BaseModel):
    """Structured output schema enforced by Gemini GenerateContentConfig."""

    summary: str
    detected_language: str = ""
    security_score: int = 80
    maintainability_score: int = 80
    performance_score: int = 80
    testability_score: int = 80
    issues: list[AIIssueItem] = Field(default_factory=list)
    root_cause: str = ""
    unit_tests: str = ""
    untested_scenarios: list[str] = Field(default_factory=list)
    improved_code: str = ""
    pr_title: str = ""
    pr_description: str = ""
    pr_risk_level: str = "medium"
    pr_review_comments: list[AIPRComment] = Field(default_factory=list)


class _ParseFailureError(Exception):
    """Raised internally when Gemini returns malformed or unparseable JSON."""


class _TruncatedOutputError(Exception):
    """Raised when Gemini stops due to MAX_TOKENS."""


class _SafetyBlockedError(Exception):
    """Raised when Gemini stops due to safety or policy filters."""


def _format_notice(category: str) -> str:
    """Format a safe human-readable AI notice prefixed with its machine category."""
    detail = _NOTICE_MESSAGES.get(category, _NOTICE_MESSAGES["network_error"])
    return f"{category}: {detail}"


def _classify_failure(exc: Exception) -> str:
    """Map an exception into a safe, standardized ai_notice category."""
    internal_map: tuple[tuple[type[Exception], str], ...] = (
        (_TruncatedOutputError, "truncated_output"),
        (_SafetyBlockedError, "safety_blocked"),
        (_ParseFailureError, "invalid_output"),
        (TimeoutError, "timeout"),
    )
    for exc_type, category in internal_map:
        if isinstance(exc, exc_type):
            return category
    if isinstance(exc, genai_errors.APIError):
        code = getattr(exc, "code", None)
        if isinstance(code, int):
            return _API_ERROR_CATEGORIES.get(code, "network_error")
    return "network_error"


def _clamp_score(value: int) -> int:
    """Clamp an integer score to the inclusive [0, 100] range."""
    return max(0, min(100, int(value)))


def _truncate_text(text: str, max_len: int) -> str:
    """Trim whitespace and truncate text cleanly to at most max_len characters."""
    cleaned = text.strip()
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3].rstrip() + "..."


def _normalize_title(title: str) -> str:
    """Normalize an issue title for duplicate detection across scanner and AI output."""
    return _NON_ALNUM_RE.sub(" ", title.lower()).strip()


def _normalize_ai_issue(raw: AIIssueItem, idx: int, max_line: int | None) -> Issue:
    """Convert raw structured AI issue data into a bounded domain Issue model."""
    severity = _VALID_SEVERITIES.get(raw.severity.strip().lower(), Severity.INFO)
    category = _VALID_CATEGORIES.get(raw.category.strip().lower(), IssueCategory.MAINTAINABILITY)
    if raw.line < 1 or (max_line is not None and raw.line > max_line):
        line: int | None = None
    else:
        line = raw.line
    return Issue(
        id=f"AI-{idx:03d}",
        source=IssueSource.AI,
        severity=severity,
        category=category,
        line=line,
        title=_truncate_text(raw.title or "AI finding", _MAX_TITLE_CHARS),
        explanation=_truncate_text(
            raw.explanation or "Detected by AI analysis.", _MAX_DETAIL_CHARS
        ),
        suggested_fix=_truncate_text(
            raw.suggested_fix or "Review and address this finding.", _MAX_DETAIL_CHARS
        ),
    )


def _merge_issues(scanner_issues: Sequence[Issue], ai_issues: Sequence[Issue]) -> list[Issue]:
    """Merge scanner and AI issues, deduplicate, sort by severity/line, and assign stable IDs."""
    merged: list[Issue] = []
    seen: set[tuple[int | None, IssueCategory, str]] = set()

    for item in [*scanner_issues, *ai_issues]:
        key = (item.line, item.category, _normalize_title(item.title))
        if key in seen:
            continue
        seen.add(key)
        merged.append(item)

    merged.sort(key=lambda item: (_SEVERITY_RANK[item.severity], item.line or 0, item.title))

    scanner_idx = 0
    ai_idx = 0
    final_issues: list[Issue] = []
    for item in merged:
        if item.source == IssueSource.SCANNER:
            scanner_idx += 1
            new_id = f"SCN-{scanner_idx:03d}"
        else:
            ai_idx += 1
            new_id = f"AI-{ai_idx:03d}"
        final_issues.append(item.model_copy(update={"id": new_id}))
    return final_issues


def _merge_scores(
    scanner_scores: Scores, ai_output: AIAnalysisOutput, issues: Sequence[Issue]
) -> Scores:
    """Combine scanner baseline scores with AI scores while preserving severe caps."""
    del scanner_scores  # Recomputed from merged issues so scanner + AI findings both count.
    merged_baseline = baseline_scores(issues)
    blended = {
        "security": min(
            round(0.5 * merged_baseline.security + 0.5 * _clamp_score(ai_output.security_score)),
            merged_baseline.security + _SECURITY_AI_HEADROOM,
        ),
        "maintainability": round(
            0.5 * merged_baseline.maintainability
            + 0.5 * _clamp_score(ai_output.maintainability_score)
        ),
        "performance": round(
            0.5 * merged_baseline.performance + 0.5 * _clamp_score(ai_output.performance_score)
        ),
        "testability": round(
            0.5 * merged_baseline.testability + 0.5 * _clamp_score(ai_output.testability_score)
        ),
    }

    overall = round(sum(_SCORE_WEIGHTS[dim] * blended[dim] for dim in _SCORE_WEIGHTS))
    if any(issue.severity == Severity.CRITICAL for issue in issues):
        overall = min(overall, _CRITICAL_OVERALL_CAP)
    elif any(issue.severity == Severity.HIGH for issue in issues):
        overall = min(overall, _HIGH_OVERALL_CAP)

    return Scores(
        overall=_clamp_score(overall),
        security=_clamp_score(blended["security"]),
        maintainability=_clamp_score(blended["maintainability"]),
        performance=_clamp_score(blended["performance"]),
        testability=_clamp_score(blended["testability"]),
    )


def _build_static_summary(
    mode: AnalysisMode,
    detected_language: str,
    issues: Sequence[Issue],
    verdict_reason: str,
    code: str,
) -> str:
    """Build a clear, honest summary for static-only analysis responses."""
    if not issues:
        if mode == AnalysisMode.DIFF:
            files_changed, added, removed, _ = summarize_diff(code)
            return (
                f"Static diff scan across {files_changed} file(s) (+{added}/-{removed} lines): "
                "No known risky patterns detected. This does not mean the code is correct."
            )
        return "No known risky patterns detected. This does not mean the code is correct."

    if mode == AnalysisMode.DIFF:
        files_changed, added, removed, _ = summarize_diff(code)
        return (
            f"Static diff review across {files_changed} file(s) "
            f"(+{added}/-{removed} lines) found {len(issues)} pattern match(es). {verdict_reason}"
        )
    return (
        f"Static {mode.value} scan ({detected_language}) detected {len(issues)} pattern match(es). "
        f"{verdict_reason}"
    )


def _build_static_pr(code: str, issues: Sequence[Issue]) -> PRMetadata:
    """Generate deterministic PR metadata and comments from diff stats and static findings."""
    files_changed, added, removed, file_names = summarize_diff(code)
    has_critical_or_high = any(i.severity in (Severity.CRITICAL, Severity.HIGH) for i in issues)
    churn = added + removed
    if has_critical_or_high or churn > _STATIC_PR_HIGH_CHURN:
        risk = RiskLevel.HIGH
    elif issues or churn > _STATIC_PR_MEDIUM_CHURN:
        risk = RiskLevel.MEDIUM
    else:
        risk = RiskLevel.LOW

    file_summary = (
        ", ".join(file_names[:_STATIC_PR_MAX_FILES_IN_DESC]) if file_names else "diff patch"
    )
    comments = [
        PRReviewComment(
            file=file_names[0] if len(file_names) == 1 else None,
            line=issue.line,
            comment=f"[{issue.severity.value.upper()}] {issue.title}: {issue.suggested_fix}",
        )
        for issue in issues[:_STATIC_PR_MAX_COMMENTS]
    ]
    return PRMetadata(
        title=f"Review changes across {files_changed} file(s) (+{added}/-{removed})",
        description=(
            f"Static diff analysis of {file_summary}: {added} addition(s), "
            f"{removed} deletion(s), and {len(issues)} static finding(s)."
        ),
        risk_level=risk,
        review_comments=comments,
    )


def _build_ai_pr_metadata(ai_output: AIAnalysisOutput) -> PRMetadata:
    """Normalize structured PR metadata returned by Gemini for diff mode."""
    risk = _VALID_RISK_LEVELS.get(ai_output.pr_risk_level.strip().lower(), RiskLevel.MEDIUM)
    comments = [
        PRReviewComment(
            file=_truncate_text(c.file, _MAX_TITLE_CHARS) if c.file.strip() else None,
            line=c.line if c.line >= 1 else None,
            comment=_truncate_text(c.comment, _MAX_PR_COMMENT_CHARS),
        )
        for c in ai_output.pr_review_comments[:_MAX_PR_COMMENTS]
        if c.comment.strip()
    ]
    return PRMetadata(
        title=_truncate_text(ai_output.pr_title or "PR Diff Review", _MAX_TITLE_CHARS),
        description=_truncate_text(
            ai_output.pr_description or ai_output.summary, _MAX_SUMMARY_CHARS
        ),
        risk_level=risk,
        review_comments=comments,
    )


def _is_transient_error(exc: Exception) -> bool:
    """Return True if an AI call failure is transient and safe to retry with backoff."""
    if isinstance(exc, (TimeoutError, ConnectionError)):
        return True
    if isinstance(exc, genai_errors.APIError):
        code = getattr(exc, "code", None)
        return code in _TRANSIENT_API_CODES
    return False


def _validate_candidate_finish_reason(response: object) -> None:
    """Raise internal truncation or safety error if the top Gemini candidate stopped early."""
    candidates = getattr(response, "candidates", None) or []
    if not candidates:
        return
    finish_reason = getattr(candidates[0], "finish_reason", None)
    reason_str = str(finish_reason) if finish_reason is not None else ""
    if finish_reason == types.FinishReason.MAX_TOKENS or "MAX_TOKENS" in reason_str:
        raise _TruncatedOutputError("Gemini response truncated at max_output_tokens.")
    if finish_reason in _SAFETY_FINISH_REASONS:
        raise _SafetyBlockedError(f"Gemini response blocked by safety filter ({reason_str}).")


def _extract_ai_output(response: object) -> AIAnalysisOutput:
    """Validate and parse structured JSON returned by Gemini into AIAnalysisOutput."""
    _validate_candidate_finish_reason(response)

    raw_text = (getattr(response, "text", None) or "").strip()
    if not raw_text:
        raise _ParseFailureError("Gemini returned an empty response body.")
    try:
        parsed_json = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise _ParseFailureError("Gemini returned malformed JSON.") from exc
    if not isinstance(parsed_json, dict) or "summary" not in parsed_json:
        raise _ParseFailureError("Gemini JSON is missing required summary field.")
    try:
        return AIAnalysisOutput.model_validate(parsed_json)
    except ValidationError as exc:
        raise _ParseFailureError("Gemini JSON did not match expected schema.") from exc


def _build_static_response(
    *,
    request: AnalyzeRequest,
    request_id: str,
    detected_lang: str,
    scanner_issues: Sequence[Issue],
    scanner_scores: Scores,
    scanner_ms: int,
    ai_notice: str | None,
) -> AnalyzeResponse:
    """Assemble a complete static-only response with an honest unverified/issue verdict."""
    verdict = compute_ship_verdict(
        scanner_issues,
        engine=EngineType.STATIC_ONLY,
        ai_notice=ai_notice,
    )
    pr_meta = (
        _build_static_pr(request.code, scanner_issues)
        if request.mode == AnalysisMode.DIFF
        else None
    )
    return AnalyzeResponse(
        request_id=request_id,
        mode=request.mode,
        engine=EngineType.STATIC_ONLY,
        ai_notice=ai_notice,
        summary=_build_static_summary(
            request.mode, detected_lang, scanner_issues, verdict.reason, request.code
        ),
        detected_language=detected_lang,
        scores=scanner_scores,
        ship_verdict=verdict,
        issues=list(scanner_issues),
        root_cause=(
            "Static-only mode: review the error log alongside scanner findings above."
            if request.mode == AnalysisMode.DEBUG
            else None
        ),
        unit_tests=None,
        untested_scenarios=[],
        improved_code=None,
        pr=pr_meta,
        timings_ms=TimingsMs(scanner=scanner_ms, ai=None),
    )


def _build_hybrid_response(
    *,
    request: AnalyzeRequest,
    request_id: str,
    detected_lang: str,
    scanner_issues: Sequence[Issue],
    scanner_scores: Scores,
    scanner_ms: int,
    ai_output: AIAnalysisOutput,
    ai_ms: int,
) -> AnalyzeResponse:
    """Merge deterministic scanner results with normalized AI findings into a hybrid response."""
    max_line = None if request.mode == AnalysisMode.DIFF else max(1, len(request.code.splitlines()))
    normalized_ai_issues = [
        _normalize_ai_issue(item, idx, max_line)
        for idx, item in enumerate(ai_output.issues[:_MAX_AI_ISSUES], start=1)
    ]
    merged_issues = _merge_issues(scanner_issues, normalized_ai_issues)
    verdict = compute_ship_verdict(merged_issues, engine=EngineType.HYBRID)
    merged_scores = _merge_scores(scanner_scores, ai_output, merged_issues)

    ai_lang = ai_output.detected_language.strip()[:MAX_LANGUAGE_CHARS]
    final_lang = ai_lang if request.language == "auto" and ai_lang else detected_lang
    pr_meta = _build_ai_pr_metadata(ai_output) if request.mode == AnalysisMode.DIFF else None

    return AnalyzeResponse(
        request_id=request_id,
        mode=request.mode,
        engine=EngineType.HYBRID,
        ai_notice=None,
        summary=_truncate_text(ai_output.summary, _MAX_SUMMARY_CHARS),
        detected_language=final_lang,
        scores=merged_scores,
        ship_verdict=verdict,
        issues=merged_issues,
        root_cause=(
            _truncate_text(ai_output.root_cause, _MAX_ROOT_CAUSE_CHARS)
            if ai_output.root_cause.strip()
            else None
        ),
        unit_tests=(
            _truncate_text(ai_output.unit_tests, _MAX_UNIT_TESTS_CHARS)
            if ai_output.unit_tests.strip()
            else None
        ),
        untested_scenarios=[
            _truncate_text(s, _MAX_SCENARIO_CHARS)
            for s in ai_output.untested_scenarios[:_MAX_UNTESTED_SCENARIOS]
            if s.strip()
        ],
        improved_code=(
            _truncate_text(ai_output.improved_code, _MAX_IMPROVED_CODE_CHARS)
            if ai_output.improved_code.strip()
            else None
        ),
        pr=pr_meta,
        timings_ms=TimingsMs(scanner=scanner_ms, ai=ai_ms),
    )


class HybridAnalyzer:
    """Orchestrates deterministic static scanning, caching, and Gemini AI analysis."""

    def __init__(
        self,
        settings: Settings,
        *,
        cache: LRUTTLCache[AnalyzeResponse] | None = None,
        client_factory: Callable[[str], GenAIClientProtocol] | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._settings = settings
        self._cache = cache or LRUTTLCache[AnalyzeResponse](
            max_size=settings.cache_max_size,
            ttl_seconds=settings.cache_ttl_seconds,
        )
        self._client_factory = client_factory or (lambda key: genai.Client(api_key=key))
        self._sleep = sleep_fn
        self._client: GenAIClientProtocol | None = None
        self._semaphore = asyncio.Semaphore(settings.gemini_concurrency_limit)

    @property
    def ai_available(self) -> bool:
        """Return True if a non-empty Gemini API key is configured."""
        return bool(self._settings.gemini_api_key)

    def _get_client(self) -> GenAIClientProtocol:
        """Lazily construct and reuse the GenAI client from configured credentials."""
        if self._client is None:
            if not self._settings.gemini_api_key:
                raise AnalysisError("GEMINI_API_KEY is not configured.")
            self._client = self._client_factory(self._settings.gemini_api_key)
        return self._client

    def _has_distinct_fallback(self) -> bool:
        """Return True when a fallback model distinct from the primary model is configured."""
        fallback = self._settings.gemini_fallback_model
        return bool(fallback and fallback != self._settings.gemini_model)

    def _select_model_for_attempt(self, attempt: int, fallback_tried: bool) -> str:
        """Choose primary or fallback Gemini model for the current retry attempt."""
        is_last = attempt == _MAX_GEMINI_ATTEMPTS - 1
        if (is_last or fallback_tried) and self._has_distinct_fallback():
            return self._settings.gemini_fallback_model or self._settings.gemini_model
        return self._settings.gemini_model

    async def _invoke_gemini_once(
        self,
        client: GenAIClientProtocol,
        model_name: str,
        prompt: BuiltPrompt,
        config: types.GenerateContentConfig,
    ) -> AIAnalysisOutput:
        """Execute one bounded, semaphore-guarded Gemini call and parse its JSON payload."""
        async with self._semaphore:
            response = await asyncio.wait_for(
                client.aio.models.generate_content(
                    model=model_name,
                    contents=prompt.user_prompt,
                    config=config,
                ),
                timeout=self._settings.gemini_timeout_seconds,
            )
        return _extract_ai_output(response)

    async def _call_gemini_with_retries(
        self,
        request: AnalyzeRequest,
        scanner_issues: Sequence[Issue],
        detected_language: str,
    ) -> tuple[AIAnalysisOutput, int]:
        """Run Gemini analysis with bounded retries, model fallback, and parse recovery."""
        prompt = build_analysis_prompt(request, scanner_issues, detected_language)
        client = self._get_client()
        config = types.GenerateContentConfig(
            system_instruction=prompt.system_instruction,
            response_mime_type="application/json",
            response_schema=AIAnalysisOutput,
            temperature=AI_TEMPERATURE,
            max_output_tokens=AI_MAX_OUTPUT_TOKENS,
        )

        parse_retries_used = 0
        fallback_tried = False
        start = time.monotonic()

        for attempt in range(_MAX_GEMINI_ATTEMPTS):
            model_name = self._select_model_for_attempt(attempt, fallback_tried)
            try:
                output = await self._invoke_gemini_once(client, model_name, prompt, config)
                elapsed_ms = max(1, round((time.monotonic() - start) * 1000))
                return output, elapsed_ms
            except (_TruncatedOutputError, _SafetyBlockedError):
                raise
            except _ParseFailureError:
                if parse_retries_used >= 1 or attempt == _MAX_GEMINI_ATTEMPTS - 1:
                    raise
                parse_retries_used += 1
            except (genai_errors.APIError, TimeoutError, ConnectionError) as exc:
                is_missing_primary = (
                    isinstance(exc, genai_errors.APIError)
                    and getattr(exc, "code", None) == _HTTP_NOT_FOUND
                    and self._has_distinct_fallback()
                    and not fallback_tried
                    and attempt < _MAX_GEMINI_ATTEMPTS - 1
                )
                if is_missing_primary:
                    fallback_tried = True
                    continue
                if not _is_transient_error(exc) or attempt == _MAX_GEMINI_ATTEMPTS - 1:
                    raise
                delay = (_RETRY_BASE_SECONDS * (2**attempt)) + random.uniform(  # noqa: S311
                    0.0, _RETRY_MAX_JITTER_SECONDS
                )
                await self._sleep(delay)

        raise AnalysisError("Exceeded maximum Gemini retry attempts.")

    async def _run_ai_stage(
        self,
        request: AnalyzeRequest,
        request_id: str,
        scanner_issues: Sequence[Issue],
        detected_lang: str,
    ) -> tuple[AIAnalysisOutput | None, int | None, str | None, bool]:
        """Run AI enrichment when enabled and available, degrading safely on failure."""
        if not request.use_ai:
            return None, None, _format_notice("disabled_by_user"), False
        if not self.ai_available:
            _logger.warning(
                "gemini analysis degraded",
                extra={
                    "request_id": request_id,
                    "engine": EngineType.STATIC_ONLY.value,
                    "ai_category": "missing_key",
                    "error_type": "MissingKey",
                },
            )
            return None, None, _format_notice("missing_key"), True

        try:
            ai_output, ai_ms = await self._call_gemini_with_retries(
                request, scanner_issues, detected_lang
            )
            return ai_output, ai_ms, None, False
        except Exception as exc:  # Intentional graceful-degradation boundary to static-only mode.
            category = _classify_failure(exc)
            _logger.warning(
                "gemini analysis degraded",
                extra={
                    "request_id": request_id,
                    "engine": EngineType.STATIC_ONLY.value,
                    "ai_category": category,
                    "error_type": type(exc).__name__,
                },
            )
            return None, None, _format_notice(category), True

    async def analyze(self, request: AnalyzeRequest, request_id: str) -> AnalyzeResponse:
        """Analyze code or diff using deterministic scanner plus optional Gemini AI."""
        cache_key = make_cache_key(
            mode=request.mode.value,
            language=request.language,
            code=request.code,
            error_log=request.error_log,
            use_ai=request.use_ai,
            model=self._settings.gemini_model,
        )
        cached = self._cache.get(cache_key)
        if cached is not None:
            _logger.info(
                "analysis cache hit",
                extra={"request_id": request_id, "cached": True, "engine": cached.engine.value},
            )
            return cached.model_copy(update={"request_id": request_id})

        scan_start = time.monotonic()
        scanner_issues = scan_code(request.code, mode=request.mode.value)
        detected_lang = detect_language(
            request.code, requested=request.language, mode=request.mode.value
        )
        scanner_scores = baseline_scores(scanner_issues)
        scanner_ms = max(0, round((time.monotonic() - scan_start) * 1000))

        ai_output, ai_ms, ai_notice, degraded_from_ai_request = await self._run_ai_stage(
            request, request_id, scanner_issues, detected_lang
        )

        if ai_output is None:
            result = _build_static_response(
                request=request,
                request_id=request_id,
                detected_lang=detected_lang,
                scanner_issues=scanner_issues,
                scanner_scores=scanner_scores,
                scanner_ms=scanner_ms,
                ai_notice=ai_notice,
            )
        else:
            result = _build_hybrid_response(
                request=request,
                request_id=request_id,
                detected_lang=detected_lang,
                scanner_issues=scanner_issues,
                scanner_scores=scanner_scores,
                scanner_ms=scanner_ms,
                ai_output=ai_output,
                ai_ms=ai_ms or 0,
            )

        # Never cache degraded static-only fallbacks when the user asked for AI.
        if not degraded_from_ai_request:
            self._cache.set(cache_key, result)
        return result
