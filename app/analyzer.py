"""Hybrid analysis engine combining deterministic scanning with Gemini structured output."""

from __future__ import annotations

import asyncio
import json
import logging
import random
import re
import time
from collections.abc import Callable, Sequence
from typing import Any

from google import genai
from google.genai import errors as genai_errors
from google.genai import types
from pydantic import BaseModel, Field, ValidationError

from app.cache import LRUTTLCache, make_cache_key
from app.config import (
    AI_MAX_OUTPUT_TOKENS,
    AI_TEMPERATURE,
    AnalysisError,
    Settings,
)
from app.prompts import build_analysis_prompt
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
    detail = _NOTICE_MESSAGES.get(category, _NOTICE_MESSAGES["network_error"])
    return f"{category}: {detail}"


def _classify_failure(exc: Exception) -> str:
    """Map an exception into a safe, standardized ai_notice category."""
    if isinstance(exc, _TruncatedOutputError):
        return "truncated_output"
    if isinstance(exc, _SafetyBlockedError):
        return "safety_blocked"
    if isinstance(exc, _ParseFailureError):
        return "invalid_output"
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        return "timeout"
    if isinstance(exc, genai_errors.APIError):
        code = getattr(exc, "code", None)
        if code in {401, 403}:
            return "auth_failed"
        if code == 404:
            return "model_not_found"
        if code == 429:
            return "quota_exceeded"
        if code in {408, 504}:
            return "timeout"
        return "network_error"
    return "network_error"


def _clamp_score(value: int) -> int:
    return max(0, min(100, int(value)))


def _truncate_text(text: str, max_len: int) -> str:
    cleaned = text.strip()
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3].rstrip() + "..."


def _normalize_title(title: str) -> str:
    return _NON_ALNUM_RE.sub(" ", title.lower()).strip()


def _normalize_ai_issue(raw: AIIssueItem, idx: int, max_line: int | None) -> Issue:
    severity = _VALID_SEVERITIES.get(raw.severity.strip().lower(), Severity.INFO)
    category = _VALID_CATEGORIES.get(raw.category.strip().lower(), IssueCategory.MAINTAINABILITY)
    if raw.line < 1:
        line: int | None = None
    elif max_line is not None and raw.line > max_line:
        line = None
    else:
        line = raw.line
    return Issue(
        id=f"AI-{idx:03d}",
        source=IssueSource.AI,
        severity=severity,
        category=category,
        line=line,
        title=_truncate_text(raw.title or "AI finding", 160),
        explanation=_truncate_text(raw.explanation or "Detected by AI analysis.", 1000),
        suggested_fix=_truncate_text(raw.suggested_fix or "Review and address this finding.", 1000),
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
    merged_baseline = baseline_scores(issues)
    security = round(0.5 * merged_baseline.security + 0.5 * _clamp_score(ai_output.security_score))
    maintainability = round(
        0.5 * merged_baseline.maintainability + 0.5 * _clamp_score(ai_output.maintainability_score)
    )
    performance = round(
        0.5 * merged_baseline.performance + 0.5 * _clamp_score(ai_output.performance_score)
    )
    testability = round(
        0.5 * merged_baseline.testability + 0.5 * _clamp_score(ai_output.testability_score)
    )

    security = min(security, merged_baseline.security + 10)
    overall = round(
        0.35 * security + 0.30 * maintainability + 0.20 * performance + 0.15 * testability
    )
    if any(i.severity == Severity.CRITICAL for i in issues):
        overall = min(overall, 45)
    elif any(i.severity == Severity.HIGH for i in issues):
        overall = min(overall, 74)

    return Scores(
        overall=_clamp_score(overall),
        security=_clamp_score(security),
        maintainability=_clamp_score(maintainability),
        performance=_clamp_score(performance),
        testability=_clamp_score(testability),
    )


def _build_static_summary(
    mode: AnalysisMode,
    detected_language: str,
    issues: Sequence[Issue],
    verdict_reason: str,
    code: str,
) -> str:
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
    files_changed, added, removed, file_names = summarize_diff(code)
    has_critical_or_high = any(i.severity in (Severity.CRITICAL, Severity.HIGH) for i in issues)
    if has_critical_or_high or (added + removed) > 300:
        risk = RiskLevel.HIGH
    elif issues or (added + removed) > 80:
        risk = RiskLevel.MEDIUM
    else:
        risk = RiskLevel.LOW

    file_summary = ", ".join(file_names[:5]) if file_names else "diff patch"
    comments = [
        PRReviewComment(
            file=file_names[0] if len(file_names) == 1 else None,
            line=issue.line,
            comment=f"[{issue.severity.value.upper()}] {issue.title}: {issue.suggested_fix}",
        )
        for issue in issues[:10]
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


def _is_transient_error(exc: Exception) -> bool:
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError, ConnectionError)):
        return True
    if isinstance(exc, genai_errors.APIError):
        code = getattr(exc, "code", None)
        return code in {429, 500, 502, 503, 504}
    return False


class HybridAnalyzer:
    """Orchestrates deterministic static scanning, caching, and Gemini AI analysis."""

    def __init__(
        self,
        settings: Settings,
        *,
        cache: LRUTTLCache[AnalyzeResponse] | None = None,
        client_factory: Callable[[str], Any] | None = None,
        sleep_fn: Callable[[float], Any] = asyncio.sleep,
    ) -> None:
        self._settings = settings
        self._cache = cache or LRUTTLCache[AnalyzeResponse](
            max_size=settings.cache_max_size,
            ttl_seconds=settings.cache_ttl_seconds,
        )
        self._client_factory = client_factory or (lambda key: genai.Client(api_key=key))
        self._sleep = sleep_fn
        self._client: Any | None = None
        self._semaphore = asyncio.Semaphore(settings.gemini_concurrency_limit)

    @property
    def ai_available(self) -> bool:
        """Return True if a non-empty Gemini API key is configured."""
        return bool(self._settings.gemini_api_key)

    def _get_client(self) -> Any:
        if self._client is None:
            if not self._settings.gemini_api_key:
                raise AnalysisError("GEMINI_API_KEY is not configured.")
            self._client = self._client_factory(self._settings.gemini_api_key)
        return self._client

    def _extract_ai_output(self, response: Any) -> AIAnalysisOutput:
        candidates = getattr(response, "candidates", None) or []
        if candidates:
            finish_reason = getattr(candidates[0], "finish_reason", None)
            reason_str = str(finish_reason) if finish_reason is not None else ""
            if finish_reason == types.FinishReason.MAX_TOKENS or "MAX_TOKENS" in reason_str:
                raise _TruncatedOutputError("Gemini response truncated at max_output_tokens.")
            if finish_reason in {
                types.FinishReason.SAFETY,
                types.FinishReason.RECITATION,
                types.FinishReason.BLOCKLIST,
                types.FinishReason.PROHIBITED_CONTENT,
                types.FinishReason.SPII,
            }:
                raise _SafetyBlockedError(
                    f"Gemini response blocked by safety filter ({reason_str})."
                )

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

    async def _call_gemini_with_retries(
        self,
        request: AnalyzeRequest,
        scanner_issues: Sequence[Issue],
        detected_language: str,
    ) -> tuple[AIAnalysisOutput, int]:
        prompt = build_analysis_prompt(request, scanner_issues, detected_language)
        client = self._get_client()

        config = types.GenerateContentConfig(
            system_instruction=prompt.system_instruction,
            response_mime_type="application/json",
            response_schema=AIAnalysisOutput,
            temperature=AI_TEMPERATURE,
            max_output_tokens=AI_MAX_OUTPUT_TOKENS,
        )

        # Up to 3 total attempts (initial + 2 retries); final attempt uses fallback model if set.
        max_attempts = 3
        parse_retries_used = 0
        fallback_tried = False
        start = time.monotonic()

        for attempt in range(max_attempts):
            model_name = self._settings.gemini_model
            has_distinct_fallback = bool(
                self._settings.gemini_fallback_model
                and self._settings.gemini_fallback_model != self._settings.gemini_model
            )
            if (attempt == max_attempts - 1 or fallback_tried) and has_distinct_fallback:
                model_name = self._settings.gemini_fallback_model or self._settings.gemini_model

            try:
                async with self._semaphore:
                    response = await asyncio.wait_for(
                        client.aio.models.generate_content(
                            model=model_name,
                            contents=prompt.user_prompt,
                            config=config,
                        ),
                        timeout=self._settings.gemini_timeout_seconds,
                    )
                output = self._extract_ai_output(response)
                elapsed_ms = max(1, round((time.monotonic() - start) * 1000))
                return output, elapsed_ms
            except (_TruncatedOutputError, _SafetyBlockedError):
                raise
            except _ParseFailureError:
                if parse_retries_used >= 1 or attempt == max_attempts - 1:
                    raise
                parse_retries_used += 1
            except Exception as exc:
                if (
                    isinstance(exc, genai_errors.APIError)
                    and getattr(exc, "code", None) == 404
                    and has_distinct_fallback
                    and not fallback_tried
                    and attempt < max_attempts - 1
                ):
                    fallback_tried = True
                    continue
                if not _is_transient_error(exc) or attempt == max_attempts - 1:
                    raise
                delay = (0.4 * (2**attempt)) + random.uniform(0.0, 0.25)  # noqa: S311
                await self._sleep(delay)

        raise AnalysisError("Exceeded maximum Gemini retry attempts.")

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

        ai_output: AIAnalysisOutput | None = None
        ai_ms: int | None = None
        ai_notice: str | None = None
        degraded_from_ai_request = False

        if not request.use_ai:
            ai_notice = _format_notice("disabled_by_user")
        elif not self.ai_available:
            ai_notice = _format_notice("missing_key")
            degraded_from_ai_request = True
            _logger.warning(
                "gemini analysis degraded",
                extra={
                    "request_id": request_id,
                    "engine": EngineType.STATIC_ONLY.value,
                    "ai_category": "missing_key",
                    "error_type": "MissingKey",
                },
            )
        else:
            try:
                ai_output, ai_ms = await self._call_gemini_with_retries(
                    request, scanner_issues, detected_lang
                )
            except Exception as exc:
                degraded_from_ai_request = True
                category = _classify_failure(exc)
                ai_notice = _format_notice(category)
                _logger.warning(
                    "gemini analysis degraded",
                    extra={
                        "request_id": request_id,
                        "engine": EngineType.STATIC_ONLY.value,
                        "ai_category": category,
                        "error_type": type(exc).__name__,
                    },
                )

        if ai_output is None:
            verdict = compute_ship_verdict(
                scanner_issues,
                engine=EngineType.STATIC_ONLY,
                ai_notice=ai_notice,
            )
            summary = _build_static_summary(
                request.mode, detected_lang, scanner_issues, verdict.reason, request.code
            )
            pr_meta = (
                _build_static_pr(request.code, scanner_issues)
                if request.mode == AnalysisMode.DIFF
                else None
            )
            result = AnalyzeResponse(
                request_id=request_id,
                mode=request.mode,
                engine=EngineType.STATIC_ONLY,
                ai_notice=ai_notice,
                summary=summary,
                detected_language=detected_lang,
                scores=scanner_scores,
                ship_verdict=verdict,
                issues=scanner_issues,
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
        else:
            max_line = (
                None
                if request.mode == AnalysisMode.DIFF
                else max(1, len(request.code.splitlines()))
            )
            normalized_ai_issues = [
                _normalize_ai_issue(item, idx, max_line)
                for idx, item in enumerate(ai_output.issues[:30], start=1)
            ]
            merged_issues = _merge_issues(scanner_issues, normalized_ai_issues)
            verdict = compute_ship_verdict(merged_issues, engine=EngineType.HYBRID)
            merged_scores = _merge_scores(scanner_scores, ai_output, merged_issues)

            final_lang = (
                ai_output.detected_language.strip()[:30]
                if request.language == "auto" and ai_output.detected_language.strip()
                else detected_lang
            )

            pr_meta = None
            if request.mode == AnalysisMode.DIFF:
                risk = _VALID_RISK_LEVELS.get(
                    ai_output.pr_risk_level.strip().lower(), RiskLevel.MEDIUM
                )
                comments = [
                    PRReviewComment(
                        file=_truncate_text(c.file, 160) if c.file.strip() else None,
                        line=c.line if c.line >= 1 else None,
                        comment=_truncate_text(c.comment, 800),
                    )
                    for c in ai_output.pr_review_comments[:25]
                    if c.comment.strip()
                ]
                pr_meta = PRMetadata(
                    title=_truncate_text(ai_output.pr_title or "PR Diff Review", 160),
                    description=_truncate_text(ai_output.pr_description or ai_output.summary, 2000),
                    risk_level=risk,
                    review_comments=comments,
                )

            result = AnalyzeResponse(
                request_id=request_id,
                mode=request.mode,
                engine=EngineType.HYBRID,
                ai_notice=None,
                summary=_truncate_text(ai_output.summary, 2000),
                detected_language=final_lang,
                scores=merged_scores,
                ship_verdict=verdict,
                issues=merged_issues,
                root_cause=(
                    _truncate_text(ai_output.root_cause, 2500)
                    if ai_output.root_cause.strip()
                    else None
                ),
                unit_tests=(
                    _truncate_text(ai_output.unit_tests, 12_000)
                    if ai_output.unit_tests.strip()
                    else None
                ),
                untested_scenarios=[
                    _truncate_text(s, 300) for s in ai_output.untested_scenarios[:15] if s.strip()
                ],
                improved_code=(
                    _truncate_text(ai_output.improved_code, 20_000)
                    if ai_output.improved_code.strip()
                    else None
                ),
                pr=pr_meta,
                timings_ms=TimingsMs(scanner=scanner_ms, ai=ai_ms),
            )

        # Never cache degraded static-only fallbacks when the user asked for AI.
        if not degraded_from_ai_request:
            self._cache.set(cache_key, result)
        return result
