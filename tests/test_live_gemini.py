"""Optional live Gemini integration test (skipped automatically if GEMINI_API_KEY is unset)."""

from __future__ import annotations

import os
import uuid

import pytest

from app.analyzer import HybridAnalyzer
from app.config import load_settings
from app.scanner import scan_code
from app.schemas import AnalysisMode, AnalyzeRequest, EngineType, IssueSource

_BUGGY_SNIPPET = """def average(nums):
    total = 0
    for n in nums:
        total += n
    return total / len(nums)

def find_user(users, name):
    for i in range(len(users) - 1):
        if users[i]["name"] == name:
            return users[i]
"""


def _has_live_key() -> bool:
    settings = load_settings()
    return bool(settings.gemini_api_key or os.getenv("GEMINI_API_KEY"))


@pytest.mark.live
@pytest.mark.anyio
@pytest.mark.skipif(not _has_live_key(), reason="GEMINI_API_KEY is not configured")
async def test_live_gemini_reviews_logic_bugs_missed_by_scanner() -> None:
    settings = load_settings()
    scanner_lines = {issue.line for issue in scan_code(_BUGGY_SNIPPET, mode="review")}

    analyzer = HybridAnalyzer(settings)
    req = AnalyzeRequest(
        mode=AnalysisMode.REVIEW,
        code=_BUGGY_SNIPPET,
        language="python",
        use_ai=True,
    )
    res = await analyzer.analyze(req, request_id=uuid.uuid4().hex)

    assert res.engine == EngineType.HYBRID
    ai_issues = [issue for issue in res.issues if issue.source == IssueSource.AI]
    assert len(ai_issues) >= 1
    assert any(issue.line is not None and issue.line not in scanner_lines for issue in ai_issues)
