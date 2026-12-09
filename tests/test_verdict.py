"""Tests for deterministic ship-verdict logic."""

from __future__ import annotations

from app.schemas import Issue, IssueCategory, IssueSource, Severity, VerdictLabel
from app.verdict import compute_ship_verdict


def _issue(severity: Severity, idx: int = 1) -> Issue:
    return Issue(
        id=f"SCN-{idx:03d}",
        source=IssueSource.SCANNER,
        severity=severity,
        category=IssueCategory.SECURITY,
        line=idx,
        title=f"Issue {idx}",
        explanation="Explanation",
        suggested_fix="Fix",
    )


def test_verdict_ready_with_no_issues() -> None:
    verdict = compute_ship_verdict([])
    assert verdict.label == VerdictLabel.READY
    assert "0 critical" in verdict.reason


def test_verdict_ready_with_two_mediums_and_lows() -> None:
    verdict = compute_ship_verdict(
        [_issue(Severity.MEDIUM, 1), _issue(Severity.MEDIUM, 2), _issue(Severity.LOW, 3)]
    )
    assert verdict.label == VerdictLabel.READY


def test_verdict_needs_fixes_with_three_mediums() -> None:
    verdict = compute_ship_verdict(
        [_issue(Severity.MEDIUM, 1), _issue(Severity.MEDIUM, 2), _issue(Severity.MEDIUM, 3)]
    )
    assert verdict.label == VerdictLabel.NEEDS_FIXES
    assert "3 medium" in verdict.reason


def test_verdict_needs_fixes_with_single_high() -> None:
    verdict = compute_ship_verdict([_issue(Severity.HIGH, 1)])
    assert verdict.label == VerdictLabel.NEEDS_FIXES
    assert "1 high" in verdict.reason


def test_verdict_blocked_with_critical_even_when_highs_present() -> None:
    verdict = compute_ship_verdict([_issue(Severity.HIGH, 1), _issue(Severity.CRITICAL, 2)])
    assert verdict.label == VerdictLabel.BLOCKED
    assert "1 critical" in verdict.reason
