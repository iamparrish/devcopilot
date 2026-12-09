"""Deterministic CI/CD ship-gate verdict computation."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence

from app.schemas import EngineType, Issue, Severity, ShipVerdict, VerdictLabel


def _extract_notice_category(ai_notice: str | None) -> str:
    if not ai_notice:
        return "unavailable"
    prefix = ai_notice.split(":", 1)[0].strip()
    return prefix or "unavailable"


def compute_ship_verdict(
    issues: Sequence[Issue],
    *,
    engine: EngineType = EngineType.HYBRID,
    ai_notice: str | None = None,
) -> ShipVerdict:
    """Compute a deterministic ship verdict from merged scanner and AI issues.

    Rules:
    - blocked: at least 1 critical issue.
    - needs_fixes: at least 1 high issue or at least 3 medium issues.
    - unverified: static-only mode when no blocking patterns matched (AI did not run).
    - ready: hybrid mode with no blocking issues.
    """
    counts = Counter(issue.severity for issue in issues)
    critical = counts[Severity.CRITICAL]
    high = counts[Severity.HIGH]
    medium = counts[Severity.MEDIUM]
    low = counts[Severity.LOW]
    info = counts[Severity.INFO]

    breakdown = f"{critical} critical, {high} high, {medium} medium, {low} low, {info} info"

    if critical > 0:
        return ShipVerdict(
            label=VerdictLabel.BLOCKED,
            reason=f"Blocked from shipping: {critical} critical issue(s) found ({breakdown}).",
        )

    if high > 0 or medium >= 3:
        triggers: list[str] = []
        if high > 0:
            triggers.append(f"{high} high issue(s)")
        if medium >= 3:
            triggers.append(f"{medium} medium issues (threshold: 3)")
        trigger_text = " and ".join(triggers)
        return ShipVerdict(
            label=VerdictLabel.NEEDS_FIXES,
            reason=f"Needs fixes before shipping: {trigger_text} ({breakdown}).",
        )

    if engine == EngineType.STATIC_ONLY:
        category = _extract_notice_category(ai_notice)
        return ShipVerdict(
            label=VerdictLabel.UNVERIFIED,
            reason=(
                "Only the pattern scanner ran. No known patterns found, but this is NOT a "
                f"full review. AI analysis was unavailable: {category}."
            ),
        )

    return ShipVerdict(
        label=VerdictLabel.READY,
        reason=f"Ready to ship: no blocking issues found ({breakdown}).",
    )
