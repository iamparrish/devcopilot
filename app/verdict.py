"""Deterministic CI/CD ship-gate verdict computation."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence

from app.schemas import Issue, Severity, ShipVerdict, VerdictLabel


def compute_ship_verdict(issues: Sequence[Issue]) -> ShipVerdict:
    """Compute a deterministic ship verdict from merged scanner and AI issues.

    Rules:
    - blocked: at least 1 critical issue.
    - needs_fixes: at least 1 high issue or at least 3 medium issues.
    - ready: otherwise.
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

    return ShipVerdict(
        label=VerdictLabel.READY,
        reason=f"Ready to ship: no blocking issues found ({breakdown}).",
    )
