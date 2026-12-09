"""Diagnostic check that executes one real structured-output Gemini call via HybridAnalyzer."""

from __future__ import annotations

import asyncio
import os
import sys
import uuid
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.analyzer import HybridAnalyzer  # noqa: E402
from app.config import load_settings  # noqa: E402
from app.schemas import AnalysisMode, AnalyzeRequest, EngineType  # noqa: E402

_SAMPLE_SNIPPET = """def average(nums):
    total = 0
    for n in nums:
        total += n
    return total / len(nums)

def find_user(users, name):
    for i in range(len(users) - 1):
        if users[i]["name"] == name:
            return users[i]
"""


async def _run_check() -> int:
    settings = load_settings()
    key = settings.gemini_api_key
    print(f"key present: {'yes' if key else 'no'} (length: {len(key) if key else 0})")
    print(f"model: {settings.gemini_model}, fallback: {settings.gemini_fallback_model}")

    if not key:
        print("RESULT: missing_key")
        return 1

    analyzer = HybridAnalyzer(settings)
    request = AnalyzeRequest(
        mode=AnalysisMode.REVIEW,
        code=_SAMPLE_SNIPPET,
        language="python",
        use_ai=True,
    )
    response = await analyzer.analyze(request, request_id=uuid.uuid4().hex)
    print(f"engine: {response.engine.value}")
    print(f"ai_notice: {response.ai_notice}")
    print(f"verdict: {response.ship_verdict.label.value} ({response.ship_verdict.reason})")
    print(f"issues_count: {len(response.issues)}")
    for item in response.issues:
        print(f"  - [{item.source.value}/{item.severity.value}] L{item.line}: {item.title}")

    if response.engine == EngineType.HYBRID:
        print("RESULT: OK")
        return 0
    print(f"RESULT: DEGRADED ({response.ai_notice})")
    return 1


def main() -> int:
    """Entrypoint for scripts/check_gemini.py."""
    # Allow running standalone even before config.py loads .env during Step 1 diagnosis
    if not os.getenv("GEMINI_API_KEY"):
        env_file = ROOT_DIR / ".env"
        if env_file.is_file():
            for raw_line in env_file.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if line.startswith("GEMINI_API_KEY="):
                    val = line.split("=", 1)[1].strip().strip("\"'")
                    if val:
                        os.environ["GEMINI_API_KEY"] = val
                    break
    return asyncio.run(_run_check())


if __name__ == "__main__":
    raise SystemExit(main())
