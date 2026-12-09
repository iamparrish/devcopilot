"""End-to-end smoke test against a running DevCopilot server."""

from __future__ import annotations

import os

import httpx

MODES_PAYLOADS = [
    ("review", {"mode": "review", "code": "def f(x):\n    return eval(x)\n", "use_ai": False}),
    (
        "security",
        {
            "mode": "security",
            "code": f"api_key = '{'AKIA' + '1234567890ABCDEF'}'\n",
            "use_ai": False,
        },
    ),
    (
        "debug",
        {
            "mode": "debug",
            "code": "def div(a, b):\n    return a / b\n",
            "error_log": "ZeroDivisionError: division by zero",
            "use_ai": False,
        },
    ),
    (
        "diff",
        {
            "mode": "diff",
            "code": (
                "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-a=1\n+eval(b)\n"
            ),
            "use_ai": False,
        },
    ),
    ("tests", {"mode": "tests", "code": "def add(a, b):\n    return a + b\n", "use_ai": False}),
]


def _check_security_headers(headers: httpx.Headers) -> list[str]:
    missing: list[str] = []
    required = [
        "x-request-id",
        "content-security-policy",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "cross-origin-opener-policy",
        "permissions-policy",
    ]
    for name in required:
        if name not in headers:
            missing.append(name)
    return missing


def main() -> int:
    """Run smoke checks against BASE_URL and print a PASS/FAIL table."""
    base_url = (os.getenv("BASE_URL") or "http://127.0.0.1:8000").rstrip("/")
    results: list[tuple[str, str, str]] = []
    failed = False

    with httpx.Client(base_url=base_url, timeout=30.0) as client:
        for path in ("/health", "/ready", "/api/meta"):
            resp = client.get(path)
            missing = _check_security_headers(resp.headers)
            ok = resp.status_code == 200 and not missing
            results.append((f"GET {path}", "PASS" if ok else "FAIL", f"HTTP {resp.status_code}"))
            if not ok:
                failed = True

        ready_data = client.get("/ready").json()
        ai_available = bool(ready_data.get("ai_available"))

        for mode, payload in MODES_PAYLOADS:
            resp = client.post("/api/analyze", json=payload)
            missing = _check_security_headers(resp.headers)
            ok = resp.status_code == 200 and not missing
            detail = f"HTTP {resp.status_code}"
            if ok:
                body = resp.json()
                has_fields = all(
                    k in body for k in ("request_id", "engine", "scores", "ship_verdict", "issues")
                )
                ok = has_fields and body["mode"] == mode
                verdict_label = body.get("ship_verdict", {}).get("label")
                detail = f"engine={body.get('engine')} verdict={verdict_label}"
            results.append((f"POST /api/analyze ({mode})", "PASS" if ok else "FAIL", detail))
            if not ok:
                failed = True

        if ai_available:
            ai_resp = client.post(
                "/api/analyze",
                json={"mode": "review", "code": "def add(a, b): return a + b", "use_ai": True},
            )
            ok = ai_resp.status_code == 200
            detail = (
                f"HTTP {ai_resp.status_code} engine={ai_resp.json().get('engine') if ok else '?'}"
            )
            results.append(("POST /api/analyze (ai)", "PASS" if ok else "FAIL", detail))
            if not ok:
                failed = True

    print(f"{'CHECK':<32} {'STATUS':<8} DETAIL")
    print("-" * 72)
    for name, status_str, detail in results:
        print(f"{name:<32} {status_str:<8} {detail}")

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
