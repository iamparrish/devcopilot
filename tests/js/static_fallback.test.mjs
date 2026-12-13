import test from "node:test";
import assert from "node:assert/strict";
import {
  runBrowserHybridAnalysis,
  runLocalStaticAnalysis,
} from "../../app/static/js/static_fallback.js";

test("runLocalStaticAnalysis blocks on critical security sink", () => {
  const res = runLocalStaticAnalysis({
    mode: "security",
    code: 'def run(cmd):\n    os.system(cmd)\n',
    language: "auto",
  });

  assert.equal(res.engine, "static-only");
  assert.equal(res.detected_language, "python");
  assert.equal(res.ship_verdict.label, "blocked");
  assert.ok(res.issues.some((issue) => issue.severity === "critical" && issue.line === 2));
});

test("runLocalStaticAnalysis returns unverified when no patterns match", () => {
  const res = runLocalStaticAnalysis({
    mode: "review",
    code: "def add(a: int, b: int) -> int:\n    return a + b\n",
    language: "python",
  });

  assert.equal(res.engine, "static-only");
  assert.equal(res.ship_verdict.label, "unverified");
  assert.equal(res.issues.length, 0);
});

test("runLocalStaticAnalysis includes PR metadata in diff mode", () => {
  const res = runLocalStaticAnalysis({
    mode: "diff",
    code: "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x = 1\n+api_key = 'sk-1234567890abcdef1234'\n",
    language: "auto",
  });

  assert.equal(res.detected_language, "diff");
  assert.ok(res.pr);
  assert.equal(res.pr.risk_level, "high");
});

test("runLocalStaticAnalysis catches f-string SQLi, API_SECRET, and empty catch", () => {
  const py = runLocalStaticAnalysis({
    mode: "security",
    code: 'API_SECRET = "prod-secret-token-987654"\ncur.execute(f"SELECT id FROM users WHERE id = {user_id}")\n',
    language: "python",
  });
  assert.equal(py.ship_verdict.label, "blocked");
  assert.ok(py.issues.some((i) => i.id === "SCN-001" && i.line === 2));
  assert.ok(py.issues.some((i) => i.id === "SCN-004" && i.line === 1));

  const js = runLocalStaticAnalysis({
    mode: "review",
    code: "try { work(); } catch (err) {}\n",
    language: "javascript",
  });
  assert.ok(js.issues.some((i) => i.id === "SCN-008" && i.line === 1));
});

test("runBrowserHybridAnalysis calls Gemini REST endpoint and merges findings", async () => {
  const originalFetch = globalThis.fetch;
  let capturedUrl = "";
  let capturedKey = "";
  globalThis.fetch = async (url, init) => {
    capturedUrl = String(url);
    capturedKey = init?.headers?.["x-goog-api-key"] || "";
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          candidates: [
            {
              finishReason: "STOP",
              content: {
                parts: [
                  {
                    text: JSON.stringify({
                      summary: "Detected off-by-one loop bound.",
                      detected_language: "javascript",
                      security_score: 90,
                      maintainability_score: 65,
                      performance_score: 85,
                      testability_score: 70,
                      issues: [
                        {
                          severity: "high",
                          category: "bug",
                          line: 1,
                          title: "Loop bound uses <= instead of <",
                          explanation: "Iterates past array end.",
                          suggested_fix: "Use i < items.length.",
                        },
                      ],
                      improved_code: "for (let i = 0; i < items.length; i++) {}",
                      unit_tests: "test('loop', () => {});",
                      untested_scenarios: ["Empty items array"],
                    }),
                  },
                ],
              },
            },
          ],
        };
      },
    };
  };

  try {
    const res = await runBrowserHybridAnalysis(
      { mode: "review", code: "for (let i = 0; i <= items.length; i++) {}", language: "javascript" },
      { apiKey: "test-gemini-key", model: "gemini-3.5-flash-lite" }
    );
    assert.match(capturedUrl, /generativelanguage\.googleapis\.com\/v1beta\/models\/gemini-3\.5-flash-lite:generateContent/);
    assert.equal(capturedKey, "test-gemini-key");
    assert.equal(res.engine, "hybrid");
    assert.equal(res.ship_verdict.label, "needs_fixes");
    assert.ok(res.issues.some((i) => i.source === "ai" && i.title.includes("<=")));
    assert.equal(res.improved_code, "for (let i = 0; i < items.length; i++) {}");
  } finally {
    globalThis.fetch = originalFetch;
  }
});
