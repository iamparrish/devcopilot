import test from "node:test";
import assert from "node:assert/strict";
import { runLocalStaticAnalysis } from "../../app/static/js/static_fallback.js";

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
