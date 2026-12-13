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
