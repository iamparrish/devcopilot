import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { buildJsonReport, buildMarkdownReport } from "../../app/static/js/export.js";

const fixture = JSON.parse(
  readFileSync(new URL("../fixtures/sample_response.json", import.meta.url), "utf8")
);

test("buildMarkdownReport includes verdict, scores, and all issues", () => {
  const md = buildMarkdownReport(fixture);
  assert.match(md, /# DevCopilot Analysis Report/);
  assert.match(md, /`blocked`/);
  assert.match(md, /Potential SQL injection/);
  assert.match(md, /Untested Scenarios/);
  assert.match(md, /Improved Code/);
});

test("buildJsonReport roundtrips cleanly", () => {
  const jsonText = buildJsonReport(fixture);
  const parsed = JSON.parse(jsonText);
  assert.deepEqual(parsed, fixture);
});
