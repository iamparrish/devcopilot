import test from "node:test";
import assert from "node:assert/strict";
import { computeLineDiff } from "../../app/static/js/diff.js";

test("computeLineDiff handles equal, added, and deleted lines", () => {
  const original = "line1\noldLine\nline3";
  const improved = "line1\nnewLine\nline3\nline4";
  const diff = computeLineDiff(original, improved);

  assert.deepEqual(diff, [
    { type: "equal", text: "line1" },
    { type: "del", text: "oldLine" },
    { type: "add", text: "newLine" },
    { type: "equal", text: "line3" },
    { type: "add", text: "line4" },
  ]);
});

test("computeLineDiff handles empty inputs", () => {
  assert.deepEqual(computeLineDiff("", ""), []);
  assert.deepEqual(computeLineDiff("", "a\nb"), [
    { type: "add", text: "a" },
    { type: "add", text: "b" },
  ]);
  assert.deepEqual(computeLineDiff("a", ""), [{ type: "del", text: "a" }]);
});
