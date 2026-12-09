import test from "node:test";
import assert from "node:assert/strict";
import { tokenizeLine } from "../../app/static/js/highlight.js";

test("tokenizeLine identifies keywords, strings, numbers, and comments", () => {
  const tokens = tokenizeLine('const x = "hi" + 42 // note', "javascript");
  assert.equal(tokens[0].type, "kw");
  assert.equal(tokens[0].text, "const");
  assert.ok(tokens.some((t) => t.type === "str" && t.text === '"hi"'));
  assert.ok(tokens.some((t) => t.type === "num" && t.text === "42"));
  assert.ok(tokens.some((t) => t.type === "cmt" && t.text === "// note"));
});

test("tokenizeLine handles empty line and diff lines", () => {
  assert.deepEqual(tokenizeLine(""), [{ type: "plain", text: "" }]);
  assert.deepEqual(tokenizeLine("+added()", "diff"), [{ type: "str", text: "+added()" }]);
  assert.deepEqual(tokenizeLine("-removed()", "diff"), [{ type: "num", text: "-removed()" }]);
});
