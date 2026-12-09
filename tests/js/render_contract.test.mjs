import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  buildStatTiles,
  filterIssues,
  getScoreBand,
  getSeverityMeta,
  getVerdictMeta,
  summarizeIssueCounts,
} from "../../app/static/js/render.js";

const fixture = JSON.parse(
  readFileSync(new URL("../fixtures/sample_response.json", import.meta.url), "utf8")
);

test("render data-prep helpers match shared fixture contract", () => {
  assert.equal(getScoreBand(fixture.scores.overall), "poor");
  assert.equal(getScoreBand(80), "good");
  assert.equal(getScoreBand(60), "fair");

  const counts = summarizeIssueCounts(fixture.issues);
  assert.equal(counts.total, 3);
  assert.equal(counts.critical, 1);
  assert.equal(counts.high, 1);
  assert.equal(counts.medium, 1);
  assert.equal(counts.critHigh, 2);
  assert.equal(counts.scanner, 2);
  assert.equal(counts.ai, 1);

  assert.equal(filterIssues(fixture.issues, { severity: "critical" }).length, 1);
  assert.equal(filterIssues(fixture.issues, { category: "security" }).length, 2);

  const tiles = buildStatTiles(fixture);
  assert.deepEqual(tiles, [
    { label: "Total issues", value: "3" },
    { label: "Critical + High", value: "2" },
    { label: "Scanner / AI", value: "2 / 1" },
  ]);

  assert.equal(getSeverityMeta("critical").shape, "◆");
  assert.equal(getVerdictMeta("blocked").icon, "stop");
  assert.equal(getVerdictMeta("unverified").icon, "unverified");
  assert.match(getVerdictMeta("unverified").text, /Unverified/);
});
