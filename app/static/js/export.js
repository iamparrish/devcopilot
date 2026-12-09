/**
 * Pure Markdown and JSON report builders (DOM-free for Node unit testing).
 */

function formatScoreSection(result) {
  if (result.engine === "static-only") {
    return [
      "## Scores",
      "",
      "- *Static scan only — full quality review requires AI analysis.*",
      "",
    ];
  }
  return [
    "## Scores",
    "",
    `- **Overall:** ${result.scores.overall}/100`,
    `- **Security:** ${result.scores.security}/100`,
    `- **Maintainability:** ${result.scores.maintainability}/100`,
    `- **Performance:** ${result.scores.performance}/100`,
    `- **Testability:** ${result.scores.testability}/100`,
    "",
  ];
}

function formatIssuesSection(issues) {
  const lines = [`## Issues (${issues.length})`, ""];
  if (issues.length === 0) {
    lines.push("No issues detected.", "");
    return lines;
  }
  for (const issue of issues) {
    const loc = issue.line ? `line ${issue.line}` : "file-level";
    lines.push(
      `### [${issue.severity.toUpperCase()}] ${issue.title} (${issue.id})`,
      `- **Source:** ${issue.source} · **Category:** ${issue.category} · **Location:** ${loc}`,
      `- **Explanation:** ${issue.explanation}`,
      `- **Suggested Fix:** ${issue.suggested_fix}`,
      ""
    );
  }
  return lines;
}

function formatPrSection(pr) {
  if (!pr) return [];
  const lines = [
    "## Pull Request Review",
    "",
    `- **Title:** ${pr.title}`,
    `- **Risk Level:** \`${pr.risk_level}\``,
    "",
    pr.description,
    "",
  ];
  if (pr.review_comments.length > 0) {
    for (const c of pr.review_comments) {
      const where = [c.file, c.line ? `L${c.line}` : null].filter(Boolean).join(":");
      lines.push(`- ${where ? `**${where}** — ` : ""}${c.comment}`);
    }
    lines.push("");
  }
  return lines;
}

/**
 * Format an AnalyzeResponse object as a readable Markdown report.
 * @param {object} result
 * @returns {string}
 */
export function buildMarkdownReport(result) {
  const lines = [
    "# DevCopilot Analysis Report",
    "",
    `- **Request ID:** \`${result.request_id}\``,
    `- **Mode:** \`${result.mode}\``,
    `- **Engine:** \`${result.engine}\``,
    `- **Language:** \`${result.detected_language}\``,
    `- **Ship Verdict:** \`${result.ship_verdict.label}\` — ${result.ship_verdict.reason}`,
    "",
    ...formatScoreSection(result),
    "## Summary",
    "",
    result.summary,
    "",
  ];

  if (result.ai_notice) {
    lines.push(`> **AI Notice:** ${result.ai_notice}`, "");
  }
  lines.push(...formatIssuesSection(result.issues));

  if (result.root_cause) {
    lines.push("## Root Cause", "", result.root_cause, "");
  }
  lines.push(...formatPrSection(result.pr));

  if (result.unit_tests) {
    lines.push("## Generated Unit Tests", "", "```", result.unit_tests, "```", "");
  }
  if (result.untested_scenarios && result.untested_scenarios.length > 0) {
    lines.push("## Untested Scenarios", "");
    for (const item of result.untested_scenarios) {
      lines.push(`- [ ] ${item}`);
    }
    lines.push("");
  }
  if (result.improved_code) {
    lines.push("## Improved Code", "", "```", result.improved_code, "```", "");
  }
  return lines.join("\n");
}

/**
 * Serialize an AnalyzeResponse object as pretty JSON.
 * @param {object} result
 * @returns {string}
 */
export function buildJsonReport(result) {
  return JSON.stringify(result, null, 2);
}
