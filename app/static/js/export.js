/**
 * Pure Markdown and JSON report builders (DOM-free for Node unit testing).
 */

/**
 * Format an AnalyzeResponse object as a readable Markdown report.
 * @param {object} result
 * @returns {string}
 */
export function buildMarkdownReport(result) {
  const scoreLines =
    result.engine === "static-only"
      ? [
          "## Scores",
          "",
          "- *Static scan only — full quality review requires AI analysis.*",
          "",
        ]
      : [
          "## Scores",
          "",
          `- **Overall:** ${result.scores.overall}/100`,
          `- **Security:** ${result.scores.security}/100`,
          `- **Maintainability:** ${result.scores.maintainability}/100`,
          `- **Performance:** ${result.scores.performance}/100`,
          `- **Testability:** ${result.scores.testability}/100`,
          "",
        ];

  const lines = [
    "# DevCopilot Analysis Report",
    "",
    `- **Request ID:** \`${result.request_id}\``,
    `- **Mode:** \`${result.mode}\``,
    `- **Engine:** \`${result.engine}\``,
    `- **Language:** \`${result.detected_language}\``,
    `- **Ship Verdict:** \`${result.ship_verdict.label}\` — ${result.ship_verdict.reason}`,
    "",
    ...scoreLines,
    "## Summary",
    "",
    result.summary,
    "",
  ];

  if (result.ai_notice) {
    lines.push(`> **AI Notice:** ${result.ai_notice}`, "");
  }

  lines.push(`## Issues (${result.issues.length})`, "");
  if (result.issues.length === 0) {
    lines.push("No issues detected.", "");
  } else {
    for (const issue of result.issues) {
      const loc = issue.line ? `line ${issue.line}` : "file-level";
      lines.push(
        `### [${issue.severity.toUpperCase()}] ${issue.title} (${issue.id})`,
        `- **Source:** ${issue.source} · **Category:** ${issue.category} · **Location:** ${loc}`,
        `- **Explanation:** ${issue.explanation}`,
        `- **Suggested Fix:** ${issue.suggested_fix}`,
        ""
      );
    }
  }

  if (result.root_cause) {
    lines.push("## Root Cause", "", result.root_cause, "");
  }

  if (result.pr) {
    lines.push(
      "## Pull Request Review",
      "",
      `- **Title:** ${result.pr.title}`,
      `- **Risk Level:** \`${result.pr.risk_level}\``,
      "",
      result.pr.description,
      ""
    );
    if (result.pr.review_comments.length > 0) {
      for (const c of result.pr.review_comments) {
        const where = [c.file, c.line ? `L${c.line}` : null].filter(Boolean).join(":");
        lines.push(`- ${where ? `**${where}** — ` : ""}${c.comment}`);
      }
      lines.push("");
    }
  }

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
