/**
 * Pure render data-preparation helpers and CSP-safe DOM result renderer.
 */

import { computeLineDiff } from "./diff.js";
import { buildJsonReport, buildMarkdownReport } from "./export.js";
import { tokenizeLine } from "./highlight.js";

const SVG_NS = "http://www.w3.org/2000/svg";

const SEVERITY_SHAPES = {
  critical: { label: "Critical", shape: "◆" },
  high: { label: "High", shape: "▲" },
  medium: { label: "Medium", shape: "■" },
  low: { label: "Low", shape: "●" },
  info: { label: "Info", shape: "○" },
};

const VERDICT_META = {
  ready: { text: "Ready to ship", icon: "check" },
  needs_fixes: { text: "Needs fixes", icon: "warning" },
  blocked: { text: "Blocked", icon: "stop" },
  unverified: { text: "Unverified (Static only)", icon: "unverified" },
};

const AI_CATEGORY_PLAIN = {
  missing_key: "missing API key",
  auth_failed: "authentication failed",
  model_not_found: "model not found",
  quota_exceeded: "quota exceeded",
  timeout: "request timed out",
  truncated_output: "output truncated",
  safety_blocked: "blocked by safety filter",
  invalid_output: "invalid model output",
  network_error: "network or upstream error",
  disabled_by_user: "AI toggle is off",
};

/**
 * Return score band classification.
 * @param {number} score
 * @returns {"good" | "fair" | "poor"}
 */
export function getScoreBand(score) {
  if (score >= 80) return "good";
  if (score >= 50) return "fair";
  return "poor";
}

/**
 * Return shape + text metadata for an issue severity.
 * @param {string} severity
 * @returns {{ label: string, shape: string }}
 */
export function getSeverityMeta(severity) {
  return SEVERITY_SHAPES[severity] || SEVERITY_SHAPES.info;
}

/**
 * Return text + icon metadata for a ship verdict label.
 * @param {string} label
 * @returns {{ text: string, icon: string }}
 */
export function getVerdictMeta(label) {
  return VERDICT_META[label] || VERDICT_META.needs_fixes;
}

/**
 * Aggregate severity and source counts from an issue array.
 * @param {Array<object>} issues
 * @returns {{ total: number, critical: number, high: number, medium: number, low: number, info: number, critHigh: number, scanner: number, ai: number }}
 */
export function summarizeIssueCounts(issues) {
  const counts = {
    total: issues.length,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    critHigh: 0,
    scanner: 0,
    ai: 0,
  };
  for (const issue of issues) {
    if (issue.severity in counts) counts[issue.severity] += 1;
    if (issue.severity === "critical" || issue.severity === "high") counts.critHigh += 1;
    if (issue.source === "scanner") counts.scanner += 1;
    else if (issue.source === "ai") counts.ai += 1;
  }
  return counts;
}

/**
 * Filter issues by selected severity and category.
 * @param {Array<object>} issues
 * @param {{ severity?: string, category?: string }} filters
 * @returns {Array<object>}
 */
export function filterIssues(issues, { severity = "all", category = "all" } = {}) {
  return issues.filter((issue) => {
    if (severity !== "all" && issue.severity !== severity) return false;
    if (category !== "all" && issue.category !== category) return false;
    return true;
  });
}

/**
 * Build stat tile descriptors from an AnalyzeResponse.
 * @param {object} result
 * @returns {Array<{ label: string, value: string }>}
 */
export function buildStatTiles(result) {
  const counts = summarizeIssueCounts(result.issues || []);
  return [
    { label: "Total issues", value: String(counts.total) },
    { label: "Critical + High", value: String(counts.critHigh) },
    { label: "Scanner / AI", value: `${counts.scanner} / ${counts.ai}` },
  ];
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function createSvgIcon(kind) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("width", "16");
  svg.setAttribute("height", "16");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2.2");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");

  const path = document.createElementNS(SVG_NS, "path");
  if (kind === "check") {
    path.setAttribute("d", "M20 6L9 17l-5-5");
  } else if (kind === "warning") {
    path.setAttribute(
      "d",
      "M12 9v4m0 4h.01M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"
    );
  } else if (kind === "unverified") {
    path.setAttribute(
      "d",
      "M12 22c5.52 0 10-4.48 10-10S17.52 2 12 2 2 6.48 2 12s4.48 10 10 10zm0-14v4m0 4h.01"
    );
  } else {
    path.setAttribute("d", "M18 6L6 18M6 6l12 12");
  }
  svg.appendChild(path);
  return svg;
}

function formatNoticeReason(aiNotice) {
  if (!aiNotice) return "AI unavailable";
  const idx = aiNotice.indexOf(":");
  const cat = idx >= 0 ? aiNotice.slice(0, idx).trim() : aiNotice.trim();
  return AI_CATEGORY_PLAIN[cat] ? `${cat} (${AI_CATEGORY_PLAIN[cat]})` : aiNotice;
}

function createScoreRing(score, isStaticOnly = false) {
  const band = isStaticOnly ? "neutral" : getScoreBand(score);
  const wrap = el("div", "score-ring-wrap");

  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "score-ring-svg");
  svg.setAttribute("viewBox", "0 0 128 128");
  svg.setAttribute("aria-hidden", "true");

  const track = document.createElementNS(SVG_NS, "circle");
  track.setAttribute("class", "score-ring-track");
  track.setAttribute("cx", "64");
  track.setAttribute("cy", "64");
  track.setAttribute("r", "54");

  const arc = document.createElementNS(SVG_NS, "circle");
  arc.setAttribute("class", "score-ring-arc");
  arc.setAttribute("data-band", band);
  arc.setAttribute("cx", "64");
  arc.setAttribute("cy", "64");
  arc.setAttribute("r", "54");
  arc.style.setProperty("--score-pct", String(score));

  svg.append(track, arc);

  const center = el("div", "score-ring-center");
  center.append(
    el("span", "score-ring-num", score),
    el("span", "score-ring-band", isStaticOnly ? "Static scan" : band)
  );
  wrap.append(svg, center);
  return wrap;
}

function createProgressBarRow(label, value, isStaticOnly = false) {
  const isUnverifiedHundred = isStaticOnly && value === 100;
  const band = isUnverifiedHundred ? "neutral" : getScoreBand(value);
  const row = el("div", "score-bar-row");

  const track = el("div", "progress-track");
  track.setAttribute("role", "progressbar");
  track.setAttribute("aria-label", `${label} score`);
  track.setAttribute("aria-valuemin", "0");
  track.setAttribute("aria-valuemax", "100");
  track.setAttribute("aria-valuenow", String(value));

  const fill = el("div", "progress-fill");
  fill.setAttribute("data-band", band);
  fill.style.setProperty("--bar-pct", isUnverifiedHundred ? "0%" : `${value}%`);
  track.appendChild(fill);

  row.append(
    el("span", "score-bar-label", label),
    track,
    el("span", "score-bar-val", isUnverifiedHundred ? "—" : value)
  );
  return row;
}

const ISSUE_CATEGORIES = [
  "all",
  "security",
  "bug",
  "performance",
  "maintainability",
  "style",
  "testing",
];
const ISSUE_SEVERITIES = ["all", "critical", "high", "medium", "low", "info"];

function createStaticNoticeBanner(aiNotice, onRetryWithAi, onOpenApiConfig, requestId = "") {
  const isBrowserLocal = String(requestId).startsWith("local-");
  const missingKey = typeof aiNotice === "string" && aiNotice.startsWith("missing_key:");
  const banner = el("div", "ai-notice-banner");
  banner.setAttribute("role", "status");
  banner.appendChild(
    el(
      "span",
      null,
      isBrowserLocal && missingKey
        ? "Static browser mode: deterministic pattern rules ran locally. Add your Gemini API key (or backend URL) to run full Gemini AI review."
        : `AI review did not run (${formatNoticeReason(aiNotice)}). Results below come from pattern matching only and miss logic bugs. Fix the AI setup or retry.`
    )
  );
  if (isBrowserLocal && typeof onOpenApiConfig === "function") {
    const cfgBtn = el("button", "btn btn-sm btn-primary", missingKey ? "Connect Gemini API" : "API Setup");
    cfgBtn.type = "button";
    cfgBtn.addEventListener("click", onOpenApiConfig);
    banner.appendChild(cfgBtn);
  }
  if ((!isBrowserLocal || !missingKey) && typeof onRetryWithAi === "function") {
    const retryAiBtn = el("button", "btn btn-sm btn-primary", "Retry with AI");
    retryAiBtn.type = "button";
    retryAiBtn.addEventListener("click", onRetryWithAi);
    banner.appendChild(retryAiBtn);
  }
  return banner;
}

function createHeaderCard(result, isStaticOnly, onCopy) {
  const headerCard = el("article", "card result-header");
  const headerRow = el("div", "result-meta-row");
  const titleHeading = el("h2", null, "Analysis Report");
  titleHeading.id = "results-heading";
  titleHeading.tabIndex = -1;

  const badgeRow = el("div", "meta-badges");
  const timingLabel =
    result.timings_ms.ai !== null && result.timings_ms.ai !== undefined
      ? `Scanner ${result.timings_ms.scanner}ms · AI ${result.timings_ms.ai}ms`
      : `Scanner ${result.timings_ms.scanner}ms`;
  badgeRow.append(
    el("span", `badge ${isStaticOnly ? "badge-static" : "badge-hybrid"}`, isStaticOnly ? "Static only" : "Hybrid AI"),
    el("span", "badge", `Mode: ${result.mode}`),
    el("span", "badge", `Lang: ${result.detected_language}`),
    el("span", "badge", timingLabel)
  );

  const reqWrap = el("div", "toolbar-group");
  reqWrap.appendChild(el("span", "mode-description", `ID: ${result.request_id}`));
  const copyReqBtn = el("button", "btn btn-sm", "Copy ID");
  copyReqBtn.type = "button";
  copyReqBtn.addEventListener("click", () => onCopy(result.request_id, "Request ID"));
  reqWrap.appendChild(copyReqBtn);

  headerRow.append(titleHeading, reqWrap);
  headerCard.append(headerRow, badgeRow);
  return headerCard;
}

function createJumpNav(sections) {
  const nav = el("div", "report-jump-bar");
  nav.setAttribute("aria-label", "Jump to report section");
  for (const item of sections) {
    const btn = el("button", "filter-chip", item.label);
    btn.type = "button";
    btn.addEventListener("click", () => {
      item.node.scrollIntoView({ behavior: "smooth", block: "start" });
    });
    nav.appendChild(btn);
  }
  return nav;
}

function createScoreCard(result, isStaticOnly) {
  const scoreCard = el("article", "card");
  const scoreTopRow = el("div", "card-header-row");
  scoreTopRow.append(
    el("h3", null, isStaticOnly ? "Pattern Scan Summary" : "Quality & Security Scores"),
    el("span", `badge ${isStaticOnly ? "badge-static" : "badge-hybrid"}`, isStaticOnly ? "Static only" : "Hybrid AI")
  );
  scoreCard.appendChild(scoreTopRow);

  const scoreGrid = el("div", "score-panel");
  scoreGrid.appendChild(createScoreRing(result.scores.overall, isStaticOnly));
  const barsCol = el("div", "score-bars");
  barsCol.append(
    createProgressBarRow("Security", result.scores.security, isStaticOnly),
    createProgressBarRow("Maintainability", result.scores.maintainability, isStaticOnly),
    createProgressBarRow("Performance", result.scores.performance, isStaticOnly),
    createProgressBarRow("Testability", result.scores.testability, isStaticOnly)
  );
  scoreGrid.appendChild(barsCol);
  scoreCard.append(scoreGrid, el("p", "mode-description", result.summary));

  const verdictMeta = getVerdictMeta(result.ship_verdict.label);
  const verdictBox = el("div", "verdict-box");
  const verdictBadge = el("span", "verdict-badge");
  verdictBadge.setAttribute("data-verdict", result.ship_verdict.label);
  verdictBadge.append(createSvgIcon(verdictMeta.icon), el("span", null, verdictMeta.text));
  verdictBox.append(verdictBadge, el("span", "mode-description", result.ship_verdict.reason));
  scoreCard.appendChild(verdictBox);
  return scoreCard;
}

function createStatsGrid(result) {
  const statsGrid = el("div", "stat-grid");
  for (const tile of buildStatTiles(result)) {
    const tileNode = el("div", "stat-tile");
    tileNode.append(el("div", "stat-label", tile.label), el("div", "stat-value", tile.value));
    statsGrid.appendChild(tileNode);
  }
  return statsGrid;
}

function createIssueDetailsCard(issue, handlers, jumpToLine) {
  const details = el("details", "issue-card");
  details.dataset.severity = issue.severity;
  if (issue.severity === "critical" || issue.severity === "high") details.open = true;

  const summary = el("summary", "issue-summary");
  const summaryMain = el("div", "issue-summary-main");
  const sevMeta = getSeverityMeta(issue.severity);
  const sevBadge = el("span", "sev-badge");
  sevBadge.setAttribute("data-severity", issue.severity);
  sevBadge.append(el("span", null, sevMeta.shape), el("span", null, sevMeta.label));

  summaryMain.append(
    sevBadge,
    el("span", "badge", issue.category),
    el("span", "badge", issue.source),
    el("span", "issue-title", issue.title)
  );
  summary.append(summaryMain, el("span", "mode-description issue-line-tag", issue.line ? `Line ${issue.line}` : "File-level"));

  const body = el("div", "issue-body");
  body.appendChild(el("p", null, issue.explanation));
  const fixWrap = el("div", "code-block-wrap");
  const fixPre = el("pre");
  fixPre.appendChild(el("code", null, issue.suggested_fix));
  fixWrap.appendChild(fixPre);
  body.appendChild(fixWrap);

  const actionsRow = el("div", "toolbar-group");
  const copyFixBtn = el("button", "btn btn-sm", "Copy fix");
  copyFixBtn.type = "button";
  copyFixBtn.addEventListener("click", () => handlers.onCopy(issue.suggested_fix, "Suggested fix"));
  actionsRow.appendChild(copyFixBtn);

  if (issue.line) {
    const goLineBtn = el("button", "btn btn-sm", `Go to line ${issue.line}`);
    goLineBtn.type = "button";
    goLineBtn.addEventListener("click", () => jumpToLine(issue.line));
    actionsRow.appendChild(goLineBtn);
  }
  body.appendChild(actionsRow);
  details.append(summary, body);
  return details;
}

function createIssuesSection(result, counts, handlers, jumpToLine) {
  const issuesSection = el("article", "card");
  const issuesTop = el("div", "card-header-row");
  issuesTop.appendChild(el("h3", null, `Issues (${counts.total})`));

  const filterState = { severity: "all", category: "all" };
  const filterBar = el("div", "filter-bar");
  const chipGroup = el("div", "filter-chips");
  const chipButtons = [];
  const issueList = el("div", "issue-list");

  const renderIssueCards = () => {
    issueList.replaceChildren();
    const visible = filterIssues(result.issues || [], filterState);
    if (visible.length === 0) {
      issueList.appendChild(el("p", "mode-description", "No issues match the selected filters."));
      return;
    }
    for (const issue of visible) {
      issueList.appendChild(createIssueDetailsCard(issue, handlers, jumpToLine));
    }
  };

  for (const sev of ISSUE_SEVERITIES) {
    const count = sev === "all" ? counts.total : counts[sev];
    const label = sev === "all" ? `All (${count})` : `${getSeverityMeta(sev).shape} ${sev} (${count})`;
    const chip = el("button", "filter-chip", label);
    chip.type = "button";
    chip.setAttribute("aria-pressed", sev === "all" ? "true" : "false");
    chip.addEventListener("click", () => {
      filterState.severity = sev;
      for (const btn of chipButtons) btn.setAttribute("aria-pressed", btn === chip ? "true" : "false");
      renderIssueCards();
    });
    chipButtons.push(chip);
    chipGroup.appendChild(chip);
  }

  const categorySelect = el("select", "select-input");
  categorySelect.setAttribute("aria-label", "Filter issues by category");
  for (const cat of ISSUE_CATEGORIES) {
    const opt = el("option", null, cat === "all" ? "All categories" : cat);
    opt.value = cat;
    categorySelect.appendChild(opt);
  }
  categorySelect.addEventListener("change", () => {
    filterState.category = categorySelect.value;
    renderIssueCards();
  });

  const showAllBtn = el("button", "btn btn-sm", "Show all");
  showAllBtn.type = "button";
  showAllBtn.addEventListener("click", () => {
    filterState.severity = "all";
    filterState.category = "all";
    categorySelect.value = "all";
    chipButtons.forEach((btn, idx) => btn.setAttribute("aria-pressed", idx === 0 ? "true" : "false"));
    renderIssueCards();
  });

  filterBar.append(chipGroup, categorySelect, showAllBtn);
  issuesSection.append(issuesTop, filterBar, issueList);
  renderIssueCards();
  return issuesSection;
}

function createCodeViewerSection(result, sourceCode) {
  const section = el("article", "card");
  section.appendChild(el("h3", null, "Annotated Source Viewer"));
  const codeViewer = el("div", "code-viewer");
  let highlightedLine = null;

  const severityRank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const flaggedByLine = new Map();
  for (const issue of result.issues || []) {
    if (!issue.line) continue;
    const existing = flaggedByLine.get(issue.line);
    if (!existing || (severityRank[issue.severity] ?? 0) > (severityRank[existing.severity] ?? 0)) {
      flaggedByLine.set(issue.line, issue);
    }
  }

  (sourceCode || "").split(/\r?\n/).forEach((lineText, idx) => {
    const lineNo = idx + 1;
    const row = el("div", "code-line");
    row.dataset.lineNumber = String(lineNo);

    const flagged = flaggedByLine.get(lineNo);
    if (flagged) row.dataset.flagged = flagged.severity === "critical" ? "critical" : "true";

    const flagCol = el("span", "code-line-flag");
    if (flagged) {
      flagCol.append(
        el("span", null, getSeverityMeta(flagged.severity).shape),
        el("span", "sr-only", ` ${flagged.severity} issue: ${flagged.title}`)
      );
    }

    const textCol = el("span", "code-line-text");
    for (const tok of tokenizeLine(lineText, result.detected_language)) {
      textCol.appendChild(
        tok.type === "plain" ? document.createTextNode(tok.text) : el("span", `tok-${tok.type}`, tok.text)
      );
    }
    row.append(el("span", "code-line-num", lineNo), flagCol, textCol);
    codeViewer.appendChild(row);
  });

  section.appendChild(codeViewer);
  const jumpToLine = (lineNo) => {
    const target = codeViewer.querySelector(`[data-line-number="${lineNo}"]`);
    if (!target) return;
    if (highlightedLine) highlightedLine.classList.remove("is-highlighted");
    target.classList.add("is-highlighted");
    highlightedLine = target;
    target.scrollIntoView({ block: "center" });
  };
  return { section, jumpToLine };
}

function createPrCard(pr) {
  const prCard = el("article", "card");
  const prTop = el("div", "card-header-row");
  const riskBadge = el("span", "sev-badge", `Risk: ${pr.risk_level}`);
  const riskSev = pr.risk_level === "high" || pr.risk_level === "medium" || pr.risk_level === "low" ? pr.risk_level : "info";
  riskBadge.setAttribute("data-severity", riskSev);
  prTop.append(el("h3", null, `PR Review: ${pr.title}`), riskBadge);
  prCard.append(prTop, el("p", null, pr.description));
  if (pr.review_comments && pr.review_comments.length > 0) {
    const list = el("ul", "checklist");
    for (const item of pr.review_comments) {
      const where = [item.file, item.line ? `L${item.line}` : null].filter(Boolean).join(":");
      list.appendChild(el("li", null, where ? `${where} — ${item.comment}` : item.comment));
    }
    prCard.appendChild(list);
  }
  return prCard;
}

function createUnitTestsCard(result, handlers) {
  const testsCard = el("article", "card");
  const top = el("div", "card-header-row");
  top.appendChild(el("h3", null, "Generated Unit Tests"));
  const btns = el("div", "toolbar-group");

  const copyTestsBtn = el("button", "btn btn-sm", "Copy tests");
  copyTestsBtn.type = "button";
  copyTestsBtn.addEventListener("click", () => handlers.onCopy(result.unit_tests, "Unit tests"));

  const dlTestsBtn = el("button", "btn btn-sm", "Download tests");
  dlTestsBtn.type = "button";
  dlTestsBtn.addEventListener("click", () => {
    const ext = result.detected_language === "javascript" ? "test.mjs" : "test_generated.py";
    handlers.onDownload(ext, result.unit_tests, "text/plain");
  });

  btns.append(copyTestsBtn, dlTestsBtn);
  top.appendChild(btns);
  const wrap = el("div", "code-block-wrap");
  const pre = el("pre");
  pre.appendChild(el("code", null, result.unit_tests));
  wrap.appendChild(pre);
  testsCard.append(top, wrap);
  return testsCard;
}

function createImprovedCodeCard(result, sourceCode, handlers) {
  const impCard = el("article", "card");
  const top = el("div", "card-header-row");
  top.appendChild(el("h3", null, "Improved Code"));

  const controls = el("div", "toolbar-group");
  const impBtn = el("button", "filter-chip", "Improved");
  impBtn.type = "button";
  impBtn.setAttribute("aria-pressed", "true");
  const diffBtn = el("button", "filter-chip", "Diff");
  diffBtn.type = "button";
  diffBtn.setAttribute("aria-pressed", "false");
  const copyImpBtn = el("button", "btn btn-sm", "Copy improved code");
  copyImpBtn.type = "button";
  copyImpBtn.addEventListener("click", () => handlers.onCopy(result.improved_code, "Improved code"));
  controls.append(impBtn, diffBtn, copyImpBtn);
  top.appendChild(controls);

  const viewWrap = el("div", "code-block-wrap");
  const renderImprovedView = (showDiff) => {
    viewWrap.replaceChildren();
    if (!showDiff) {
      const pre = el("pre");
      pre.appendChild(el("code", null, result.improved_code));
      viewWrap.appendChild(pre);
      return;
    }
    for (const op of computeLineDiff(sourceCode || "", result.improved_code)) {
      const row = el("div", "diff-line");
      row.dataset.diff = op.type;
      row.append(el("span", null, op.type === "add" ? "+" : op.type === "del" ? "-" : " "), el("span", null, op.text));
      viewWrap.appendChild(row);
    }
  };

  impBtn.addEventListener("click", () => {
    impBtn.setAttribute("aria-pressed", "true");
    diffBtn.setAttribute("aria-pressed", "false");
    renderImprovedView(false);
  });
  diffBtn.addEventListener("click", () => {
    impBtn.setAttribute("aria-pressed", "false");
    diffBtn.setAttribute("aria-pressed", "true");
    renderImprovedView(true);
  });

  renderImprovedView(false);
  impCard.append(top, viewWrap);
  return impCard;
}

function createExportBar(result, handlers) {
  const exportCard = el("article", "card export-bar");
  const shortId = result.request_id.slice(0, 8);

  const copyMdBtn = el("button", "btn btn-sm", "Copy report (Markdown)");
  copyMdBtn.type = "button";
  copyMdBtn.addEventListener("click", () => handlers.onCopy(buildMarkdownReport(result), "Markdown report"));

  const dlMdBtn = el("button", "btn btn-sm", "Download .md");
  dlMdBtn.type = "button";
  dlMdBtn.addEventListener("click", () =>
    handlers.onDownload(`devcopilot-${result.mode}-${shortId}.md`, buildMarkdownReport(result), "text/markdown")
  );

  const dlJsonBtn = el("button", "btn btn-sm", "Download JSON");
  dlJsonBtn.type = "button";
  dlJsonBtn.addEventListener("click", () =>
    handlers.onDownload(`devcopilot-${result.mode}-${shortId}.json`, buildJsonReport(result), "application/json")
  );

  exportCard.append(copyMdBtn, dlMdBtn, dlJsonBtn);
  return exportCard;
}

/**
 * Render the complete analysis report into the results container.
 * @param {HTMLElement} container
 * @param {object} result
 * @param {string} sourceCode
 * @param {{ onCopy: (text: string, label: string) => void, onDownload: (filename: string, content: string, mime: string) => void, onRetryWithAi?: () => void }} handlers
 */
export function renderResults(container, result, sourceCode, handlers) {
  container.replaceChildren();
  const counts = summarizeIssueCounts(result.issues || []);
  const isStaticOnly = result.engine === "static-only";

  if (isStaticOnly) {
    container.appendChild(
      createStaticNoticeBanner(
        result.ai_notice,
        handlers.onRetryWithAi,
        handlers.onOpenApiConfig,
        result.request_id
      )
    );
  }
  const headerCard = createHeaderCard(result, isStaticOnly, handlers.onCopy);
  container.appendChild(headerCard);
  container.appendChild(createScoreCard(result, isStaticOnly));
  container.appendChild(createStatsGrid(result));

  const viewer = createCodeViewerSection(result, sourceCode);
  const issuesSec = createIssuesSection(result, counts, handlers, viewer.jumpToLine);
  container.appendChild(issuesSec);
  container.appendChild(viewer.section);

  const jumpSections = [
    { label: `Issues (${counts.total})`, node: issuesSec },
    { label: "Source Viewer", node: viewer.section },
  ];

  if (result.root_cause) {
    const card = el("article", "card");
    card.append(el("h3", null, "Root Cause Analysis"), el("p", null, result.root_cause));
    container.appendChild(card);
    jumpSections.push({ label: "Root Cause", node: card });
  }
  if (result.pr) {
    const prCard = createPrCard(result.pr);
    container.appendChild(prCard);
    jumpSections.push({ label: "PR Review", node: prCard });
  }
  if (result.unit_tests) {
    const testsCard = createUnitTestsCard(result, handlers);
    container.appendChild(testsCard);
    jumpSections.push({ label: "Unit Tests", node: testsCard });
  }
  if (result.untested_scenarios && result.untested_scenarios.length > 0) {
    const scCard = el("article", "card");
    scCard.appendChild(el("h3", null, "Untested Scenarios Checklist"));
    const ul = el("ul", "checklist");
    for (const scenario of result.untested_scenarios) ul.appendChild(el("li", null, scenario));
    scCard.appendChild(ul);
    container.appendChild(scCard);
  }
  if (result.improved_code) {
    const impCard = createImprovedCodeCard(result, sourceCode, handlers);
    container.appendChild(impCard);
    jumpSections.push({ label: "Improved Code", node: impCard });
  }

  const exportBar = createExportBar(result, handlers);
  container.appendChild(exportBar);
  jumpSections.push({ label: "Export", node: exportBar });
  headerCard.appendChild(createJumpNav(jumpSections));
}
