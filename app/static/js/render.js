/**
 * Pure render data-preparation helpers and CSP-safe DOM result renderer.
 */

import { computeLineDiff } from "./diff.js";
import { buildJsonReport, buildMarkdownReport } from "./export.js";
import { tokenizeLine } from "./highlight.js";
import { countUp, prefersReducedMotion } from "./motion.js";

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
    if (issue.severity in counts) {
      counts[issue.severity] += 1;
    }
    if (issue.severity === "critical" || issue.severity === "high") {
      counts.critHigh += 1;
    }
    if (issue.source === "scanner") {
      counts.scanner += 1;
    } else if (issue.source === "ai") {
      counts.ai += 1;
    }
  }
  return counts;
}

/**
 * Filter issues by selected severity and category.
 * @param {Array<object>} issues
 * @param {{ severity?: string, category?: string }} filters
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

function withCopyFeedback(btn, getText, label, onCopy) {
  const defaultLabel = btn.textContent || "Copy";
  btn.addEventListener("click", () => {
    onCopy(getText(), label);
    btn.textContent = "✓ Copied";
    window.setTimeout(() => {
      btn.textContent = defaultLabel;
    }, 1500);
  });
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
  path.setAttribute("class", "verdict-icon-path");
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

  const reduced = prefersReducedMotion();
  if (isStaticOnly) {
    arc.style.setProperty("--score-pct", "0");
  } else if (reduced) {
    arc.style.setProperty("--score-pct", String(score));
  } else {
    arc.style.setProperty("--score-pct", "0");
    requestAnimationFrame(() => {
      requestAnimationFrame(() => arc.style.setProperty("--score-pct", String(score)));
    });
  }

  svg.append(track, arc);

  const center = el("div", "score-ring-center");
  const numNode = el("span", "score-ring-num", isStaticOnly ? "—" : score);
  if (!isStaticOnly) {
    countUp(numNode, score, 900);
  }
  center.append(numNode, el("span", "score-ring-band", isStaticOnly ? "Static scan only" : band));

  wrap.append(svg, center);
  return wrap;
}

function createProgressBarRow(label, value, isStaticOnly = false) {
  const isUnverifiedHundred = isStaticOnly && value === 100;
  const band = isUnverifiedHundred ? "neutral" : getScoreBand(value);
  const row = el("div", "score-bar-row");
  const labelNode = el("span", "score-bar-label", label);

  const track = el("div", "progress-track");
  track.setAttribute("role", "progressbar");
  track.setAttribute("aria-label", `${label} score`);
  track.setAttribute("aria-valuemin", "0");
  track.setAttribute("aria-valuemax", "100");
  track.setAttribute("aria-valuenow", String(value));

  const fill = el("div", "progress-fill");
  fill.setAttribute("data-band", band);
  const targetScale = isUnverifiedHundred ? "0" : String(Math.max(0, Math.min(1, value / 100)));
  if (prefersReducedMotion() || isUnverifiedHundred) {
    fill.style.setProperty("--bar-scale", targetScale);
  } else {
    fill.style.setProperty("--bar-scale", "0");
    requestAnimationFrame(() => {
      requestAnimationFrame(() => fill.style.setProperty("--bar-scale", targetScale));
    });
  }
  track.appendChild(fill);

  const valNode = el("span", "score-bar-val", isUnverifiedHundred ? "—" : value);
  row.append(labelNode, track, valNode);
  return row;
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
  const filterState = { severity: "all", category: "all" };
  const isStaticOnly = result.engine === "static-only";

  if (isStaticOnly) {
    const reasonText = formatNoticeReason(result.ai_notice);
    const banner = el("div", "ai-notice-banner animate-enter");
    banner.setAttribute("role", "status");
    banner.appendChild(
      el(
        "span",
        null,
        `AI review did not run (${reasonText}). Results below come from pattern matching only and miss logic bugs. Fix the AI setup or retry.`
      )
    );
    if (typeof handlers.onRetryWithAi === "function") {
      const retryAiBtn = el("button", "btn btn-sm btn-primary btn-shine", "Retry with AI");
      retryAiBtn.type = "button";
      retryAiBtn.addEventListener("click", handlers.onRetryWithAi);
      banner.appendChild(retryAiBtn);
    }
    container.appendChild(banner);
  }

  // 1. Header card
  const headerCard = el("article", "card card-accent-top result-header animate-enter");
  const headerRow = el("div", "result-meta-row");
  const titleHeading = el("h2", null, "Analysis Report");
  titleHeading.id = "results-heading";
  titleHeading.tabIndex = -1;

  const badgeRow = el("div", "meta-badges");
  const engineBadge = el(
    "span",
    `badge ${isStaticOnly ? "badge-static" : "badge-hybrid"}`,
    isStaticOnly ? "Static only" : "Hybrid AI"
  );
  badgeRow.append(
    engineBadge,
    el("span", "badge", `Mode: ${result.mode}`),
    el("span", "badge", `Lang: ${result.detected_language}`)
  );

  const timingsText =
    result.timings_ms.ai !== null && result.timings_ms.ai !== undefined
      ? `Scanner ${result.timings_ms.scanner}ms · AI ${result.timings_ms.ai}ms`
      : `Scanner ${result.timings_ms.scanner}ms`;
  badgeRow.appendChild(el("span", "badge", timingsText));

  const reqWrap = el("div", "toolbar-group");
  reqWrap.appendChild(el("span", "mode-description", `ID: ${result.request_id}`));
  const copyReqBtn = el("button", "btn btn-sm", "Copy ID");
  copyReqBtn.type = "button";
  withCopyFeedback(copyReqBtn, () => result.request_id, "Request ID", handlers.onCopy);
  reqWrap.appendChild(copyReqBtn);

  headerRow.append(titleHeading, reqWrap);
  headerCard.append(headerRow, badgeRow);
  container.appendChild(headerCard);

  // 2. Score panel + summary + Ship Verdict
  const scoreCard = el("article", "card card-accent-top animate-enter animate-enter-delay-1");
  const scoreTopRow = el("div", "card-header-row");
  scoreTopRow.append(
    el("h3", null, isStaticOnly ? "Pattern Scan Summary" : "Quality & Security Scores"),
    el(
      "span",
      `badge ${isStaticOnly ? "badge-static" : "badge-hybrid"}`,
      isStaticOnly ? "Static only" : "Hybrid AI"
    )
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
  scoreCard.appendChild(scoreGrid);

  const summaryPara = el("p", "mode-description", result.summary);
  scoreCard.appendChild(summaryPara);

  const verdictMeta = getVerdictMeta(result.ship_verdict.label);
  const verdictBox = el("div", "verdict-box");
  const verdictBadge = el("span", "verdict-badge");
  verdictBadge.setAttribute("data-verdict", result.ship_verdict.label);
  verdictBadge.append(createSvgIcon(verdictMeta.icon), el("span", null, verdictMeta.text));
  verdictBox.append(verdictBadge, el("span", "mode-description", result.ship_verdict.reason));
  scoreCard.appendChild(verdictBox);
  container.appendChild(scoreCard);

  // 3. Stat tiles
  const statsGrid = el("div", "stat-grid animate-enter animate-enter-delay-2");
  for (const tile of buildStatTiles(result)) {
    const tileNode = el("div", "stat-tile");
    tileNode.append(el("div", "stat-label", tile.label), el("div", "stat-value", tile.value));
    statsGrid.appendChild(tileNode);
  }
  container.appendChild(statsGrid);

  // 4 & 5. Filter bar + Issue cards
  const issuesSection = el("article", "card animate-enter animate-enter-delay-3");
  const issuesTop = el("div", "card-header-row");
  issuesTop.appendChild(el("h3", null, `Issues (${counts.total})`));

  const filterBar = el("div", "filter-bar");
  const chipGroup = el("div", "filter-chips");
  const severities = ["all", "critical", "high", "medium", "low", "info"];
  const chipButtons = [];

  const categorySelect = el("select", "select-input");
  categorySelect.setAttribute("aria-label", "Filter issues by category");
  for (const cat of [
    "all",
    "security",
    "bug",
    "performance",
    "maintainability",
    "style",
    "testing",
  ]) {
    const opt = el("option", null, cat === "all" ? "All categories" : cat);
    opt.value = cat;
    categorySelect.appendChild(opt);
  }

  const showAllBtn = el("button", "btn btn-sm", "Show all");
  showAllBtn.type = "button";

  const issueList = el("div", "issue-list");

  const codeViewerSection = el("article", "card animate-enter animate-enter-delay-4");
  codeViewerSection.appendChild(el("h3", null, "Annotated Source Viewer"));
  const codeViewer = el("div", "code-viewer");

  const setHoveredLine = (lineNo, active) => {
    if (!lineNo) return;
    const target = codeViewer.querySelector(`[data-line-number="${lineNo}"]`);
    if (target) target.classList.toggle("is-hovered", active);
  };

  const jumpToLine = (lineNo) => {
    const target = codeViewer.querySelector(`[data-line-number="${lineNo}"]`);
    if (!target) return;
    target.scrollIntoView({
      behavior: prefersReducedMotion() ? "auto" : "smooth",
      block: "center",
    });
    target.classList.remove("is-flashing");
    void target.offsetWidth;
    target.classList.add("is-flashing");
  };

  const renderIssueCards = (animateReflow = false) => {
    issueList.replaceChildren();
    if (animateReflow && !prefersReducedMotion()) {
      issueList.classList.remove("is-reflowing");
      void issueList.offsetWidth;
      issueList.classList.add("is-reflowing");
    }

    const visible = filterIssues(result.issues || [], filterState);
    if (visible.length === 0) {
      issueList.appendChild(el("p", "mode-description", "No issues match the selected filters."));
      return;
    }

    for (const issue of visible) {
      const details = el("details", "issue-card");
      if (issue.severity === "critical" || issue.severity === "high") {
        details.open = true;
      }

      if (issue.line) {
        details.addEventListener("mouseenter", () => setHoveredLine(issue.line, true));
        details.addEventListener("mouseleave", () => setHoveredLine(issue.line, false));
      }

      const summary = el("summary", "issue-summary");
      const summaryMain = el("div", "issue-summary-main");
      const sevMeta = getSeverityMeta(issue.severity);
      const sevBadge = el("span", "sev-badge");
      sevBadge.setAttribute("data-severity", issue.severity);
      sevBadge.append(el("span", "sev-symbol", sevMeta.shape), el("span", null, sevMeta.label));

      summaryMain.append(
        sevBadge,
        el("span", "badge", issue.category),
        el("span", "badge", issue.source),
        el("span", "issue-title", issue.title)
      );

      const lineLabel = issue.line ? `Line ${issue.line}` : "File-level";
      summary.append(summaryMain, el("span", "mode-description", lineLabel));

      const bodyWrap = el("div", "issue-body-wrap");
      const bodyInner = el("div", "issue-body-inner");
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
      withCopyFeedback(copyFixBtn, () => issue.suggested_fix, "Suggested fix", handlers.onCopy);
      actionsRow.appendChild(copyFixBtn);

      if (issue.line) {
        const goLineBtn = el("button", "btn btn-sm", `Go to line ${issue.line}`);
        goLineBtn.type = "button";
        goLineBtn.addEventListener("click", () => jumpToLine(issue.line));
        actionsRow.appendChild(goLineBtn);
      }

      body.appendChild(actionsRow);
      bodyInner.appendChild(body);
      bodyWrap.appendChild(bodyInner);
      details.append(summary, bodyWrap);
      issueList.appendChild(details);
    }
  };

  for (const sev of severities) {
    const count = sev === "all" ? counts.total : counts[sev];
    const label = sev === "all" ? `All (${count})` : `${getSeverityMeta(sev).shape} ${sev} (${count})`;
    const chip = el("button", "filter-chip", label);
    chip.type = "button";
    chip.setAttribute("aria-pressed", sev === "all" ? "true" : "false");
    chip.addEventListener("click", () => {
      filterState.severity = sev;
      for (const b of chipButtons) {
        b.setAttribute("aria-pressed", b === chip ? "true" : "false");
      }
      renderIssueCards(true);
    });
    chipButtons.push(chip);
    chipGroup.appendChild(chip);
  }

  categorySelect.addEventListener("change", () => {
    filterState.category = categorySelect.value;
    renderIssueCards(true);
  });

  showAllBtn.addEventListener("click", () => {
    filterState.severity = "all";
    filterState.category = "all";
    categorySelect.value = "all";
    for (const [idx, b] of chipButtons.entries()) {
      b.setAttribute("aria-pressed", idx === 0 ? "true" : "false");
    }
    renderIssueCards(true);
  });

  filterBar.append(chipGroup, categorySelect, showAllBtn);
  issuesSection.append(issuesTop, filterBar, issueList);
  renderIssueCards(false);
  container.appendChild(issuesSection);

  // 6. Annotated source viewer
  const flaggedByLine = new Map();
  for (const issue of result.issues || []) {
    if (issue.line && !flaggedByLine.has(issue.line)) {
      flaggedByLine.set(issue.line, issue);
    }
  }
  const sourceLines = (sourceCode || "").split(/\r?\n/);
  sourceLines.forEach((lineText, idx) => {
    const lineNo = idx + 1;
    const row = el("div", "code-line");
    row.dataset.lineNumber = String(lineNo);

    const flagged = flaggedByLine.get(lineNo);
    if (flagged) {
      row.dataset.flagged = flagged.severity === "critical" ? "critical" : "true";
    }

    const numCol = el("span", "code-line-num", lineNo);
    const flagCol = el("span", "code-line-flag");
    if (flagged) {
      flagCol.appendChild(el("span", null, getSeverityMeta(flagged.severity).shape));
      flagCol.appendChild(
        el("span", "sr-only", ` ${flagged.severity} issue: ${flagged.title}`)
      );
    }

    const textCol = el("span", "code-line-text");
    for (const tok of tokenizeLine(lineText, result.detected_language)) {
      if (tok.type === "plain") {
        textCol.appendChild(document.createTextNode(tok.text));
      } else {
        textCol.appendChild(el("span", `tok-${tok.type}`, tok.text));
      }
    }

    row.append(numCol, flagCol, textCol);
    codeViewer.appendChild(row);
  });
  codeViewerSection.appendChild(codeViewer);
  container.appendChild(codeViewerSection);

  // 7. Mode-specific cards
  if (result.root_cause) {
    const card = el("article", "card animate-enter animate-enter-delay-5");
    card.append(el("h3", null, "Root Cause Analysis"), el("p", null, result.root_cause));
    container.appendChild(card);
  }

  if (result.pr) {
    const prCard = el("article", "card animate-enter animate-enter-delay-5");
    const prTop = el("div", "card-header-row");
    prTop.append(
      el("h3", null, `PR Review: ${result.pr.title}`),
      el("span", "sev-badge", `Risk: ${result.pr.risk_level}`)
    );
    prCard.append(prTop, el("p", null, result.pr.description));
    if (result.pr.review_comments && result.pr.review_comments.length > 0) {
      const list = el("ul", "checklist");
      for (const item of result.pr.review_comments) {
        const where = [item.file, item.line ? `L${item.line}` : null].filter(Boolean).join(":");
        list.appendChild(el("li", null, where ? `${where} — ${item.comment}` : item.comment));
      }
      prCard.appendChild(list);
    }
    container.appendChild(prCard);
  }

  if (result.unit_tests) {
    const testsCard = el("article", "card animate-enter animate-enter-delay-5");
    const top = el("div", "card-header-row");
    top.appendChild(el("h3", null, "Generated Unit Tests"));
    const btns = el("div", "toolbar-group");
    const copyTestsBtn = el("button", "btn btn-sm", "Copy tests");
    copyTestsBtn.type = "button";
    withCopyFeedback(copyTestsBtn, () => result.unit_tests, "Unit tests", handlers.onCopy);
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
    container.appendChild(testsCard);
  }

  if (result.untested_scenarios && result.untested_scenarios.length > 0) {
    const scCard = el("article", "card animate-enter animate-enter-delay-5");
    scCard.appendChild(el("h3", null, "Untested Scenarios Checklist"));
    const ul = el("ul", "checklist");
    for (const scenario of result.untested_scenarios) {
      ul.appendChild(el("li", null, scenario));
    }
    scCard.appendChild(ul);
    container.appendChild(scCard);
  }

  // 8. Improved code + LCS Diff toggle
  if (result.improved_code) {
    const impCard = el("article", "card animate-enter animate-enter-delay-5");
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
    withCopyFeedback(copyImpBtn, () => result.improved_code, "Improved code", handlers.onCopy);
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
      const diffOps = computeLineDiff(sourceCode || "", result.improved_code);
      for (const op of diffOps) {
        const row = el("div", "diff-line");
        row.dataset.diff = op.type;
        const prefix = op.type === "add" ? "+" : op.type === "del" ? "-" : " ";
        row.append(el("span", null, prefix), el("span", null, op.text));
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
    container.appendChild(impCard);
  }

  // 9. Report export bar
  const exportCard = el("article", "card export-bar animate-enter animate-enter-delay-5");
  const copyMdBtn = el("button", "btn btn-sm", "Copy report (Markdown)");
  copyMdBtn.type = "button";
  withCopyFeedback(copyMdBtn, () => buildMarkdownReport(result), "Markdown report", handlers.onCopy);
  const dlMdBtn = el("button", "btn btn-sm", "Download .md");
  dlMdBtn.type = "button";
  dlMdBtn.addEventListener("click", () =>
    handlers.onDownload(
      `devcopilot-${result.mode}-${result.request_id.slice(0, 8)}.md`,
      buildMarkdownReport(result),
      "text/markdown"
    )
  );
  const dlJsonBtn = el("button", "btn btn-sm", "Download JSON");
  dlJsonBtn.type = "button";
  dlJsonBtn.addEventListener("click", () =>
    handlers.onDownload(
      `devcopilot-${result.mode}-${result.request_id.slice(0, 8)}.json`,
      buildJsonReport(result),
      "application/json"
    )
  );
  exportCard.append(copyMdBtn, dlMdBtn, dlJsonBtn);
  container.appendChild(exportCard);
}
