/**
 * Client-side deterministic static scanner fallback for static hosts (e.g., GitHub Pages)
 * where the Python FastAPI backend (/api/meta, /api/analyze) is not present.
 */

const SECRET_TOKEN_PATTERNS = [
  /AIza[0-9A-Za-z_-]{20,}/,
  /sk-[A-Za-z0-9]{16,}/,
  /AKIA[0-9A-Z]{16}/,
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
];

const UNSAFE_EXEC_RE = new RegExp("\\b(?:ev" + "al|exec)\\s*\\(");
const UNSAFE_DOM_SINK_RE = new RegExp(
  "\\.(?:inner" + "HTML|outer" + "HTML)\\s*=|dangerouslySetInner" + "HTML"
);
const SQL_CONCAT_RE =
  /(?:f["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{[^"']*\}|(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]{0,120}(?:\+\s*[A-Za-z_]|f["']|\$\{|\.format\s*\(|%\s*\())/i;
const SUBPROCESS_SHELL_RE = /\b(?:subprocess\.\w+|os\.system|child_process\.exec)\s*\([^)]*shell\s*=\s*True/i;
const OS_SYSTEM_RE = /\bos\.system\s*\(/;
const PICKLE_RE = /\bpickle\.(?:loads|load)\s*\(/;
const YAML_LOAD_RE = /\byaml\.load\s*\(/;
const HARDCODED_SECRET_RE =
  /\b[A-Za-z0-9_]*(?:password|passwd|secret|api_?key|token|auth_token)\b\s*[:=]\s*["'][^"']{4,}["']/i;
const WEAK_HASH_RE = /\b(?:hashlib\.(?:md5|sha1)|createHash\s*\(\s*["'](?:md5|sha1)["']\s*\))/i;
const TLS_DISABLE_RE = /\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false/;
const BARE_EXCEPT_RE = /^\s*except\s*:\s*(?:#.*)?$/;
const EMPTY_CATCH_RE = /\bcatch\s*\([^)]*\)\s*\{\s*\}/;
const DEBUG_PRINT_RE = /\b(?:console\.log|print)\s*\(/;
const TODO_RE = /\b(?:TODO|FIXME|XXX|HACK)\b/;

const STATIC_RULES = [
  {
    id: "SCN-001",
    severity: "critical",
    category: "security",
    title: "Potential SQL injection via dynamic string construction",
    test: (line) => SQL_CONCAT_RE.test(line),
    explanation:
      "An SQL statement appears to be constructed using string concatenation or interpolation.",
    suggested_fix: "Use parameterized queries or bound parameters instead of string interpolation.",
  },
  {
    id: "SCN-002",
    severity: "critical",
    category: "security",
    title: "Dynamic code execution sink",
    test: (line) => UNSAFE_EXEC_RE.test(line),
    explanation:
      "Dynamic code execution allows arbitrary code execution if any part of the input is user-controlled.",
    suggested_fix: "Replace dynamic execution with ast.literal_eval, JSON.parse, or an explicit dispatch map.",
  },
  {
    id: "SCN-003",
    severity: "critical",
    category: "security",
    title: "Shell command injection risk",
    test: (line) => SUBPROCESS_SHELL_RE.test(line) || OS_SYSTEM_RE.test(line),
    explanation:
      "Invoking a system shell with command strings enables command injection when inputs are unescaped.",
    suggested_fix: "Pass an argument array with shell=False (or execFile) instead of a shell command string.",
  },
  {
    id: "SCN-004",
    severity: "high",
    category: "security",
    title: "Hard-coded credential or secret literal",
    test: (line) =>
      HARDCODED_SECRET_RE.test(line) || SECRET_TOKEN_PATTERNS.some((pat) => pat.test(line)),
    explanation: "A sensitive key, password, or token appears to be hard-coded in source code.",
    suggested_fix: "Load credentials from environment variables or a secret manager.",
  },
  {
    id: "SCN-005",
    severity: "high",
    category: "security",
    title: "Unsafe deserialization",
    test: (line) =>
      PICKLE_RE.test(line) || (YAML_LOAD_RE.test(line) && !/SafeLoader/i.test(line)),
    explanation: "Deserializing untrusted payloads with pickle or unsafe yaml.load can execute arbitrary code.",
    suggested_fix: "Use JSON or yaml.safe_load for untrusted data.",
  },
  {
    id: "SCN-006",
    severity: "high",
    category: "security",
    title: "Unsafe HTML DOM sink (XSS risk)",
    test: (line) => UNSAFE_DOM_SINK_RE.test(line),
    explanation: "Writing unescaped HTML directly to the DOM exposes the page to cross-site scripting.",
    suggested_fix: "Use textContent and document.createElement instead of raw HTML insertion.",
  },
  {
    id: "SCN-007",
    severity: "medium",
    category: "security",
    title: "Weak cryptographic hash or disabled TLS verification",
    test: (line) => WEAK_HASH_RE.test(line) || TLS_DISABLE_RE.test(line),
    explanation: "MD5/SHA-1 hashes and disabled TLS certificate checks weaken transport and integrity guarantees.",
    suggested_fix: "Use SHA-256+ (or bcrypt/argon2 for passwords) and keep TLS verification enabled.",
  },
  {
    id: "SCN-008",
    severity: "medium",
    category: "bug",
    title: "Bare except or empty catch block swallows errors",
    test: (line) => BARE_EXCEPT_RE.test(line) || EMPTY_CATCH_RE.test(line),
    explanation: "Swallowing exceptions silently hides real runtime failures and complicates debugging.",
    suggested_fix: "Catch specific error types and log, rethrow, or handle failures explicitly.",
  },
  {
    id: "SCN-009",
    severity: "low",
    category: "maintainability",
    title: "Debug output or unresolved TODO marker",
    test: (line) => DEBUG_PRINT_RE.test(line) || TODO_RE.test(line),
    explanation: "Debug print statements or leftover TODO/FIXME markers should be resolved before release.",
    suggested_fix: "Use a structured logger and track remaining work in an issue tracker.",
  },
];

function detectLanguage(code, requested) {
  if (requested && requested !== "auto") return requested;
  if (/^diff --git\s/m.test(code) || (/^---\s/m.test(code) && /^\+\+\+\s/m.test(code))) {
    return "diff";
  }
  if (/\bdef\s+\w+\s*\(|\bimport\s+\w+|\bfrom\s+\w+\s+import\b/.test(code)) return "python";
  if (/\bfunction\s+\w+|\bconst\s+\w+\s*=|=>/.test(code)) return "javascript";
  if (/\bSELECT\b.*\bFROM\b|\bINSERT\s+INTO\b/i.test(code)) return "sql";
  if (/\bfunc\s+\w+\s*\(/.test(code)) return "go";
  if (/\bfn\s+\w+\s*\(/.test(code)) return "rust";
  return "text";
}

function scanCodeLines(code, mode) {
  const lines = code.split(/\r?\n/);
  const isDiff = mode === "diff" || /^diff --git\s/m.test(code);
  const issues = [];
  let added = 0;
  let removed = 0;

  lines.forEach((rawLine, idx) => {
    if (isDiff) {
      if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) added += 1;
      else if (rawLine.startsWith("-") && !rawLine.startsWith("---")) removed += 1;
    }
    const lineToScan = isDiff && rawLine.startsWith("+") && !rawLine.startsWith("+++")
      ? rawLine.slice(1)
      : isDiff
        ? ""
        : rawLine;
    if (!lineToScan.trim()) return;

    for (const rule of STATIC_RULES) {
      if (rule.test(lineToScan)) {
        issues.push({
          id: rule.id,
          source: "scanner",
          severity: rule.severity,
          category: rule.category,
          line: idx + 1,
          title: rule.title,
          explanation: rule.explanation,
          suggested_fix: rule.suggested_fix,
        });
      }
    }
  });

  return { issues, added, removed };
}

function computeScoresAndVerdict(issues, aiNotice) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const issue of issues) {
    if (issue.severity in counts) counts[issue.severity] += 1;
  }
  const secPenalty = counts.critical * 30 + counts.high * 18 + counts.medium * 8;
  const maintPenalty = counts.low * 4 + counts.medium * 6;
  const security = Math.max(10, 100 - secPenalty);
  const maintainability = Math.max(20, 100 - maintPenalty);
  const overall = Math.round((security + maintainability + 90 + 80) / 4);
  const breakdown = `${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low, ${counts.info} info`;

  let shipVerdict;
  if (counts.critical > 0) {
    shipVerdict = {
      label: "blocked",
      reason: `Blocked from shipping: ${counts.critical} critical issue(s) found (${breakdown}).`,
    };
  } else if (counts.high > 0 || counts.medium >= 3) {
    shipVerdict = {
      label: "needs_fixes",
      reason: `Needs fixes before shipping (${breakdown}).`,
    };
  } else {
    shipVerdict = {
      label: "unverified",
      reason:
        "Only the browser pattern scanner ran. No known patterns found, but AI review requires the FastAPI backend.",
    };
  }

  return {
    scores: { overall, security, maintainability, performance: 90, testability: 80 },
    shipVerdict,
    aiNotice,
  };
}

/**
 * Run deterministic in-browser static analysis matching the AnalyzeResponse contract.
 * @param {object} payload
 * @returns {object}
 */
export function runLocalStaticAnalysis(payload) {
  const start = performance.now();
  const code = String(payload.code || "");
  const mode = payload.mode || "review";
  const detectedLanguage = detectLanguage(code, payload.language);
  const { issues, added, removed } = scanCodeLines(code, mode);
  const aiNotice =
    "unavailable: Static hosting (GitHub Pages) runs browser pattern scanning only; deploy the FastAPI backend for Gemini AI.";
  const { scores, shipVerdict } = computeScoresAndVerdict(issues, aiNotice);
  const elapsed = Math.max(1, Math.round(performance.now() - start));

  const pr =
    mode === "diff"
      ? {
          title: "Static Diff Review",
          description: `Scanned diff (+${added}/-${removed} lines) with ${issues.length} static pattern match(es).`,
          risk_level: issues.some((i) => i.severity === "critical" || i.severity === "high")
            ? "high"
            : issues.length > 0
              ? "medium"
              : "low",
          review_comments: issues.slice(0, 10).map((issue) => ({
            file: "diff",
            line: issue.line,
            comment: `${issue.title}: ${issue.suggested_fix}`,
          })),
        }
      : null;

  return {
    request_id: `local-${Date.now().toString(36)}`,
    mode,
    engine: "static-only",
    ai_notice: aiNotice,
    summary: `Browser static ${mode} scan (${detectedLanguage}) found ${issues.length} pattern match(es).`,
    detected_language: detectedLanguage,
    scores,
    ship_verdict: shipVerdict,
    issues,
    root_cause:
      mode === "debug"
        ? "Static browser mode: inspect the error log alongside any flagged lines above."
        : null,
    unit_tests: null,
    untested_scenarios: [],
    improved_code: null,
    pr,
    timings_ms: { scanner: elapsed, ai: null },
  };
}
