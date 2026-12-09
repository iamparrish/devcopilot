"""Deterministic, ReDoS-safe static code and diff scanner."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from app.config import MAX_SCANNER_ISSUES
from app.schemas import Issue, IssueCategory, IssueSource, Scores, Severity

_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_DIFF_FILE_RE = re.compile(r"^\+\+\+ b/(.+)$")
_SECRET_VALUE_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|['\"][^\n'\"]{4,120}['\"])"
)
_YAML_SAFE_LOADER_RE = re.compile(r"(?:SafeLoader|CSafeLoader|yaml\.safe_load)")

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

_LINE_LENGTH_LIMIT = 120
_DEEP_NESTING_SPACES = 20
_DEEP_NESTING_TABS = 5
_SECRET_SNIPPET_MAX_CHARS = 100
_SECRET_MIN_MASK_LEN = 8
_SECRET_PREFIX_LEN = 4

_CRITICAL_OVERALL_CAP = 45
_HIGH_OVERALL_CAP = 74
_CROSS_CUTTING_PENALTY = 3
_SEVERITY_PENALTIES: dict[Severity, int] = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 18,
    Severity.MEDIUM: 9,
    Severity.LOW: 4,
    Severity.INFO: 1,
}
_CATEGORY_SCORE_DIM: dict[IssueCategory, str] = {
    IssueCategory.SECURITY: "security",
    IssueCategory.PERFORMANCE: "performance",
    IssueCategory.TESTING: "testability",
}
_SCORE_WEIGHTS: dict[str, float] = {
    "security": 0.35,
    "maintainability": 0.30,
    "performance": 0.20,
    "testability": 0.15,
}
_LANGUAGE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("python", re.compile(r"^\s*(?:def |class |from .+ import |import )", re.MULTILINE)),
    (
        "typescript",
        re.compile(r"\b(?:interface |type [A-Z]\w*\s*=|:\s*(?:string|number|boolean)\b)"),
    ),
    ("javascript", re.compile(r"\b(?:const |let |function |=>|document\.|console\.log)\b")),
    ("go", re.compile(r"\b(?:package main|func |fmt\.Print)\b")),
    ("rust", re.compile(r"\b(?:fn |let mut |println!)\b")),
    ("java", re.compile(r"\b(?:public class |System\.out\.println)\b")),
)


@dataclass(frozen=True, slots=True)
class ScanRule:
    """Declarative static analysis rule."""

    id: str
    severity: Severity
    category: IssueCategory
    pattern: re.Pattern[str] | None
    title: str
    explanation: str
    suggested_fix: str
    is_secret: bool = False
    skip_comments: bool = True
    check_kind: str = "regex"


RULES: tuple[ScanRule, ...] = (
    ScanRule(
        id="SEC-AWS-KEY",
        severity=Severity.CRITICAL,
        category=IssueCategory.SECURITY,
        pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        title="Hard-coded AWS access key ID",
        explanation="An AWS access key ID literal was detected in source code.",
        suggested_fix=(
            "Revoke and rotate the credential immediately, then load it from an "
            "environment variable or secret manager."
        ),
        is_secret=True,
        skip_comments=False,
    ),
    ScanRule(
        id="SEC-GOOGLE-KEY",
        severity=Severity.CRITICAL,
        category=IssueCategory.SECURITY,
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        title="Hard-coded Google API key",
        explanation="A Google API key literal was detected in source code.",
        suggested_fix=(
            "Rotate the API key in Google Cloud Console and inject it at runtime "
            "via GEMINI_API_KEY or Secret Manager."
        ),
        is_secret=True,
        skip_comments=False,
    ),
    ScanRule(
        id="SEC-PRIVATE-KEY",
        severity=Severity.CRITICAL,
        category=IssueCategory.SECURITY,
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        title="Embedded private key material",
        explanation="A PEM private key header was found in source code.",
        suggested_fix=(
            "Remove private key material from source control, rotate the key pair, "
            "and mount secrets securely at runtime."
        ),
        is_secret=True,
        skip_comments=False,
    ),
    ScanRule(
        id="SEC-HARDCODED-SECRET",
        severity=Severity.HIGH,
        category=IssueCategory.SECURITY,
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|api_key|apikey|"
            r"access_token|auth_token|secret_key)\b"
            r"\s*[:=]\s*['\"][A-Za-z0-9_./+=-]{6,120}['\"]"
        ),
        title="Hard-coded credential or secret assignment",
        explanation="A sensitive credential appears to be assigned a hard-coded literal value.",
        suggested_fix=(
            "Read secrets from environment variables (e.g., os.getenv) or a "
            "dedicated secret store instead of hard-coding them."
        ),
        is_secret=True,
        skip_comments=False,
    ),
    ScanRule(
        id="SEC-SQL-INJECTION",
        severity=Severity.CRITICAL,
        category=IssueCategory.SECURITY,
        pattern=re.compile(
            r"(?i)(?:"
            r"f['\"][^'\"\n]{0,160}\b(?:SELECT|INSERT|UPDATE|DELETE)\b"
            r"[^'\"\n]{0,160}\{[^}\n]{1,60}\}"
            r"|['\"][^'\"\n]{0,160}\b(?:SELECT|INSERT|UPDATE|DELETE)\b"
            r"[^'\"\n]{0,160}['\"]\s*(?:\+|%\s*\(|\.format\()"
            r")"
        ),
        title="Potential SQL injection via dynamic string construction",
        explanation=(
            "An SQL statement is constructed using string interpolation, "
            "concatenation, or formatting."
        ),
        suggested_fix=(
            "Use parameterized queries or bound parameters "
            "(e.g., cursor.execute(sql, (param,))) instead of interpolating values."
        ),
    ),
    ScanRule(
        id="SEC-CODE-EXEC",
        severity=Severity.CRITICAL,
        category=IssueCategory.SECURITY,
        pattern=re.compile(r"\b(?:eval|exec)\s*\(|\bnew\s+Function\s*\("),
        title="Dynamic code execution sink",
        explanation=(
            "eval(), exec(), or new Function() executes arbitrary strings as "
            "code and enables injection."
        ),
        suggested_fix=(
            "Replace dynamic evaluation with safe data parsing "
            "(e.g., json.loads or ast.literal_eval) or explicit dispatch tables."
        ),
    ),
    ScanRule(
        id="SEC-CMD-INJECTION",
        severity=Severity.CRITICAL,
        category=IssueCategory.SECURITY,
        pattern=re.compile(
            r"(?:\bos\.system\s*\(|\bchild_process\.exec\s*\(|"
            r"\bsubprocess\.[A-Za-z_]+\([^)\n]{0,200}shell\s*=\s*True)"
        ),
        title="Shell command execution risk",
        explanation=(
            "Invoking an OS shell directly (os.system, child_process.exec, or "
            "shell=True) risks command injection."
        ),
        suggested_fix=(
            "Pass an explicit argument list without a shell "
            "(e.g., subprocess.run([...], shell=False) or execFile)."
        ),
    ),
    ScanRule(
        id="SEC-PICKLE",
        severity=Severity.HIGH,
        category=IssueCategory.SECURITY,
        pattern=re.compile(r"\bpickle\.loads?\s*\("),
        title="Unsafe pickle deserialization",
        explanation=(
            "Deserializing untrusted data with pickle.load/loads can execute arbitrary code."
        ),
        suggested_fix=(
            "Use a safe serialization format such as JSON or MessagePack for untrusted payloads."
        ),
    ),
    ScanRule(
        id="SEC-YAML-LOAD",
        severity=Severity.HIGH,
        category=IssueCategory.SECURITY,
        pattern=re.compile(r"\byaml\.load\s*\("),
        title="Unsafe yaml.load without SafeLoader",
        explanation=(
            "yaml.load() without SafeLoader can instantiate arbitrary Python "
            "objects from untrusted YAML."
        ),
        suggested_fix=(
            "Replace yaml.load(...) with yaml.safe_load(...) or pass Loader=yaml.SafeLoader."
        ),
        check_kind="yaml_unsafe",
    ),
    ScanRule(
        id="SEC-WEAK-HASH",
        severity=Severity.MEDIUM,
        category=IssueCategory.SECURITY,
        pattern=re.compile(
            r"\b(?:hashlib\.(?:md5|sha1)|"
            r"crypto\.createHash\s*\(\s*['\"](?:md5|sha1)['\"])\b"
        ),
        title="Weak cryptographic hash function (MD5/SHA-1)",
        explanation=(
            "MD5 and SHA-1 are vulnerable to collision attacks and unsuitable "
            "for security-sensitive hashing."
        ),
        suggested_fix=(
            "Use SHA-256/SHA-3 for digests, or Argon2/bcrypt/scrypt/PBKDF2 for password hashing."
        ),
    ),
    ScanRule(
        id="SEC-INSECURE-RANDOM",
        severity=Severity.MEDIUM,
        category=IssueCategory.SECURITY,
        pattern=re.compile(
            r"(?i)(?:token|secret|password|passwd|api_key|session|otp)[^\n]{0,80}"
            r"\b(?:random\.(?:choice|randint|random)|Math\.random)\s*\("
        ),
        title="Non-cryptographic PRNG used for security value",
        explanation=(
            "Standard random/Math.random generators are predictable and unsafe "
            "for tokens, passwords, or session IDs."
        ),
        suggested_fix=(
            "Use secrets.token_urlsafe() in Python or crypto.randomBytes() / "
            "Web Crypto getRandomValues() in JavaScript."
        ),
    ),
    ScanRule(
        id="SEC-TLS-DISABLED",
        severity=Severity.HIGH,
        category=IssueCategory.SECURITY,
        pattern=re.compile(
            r"(?:\bverify\s*=\s*False\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0\b)"
        ),
        title="TLS certificate verification disabled",
        explanation="Disabling TLS verification exposes connections to interception.",
        suggested_fix=(
            "Keep TLS certificate verification enabled and configure a valid CA "
            "bundle if using private certificates."
        ),
    ),
    ScanRule(
        id="SEC-XSS-DOM",
        severity=Severity.HIGH,
        category=IssueCategory.SECURITY,
        pattern=re.compile(
            r"(?:\.(?:innerHTML|outerHTML)\s*=|\.insertAdjacentHTML\s*\("
            r"|\bdocument\.write\s*\(|\bdangerouslySetInnerHTML\b)"
        ),
        title="Potential DOM XSS via unsafe HTML sink",
        explanation=(
            "Injecting raw HTML strings via innerHTML, document.write, or "
            "dangerouslySetInnerHTML can execute injected scripts."
        ),
        suggested_fix=(
            "Render untrusted strings with textContent, createElement, or a "
            "vetted sanitizer before insertion."
        ),
    ),
    ScanRule(
        id="SEC-DEBUG-TRUE",
        severity=Severity.MEDIUM,
        category=IssueCategory.SECURITY,
        pattern=re.compile(r"\bdebug\s*=\s*True\b"),
        title="Debug mode enabled in code",
        explanation=(
            "Leaving debug=True active in production can expose interactive "
            "debuggers, stack traces, and internal configuration."
        ),
        suggested_fix=(
            "Read debug flags from environment configuration and default to False in production."
        ),
    ),
    ScanRule(
        id="SEC-CORS-WILDCARD",
        severity=Severity.MEDIUM,
        category=IssueCategory.SECURITY,
        pattern=re.compile(
            r"(?:allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|"
            r"Access-Control-Allow-Origin['\":\s=]+\*)"
        ),
        title="Wildcard CORS origin policy",
        explanation=(
            "Allowing '*' origins permits any site to issue cross-origin "
            "requests to your endpoints."
        ),
        suggested_fix="Restrict CORS origins to an explicit allowlist of trusted domains.",
    ),
    ScanRule(
        id="BUG-BARE-EXCEPT",
        severity=Severity.MEDIUM,
        category=IssueCategory.BUG,
        pattern=re.compile(r"^\s*except\s*:\s*(?:#.*)?$"),
        title="Bare except clause catches system-exiting exceptions",
        explanation=(
            "A bare 'except:' catches KeyboardInterrupt, SystemExit, and hides "
            "unexpected programming errors."
        ),
        suggested_fix=(
            "Catch specific exception classes (e.g., except ValueError as exc:) "
            "and log or handle them explicitly."
        ),
    ),
    ScanRule(
        id="BUG-EMPTY-CATCH",
        severity=Severity.MEDIUM,
        category=IssueCategory.BUG,
        pattern=re.compile(r"\bcatch\s*(?:\([^)\n]{0,80}\))?\s*\{\s*\}"),
        title="Empty catch block swallows errors silently",
        explanation="Swallowing exceptions without logging or recovery hides failures.",
        suggested_fix=(
            "Log the error with context, handle the failure state, or rethrow "
            "if the caller should recover."
        ),
    ),
    ScanRule(
        id="MNT-TODO-FIXME",
        severity=Severity.INFO,
        category=IssueCategory.MAINTAINABILITY,
        pattern=re.compile(r"\b(?:TODO|FIXME)\b"),
        title="Unresolved TODO/FIXME marker",
        explanation=(
            "Leftover TODO/FIXME notes can indicate incomplete error handling, "
            "edge cases, or technical debt."
        ),
        suggested_fix=(
            "Resolve the tracked work or convert it into an issue reference with clear ownership."
        ),
        skip_comments=False,
    ),
    ScanRule(
        id="STY-LONG-LINE",
        severity=Severity.LOW,
        category=IssueCategory.STYLE,
        pattern=None,
        title="Line exceeds 120 characters",
        explanation="Overly long lines reduce readability in code reviews and side-by-side diffs.",
        suggested_fix="Wrap long expressions across multiple lines or extract helper variables.",
        check_kind="line_length",
    ),
    ScanRule(
        id="MNT-DEEP-NESTING",
        severity=Severity.LOW,
        category=IssueCategory.MAINTAINABILITY,
        pattern=None,
        title="Deeply nested control flow",
        explanation=(
            "Excessive indentation (>= 5 levels) increases cognitive load and "
            "makes edge cases hard to test."
        ),
        suggested_fix=(
            "Flatten nesting with early returns, guard clauses, or small "
            "single-purpose helper functions."
        ),
        check_kind="deep_nesting",
    ),
)


def _is_comment_only(stripped_line: str) -> bool:
    """Return True if a trimmed line begins with a recognized single-line comment prefix."""
    return stripped_line.startswith(("#", "//", "/*", "*", "--"))


def _redact_secrets(text: str) -> str:
    """Replace matched secret literals with a redacted marker."""

    def _mask(match: re.Match[str]) -> str:
        val = match.group(0)
        if val.startswith("-----BEGIN"):
            return "-----BEGIN [REDACTED PRIVATE KEY]-----"
        if len(val) <= _SECRET_MIN_MASK_LEN:
            return "[REDACTED]"
        return f"{val[:_SECRET_PREFIX_LEN]}...[REDACTED]"

    return _SECRET_VALUE_RE.sub(_mask, text)


def _matches_rule(rule: ScanRule, line: str) -> bool:
    """Evaluate a single declarative ScanRule against one source line."""
    if rule.check_kind == "line_length":
        return len(line) > _LINE_LENGTH_LIMIT
    if rule.check_kind == "deep_nesting":
        if not line.strip():
            return False
        leading_spaces = len(line) - len(line.lstrip(" "))
        leading_tabs = len(line) - len(line.lstrip("\t"))
        return leading_spaces >= _DEEP_NESTING_SPACES or leading_tabs >= _DEEP_NESTING_TABS
    if rule.check_kind == "yaml_unsafe":
        return bool(
            rule.pattern and rule.pattern.search(line) and not _YAML_SAFE_LOADER_RE.search(line)
        )
    return bool(rule.pattern and rule.pattern.search(line))


def _iter_scannable_lines(code: str, mode: str) -> list[tuple[int, str]]:
    """Return (line_number, content) pairs to scan for standard or diff mode."""
    raw_lines = code.splitlines()
    if mode != "diff":
        return [(idx, line) for idx, line in enumerate(raw_lines, start=1)]

    scannable: list[tuple[int, str]] = []
    current_new_line: int | None = None
    for diff_line_no, raw_line in enumerate(raw_lines, start=1):
        hunk_match = _HUNK_HEADER_RE.match(raw_line)
        if hunk_match:
            current_new_line = int(hunk_match.group(1))
        elif raw_line.startswith("diff --git"):
            current_new_line = None
        elif raw_line.startswith(("index ", "--- ", "+++ ")):
            continue
        elif raw_line.startswith("+"):
            target_line = current_new_line if current_new_line is not None else diff_line_no
            scannable.append((target_line, raw_line[1:]))
            if current_new_line is not None:
                current_new_line += 1
        elif raw_line.startswith(" ") and current_new_line is not None:
            current_new_line += 1
    return scannable


def _build_scanner_issue(rule: ScanRule, line_no: int, stripped: str, index: int) -> Issue:
    """Create a normalized scanner Issue instance with secret redaction applied."""
    explanation = rule.explanation
    if rule.is_secret:
        snippet = _redact_secrets(stripped[:_SECRET_SNIPPET_MAX_CHARS])
        explanation = f"{rule.explanation} Matched pattern in: `{snippet}`."
    return Issue(
        id=f"SCN-{index:03d}",
        source=IssueSource.SCANNER,
        severity=rule.severity,
        category=rule.category,
        line=line_no,
        title=rule.title,
        explanation=explanation,
        suggested_fix=rule.suggested_fix,
    )


def _matching_rules_for_line(line: str, stripped: str) -> list[ScanRule]:
    """Return all static rules that fire on the given non-empty source line."""
    is_comment = _is_comment_only(stripped)
    return [
        rule
        for rule in RULES
        if not (rule.skip_comments and is_comment) and _matches_rule(rule, line)
    ]


def scan_code(code: str, mode: str = "review") -> list[Issue]:
    """Run deterministic static analysis rules against code or a unified diff.

    Returns deduplicated, severity-sorted issues capped at MAX_SCANNER_ISSUES.
    Never executes or evaluates the input code.
    """
    issues: list[Issue] = []
    seen_keys: set[tuple[int, str]] = set()

    for line_no, line in _iter_scannable_lines(code, mode):
        stripped = line.strip()
        if not stripped:
            continue
        for rule in _matching_rules_for_line(line, stripped):
            dedupe_key = (line_no, rule.id)
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)
            issues.append(_build_scanner_issue(rule, line_no, stripped, len(issues) + 1))

    issues.sort(key=lambda item: (_SEVERITY_RANK[item.severity], item.line or 0, item.title))
    return [
        issue.model_copy(update={"id": f"SCN-{idx:03d}"})
        for idx, issue in enumerate(issues[:MAX_SCANNER_ISSUES], start=1)
    ]


def _apply_issue_penalty(dims: dict[str, int], issue: Issue) -> None:
    """Deduct deterministic severity and cross-cutting penalties for a single issue."""
    points = _SEVERITY_PENALTIES[issue.severity]
    dim_key = _CATEGORY_SCORE_DIM.get(issue.category, "maintainability")
    dims[dim_key] -= points

    if issue.severity in (Severity.CRITICAL, Severity.HIGH):
        dims["testability"] -= _CROSS_CUTTING_PENALTY
        if issue.category == IssueCategory.SECURITY:
            dims["maintainability"] -= _CROSS_CUTTING_PENALTY


def _compute_overall_score(dims: dict[str, int], *, has_critical: bool, has_high: bool) -> int:
    """Compute weighted overall score clamped to [0, 100] with severity caps."""
    weighted = sum(_SCORE_WEIGHTS[dim] * dims[dim] for dim in _SCORE_WEIGHTS)
    overall = round(weighted)
    if has_critical:
        overall = min(overall, _CRITICAL_OVERALL_CAP)
    elif has_high:
        overall = min(overall, _HIGH_OVERALL_CAP)
    return max(0, min(100, overall))


def baseline_scores(issues: Sequence[Issue]) -> Scores:
    """Compute deterministic 0-100 quality scores from detected issues.

    Formula:
    - Four dimension scores (security, maintainability, performance, testability)
      start at 100.
    - Each issue deducts severity-weighted points from its mapped dimension:
      critical=30, high=18, medium=9, low=4, info=1 (bug maps to maintainability).
    - Every critical/high issue also applies a minor 3-point cross-cutting deduction
      to maintainability and testability so severe bugs lower overall readiness.
    - Overall score is the weighted sum:
      0.35 * security + 0.30 * maintainability + 0.20 * performance + 0.15 * testability,
      capped at 45 if any critical issue exists and 74 if any high issue exists.
    """
    dims = dict.fromkeys(_SCORE_WEIGHTS, 100)
    for issue in issues:
        _apply_issue_penalty(dims, issue)

    clamped = {key: max(0, min(100, value)) for key, value in dims.items()}
    has_critical = any(issue.severity == Severity.CRITICAL for issue in issues)
    has_high = any(issue.severity == Severity.HIGH for issue in issues)
    overall = _compute_overall_score(clamped, has_critical=has_critical, has_high=has_high)

    return Scores(
        overall=overall,
        security=clamped["security"],
        maintainability=clamped["maintainability"],
        performance=clamped["performance"],
        testability=clamped["testability"],
    )


def detect_language(code: str, requested: str = "auto", mode: str = "review") -> str:
    """Heuristically identify programming language when requested is 'auto'."""
    if requested and requested.lower() != "auto":
        return requested
    if mode == "diff" or ("diff --git " in code and "@@ " in code):
        return "diff"
    for language, pattern in _LANGUAGE_PATTERNS:
        if pattern.search(code):
            return language
    lowered = code.lower()
    if "select " in lowered and " from " in lowered:
        return "sql"
    return "plaintext"


def summarize_diff(code: str) -> tuple[int, int, int, list[str]]:
    """Return (files_changed, lines_added, lines_removed, file_names) for a git diff."""
    files: list[str] = []
    additions = 0
    deletions = 0
    for line in code.splitlines():
        file_match = _DIFF_FILE_RE.match(line)
        if file_match:
            fname = file_match.group(1).strip()
            if fname != "/dev/null" and fname not in files:
                files.append(fname)
            continue
        if line.startswith("+") and not line.startswith("+++"):
            additions += 1
        elif line.startswith("-") and not line.startswith("---"):
            deletions += 1
    files_changed = len(files) if files else (1 if (additions or deletions) else 0)
    return files_changed, additions, deletions, files
