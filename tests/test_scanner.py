"""Tests for the deterministic static code and diff scanner."""

from __future__ import annotations

import time

import pytest

from app.config import MAX_CODE_CHARS, MAX_SCANNER_ISSUES
from app.scanner import baseline_scores, detect_language, scan_code, summarize_diff
from app.schemas import IssueCategory


def test_clean_code_produces_zero_findings() -> None:
    clean = (
        "def add_numbers(left: int, right: int) -> int:\n"
        '    """Return the sum of two integers."""\n'
        "    return left + right\n"
    )
    issues = scan_code(clean)
    assert issues == []
    scores = baseline_scores(issues)
    assert scores.overall == 100
    assert scores.security == 100


@pytest.mark.parametrize(
    ("sample", "expected_category"),
    [
        ('aws_key = "AKIA' + '1234567890ABCDEF"', IssueCategory.SECURITY),
        ('google_key = "AIza' + 'SyD-1234567890abcdefghijklmnopqrstu"', IssueCategory.SECURITY),
        ("-----BEGIN RSA " + "PRIVATE KEY-----", IssueCategory.SECURITY),
        ('password = "superSecretValue123"', IssueCategory.SECURITY),
        ('cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")', IssueCategory.SECURITY),
        ('cursor.execute("DELETE FROM users WHERE id = " + uid)', IssueCategory.SECURITY),
        ("result = eval(user_input)", IssueCategory.SECURITY),
        ("os.system(cmd)", IssueCategory.SECURITY),
        ("subprocess.run(cmd, shell=True)", IssueCategory.SECURITY),
        ("data = pickle.loads(raw_bytes)", IssueCategory.SECURITY),
        ("cfg = yaml.load(raw_yaml)", IssueCategory.SECURITY),
        ("digest = hashlib.md5(data).hexdigest()", IssueCategory.SECURITY),
        ("token = ''.join(random.choice('abc') for _ in range(8))", IssueCategory.SECURITY),
        ("requests.get(url, verify=False)", IssueCategory.SECURITY),
        ("el.innerHTML = userInput;", IssueCategory.SECURITY),
        ("app.run(debug=True)", IssueCategory.SECURITY),
        ("allow_origins=['*']", IssueCategory.SECURITY),
        ("except:\n    pass", IssueCategory.BUG),
        ("try { doWork(); } catch (err) {}", IssueCategory.BUG),
        ("# TODO: handle timeout", IssueCategory.MAINTAINABILITY),
        ("x = '" + ("a" * 130) + "'", IssueCategory.STYLE),
        ("                    deeply_nested_call()", IssueCategory.MAINTAINABILITY),
    ],
)
def test_scanner_rules_fire_on_positive_samples(
    sample: str, expected_category: IssueCategory
) -> None:
    issues = scan_code(sample)
    assert len(issues) >= 1
    assert any(issue.category == expected_category for issue in issues)


def test_yaml_safe_load_and_safeloader_do_not_fire() -> None:
    safe_yaml = "cfg = yaml.safe_load(raw)\ncfg2 = yaml.load(raw, Loader=yaml.SafeLoader)\n"
    assert scan_code(safe_yaml) == []


def test_comment_skipping_for_non_secret_rules() -> None:
    commented = (
        "# eval(user_input)\n// document.write(payload)\n# password = 'superSecretValue123'\n"
    )
    issues = scan_code(commented)
    assert len(issues) == 1
    assert issues[0].line == 3
    assert "Secret" in issues[0].title or "credential" in issues[0].title.lower()


def test_secret_redaction_never_echoes_full_secret() -> None:
    aws_secret = "AKIA" + "1234567890ABCDEF"
    google_secret = "AIza" + "SyD-1234567890abcdefghijklmnopqrstu"
    code = f'k1 = "{aws_secret}"\nk2 = "{google_secret}"\n'
    issues = scan_code(code)
    assert len(issues) == 2
    for issue in issues:
        assert aws_secret not in issue.explanation
        assert google_secret not in issue.explanation
        assert "[REDACTED]" in issue.explanation


def test_diff_mode_scans_only_added_lines_and_maps_new_line_numbers() -> None:
    diff = (
        "diff --git a/app.py b/app.py\n"
        "index 111..222 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -10,4 +10,5 @@ def handler(req):\n"
        "     x = 1\n"
        "-    eval(old_value)\n"
        "+    y = 2\n"
        "+    eval(req.body)\n"
        "     return y\n"
    )
    issues = scan_code(diff, mode="diff")
    assert len(issues) == 1
    # Line 10 is context (x=1), line 11 is "+ y = 2", line 12 is "+ eval(req.body)"
    assert issues[0].line == 12


def test_scanner_caps_issues_at_fifty() -> None:
    lines = [f"x_{i} = eval(inp_{i})" for i in range(70)]
    issues = scan_code("\n".join(lines))
    assert len(issues) == MAX_SCANNER_ISSUES
    assert issues[0].id == "SCN-001"
    assert issues[-1].id == f"SCN-{MAX_SCANNER_ISSUES:03d}"


def test_pathological_20k_input_scans_under_one_second() -> None:
    # Mix long strings, repeated tokens, and nested patterns near MAX_CODE_CHARS
    chunk = "password = 'abc' + " + ("a" * 80) + "  # " + ("?" * 40) + "\n"
    repetitions = MAX_CODE_CHARS // len(chunk)
    payload = (chunk * repetitions)[:MAX_CODE_CHARS]

    start = time.perf_counter()
    issues = scan_code(payload)
    elapsed = time.perf_counter() - start

    assert elapsed < 1.0
    assert len(issues) <= MAX_SCANNER_ISSUES


def test_baseline_scores_penalize_severe_findings() -> None:
    issues = scan_code("eval(x)\nos.system(y)\n")
    scores = baseline_scores(issues)
    assert scores.security < 50
    assert scores.overall <= 45


def test_detect_language_and_summarize_diff() -> None:
    assert detect_language("def foo():\n    return 1\n") == "python"
    assert detect_language("const fn = (x) => x + 1;") == "javascript"
    assert detect_language("x = 1", requested="rust") == "rust"

    diff = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,2 +1,2 @@\n-old\n+new\n+extra\n"
    files_changed, added, removed, names = summarize_diff(diff)
    assert files_changed == 1
    assert added == 2
    assert removed == 1
    assert names == ["a.py"]
