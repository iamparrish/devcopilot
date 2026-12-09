"""Static CI/CD CLI gate for DevCopilot: `python -m app.cli FILE...`."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from app.config import MAX_CODE_CHARS
from app.scanner import baseline_scores, scan_code
from app.schemas import EngineType, Issue, VerdictLabel
from app.verdict import compute_ship_verdict

_BINARY_SAMPLE_BYTES = 4096


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="Run DevCopilot deterministic static scanner as a CI ship gate.",
    )
    parser.add_argument(
        "files",
        nargs="+",
        help="One or more source or diff files to scan.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        dest="output_format",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("blocked", "needs_fixes"),
        default="blocked",
        dest="fail_on",
        help="Verdict threshold that triggers exit code 1 (default: blocked).",
    )
    return parser


def _read_text_file(path: Path) -> tuple[str | None, str | None]:
    """Read a source file safely, returning (content, skip_reason)."""
    raw_bytes = path.read_bytes()
    if b"\x00" in raw_bytes[:_BINARY_SAMPLE_BYTES]:
        return None, f"Skipped binary file: {path}"
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None, f"Skipped non-UTF-8 binary file: {path}"
    if len(text) > MAX_CODE_CHARS:
        return (
            None,
            f"Skipped oversized file ({len(text)} chars > {MAX_CODE_CHARS} limit): {path}",
        )
    return text, None


def _format_text(
    scanned_files: list[str],
    skipped: list[str],
    issues: list[Issue],
    verdict_label: VerdictLabel,
    verdict_reason: str,
) -> str:
    lines = [
        f"DevCopilot Static Pattern Scan (no AI) — scanned {len(scanned_files)} file(s)",
        f"Verdict: {verdict_label.value.upper()} — {verdict_reason}",
    ]
    for note in skipped:
        lines.append(f"[SKIP] {note}")
    if not issues:
        lines.append("No issues found.")
        return "\n".join(lines)
    lines.append(f"Findings ({len(issues)}):")
    for issue in issues:
        loc = f"L{issue.line}" if issue.line else "L?"
        lines.append(
            f"  [{issue.severity.value.upper()}] {issue.id} ({issue.category.value}, {loc}): "
            f"{issue.title}"
        )
        lines.append(f"    Fix: {issue.suggested_fix}")
    return "\n".join(lines)


def _format_markdown(
    scanned_files: list[str],
    skipped: list[str],
    issues: list[Issue],
    verdict_label: VerdictLabel,
    verdict_reason: str,
) -> str:
    lines = [
        "# DevCopilot Static Pattern Scan Report (no AI)",
        "",
        f"- **Files scanned:** {len(scanned_files)}",
        f"- **Ship verdict:** `{verdict_label.value}` — {verdict_reason}",
        "",
    ]
    if skipped:
        lines.append("## Skipped Files")
        for note in skipped:
            lines.append(f"- {note}")
        lines.append("")
    lines.append(f"## Findings ({len(issues)})")
    if not issues:
        lines.append("No issues found.")
        return "\n".join(lines)
    lines.extend(
        [
            "| Severity | Category | Line | Title | Suggested Fix |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for issue in issues:
        loc = str(issue.line) if issue.line else "-"
        lines.append(
            f"| {issue.severity.value} | {issue.category.value} | {loc} | "
            f"{issue.title} | {issue.suggested_fix} |"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning exit code 0 (pass), 1 (gate failed), or 2 (usage error)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    paths = [Path(raw) for raw in args.files]
    for path in paths:
        if not path.exists() or not path.is_file():
            print(f"Error: file not found: {path}", file=sys.stderr)
            return 2

    all_issues: list[Issue] = []
    scanned_files: list[str] = []
    skipped: list[str] = []

    for path in paths:
        text, skip_reason = _read_text_file(path)
        if skip_reason is not None or text is None:
            skipped.append(skip_reason or f"Skipped: {path}")
            print(skip_reason, file=sys.stderr)
            continue

        scanned_files.append(str(path))
        mode = "diff" if path.suffix.lower() in {".diff", ".patch"} else "review"
        file_issues = scan_code(text, mode=mode)
        for item in file_issues:
            all_issues.append(item.model_copy(update={"title": f"[{path.name}] {item.title}"}))

    renumbered = [
        issue.model_copy(update={"id": f"SCN-{idx:03d}"})
        for idx, issue in enumerate(all_issues, start=1)
    ]
    verdict = compute_ship_verdict(renumbered, engine=EngineType.HYBRID)
    scores = baseline_scores(renumbered)

    if args.output_format == "json":
        payload = {
            "files": scanned_files,
            "skipped": skipped,
            "ship_verdict": verdict.model_dump(mode="json"),
            "scores": scores.model_dump(mode="json"),
            "issues": [issue.model_dump(mode="json") for issue in renumbered],
        }
        print(json.dumps(payload, indent=2))
    elif args.output_format == "markdown":
        print(_format_markdown(scanned_files, skipped, renumbered, verdict.label, verdict.reason))
    else:
        print(_format_text(scanned_files, skipped, renumbered, verdict.label, verdict.reason))

    if verdict.label == VerdictLabel.BLOCKED:
        return 1
    if args.fail_on == "needs_fixes" and verdict.label == VerdictLabel.NEEDS_FIXES:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
