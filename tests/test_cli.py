"""Tests for the static CI/CD CLI entrypoint."""

from __future__ import annotations

import json
from pathlib import Path

from app.cli import main
from app.config import MAX_CODE_CHARS


def test_cli_clean_file_exits_zero(tmp_path: Path, capsys) -> None:
    clean_file = tmp_path / "clean.py"
    clean_file.write_text(
        "def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8"
    )

    code = main([str(clean_file)])
    captured = capsys.readouterr()
    assert code == 0
    assert "READY" in captured.out


def test_cli_vulnerable_file_exits_one_and_json_parses(tmp_path: Path, capsys) -> None:
    bad_file = tmp_path / "bad.py"
    bad_file.write_text("eval(user_input)\n", encoding="utf-8")

    code = main([str(bad_file), "--format", "json"])
    captured = capsys.readouterr()
    assert code == 1
    data = json.loads(captured.out)
    assert data["ship_verdict"]["label"] == "blocked"
    assert len(data["issues"]) == 1


def test_cli_fail_on_needs_fixes_behavior(tmp_path: Path, capsys) -> None:
    high_file = tmp_path / "high.py"
    high_file.write_text("import pickle\npickle.loads(raw)\n", encoding="utf-8")

    assert main([str(high_file), "--fail-on", "blocked"]) == 0
    assert main([str(high_file), "--fail-on", "needs_fixes"]) == 1
    assert main([str(high_file), "--format", "markdown"]) == 0
    out = capsys.readouterr().out
    assert "# DevCopilot Static Pattern Scan Report (no AI)" in out


def test_cli_missing_file_exits_two(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.py"
    assert main([str(missing)]) == 2


def test_cli_skips_binary_and_oversized_files(tmp_path: Path, capsys) -> None:
    bin_file = tmp_path / "data.bin"
    bin_file.write_bytes(b"\x00\x01\x02\x03")
    big_file = tmp_path / "huge.py"
    big_file.write_text("x = 1\n" * (MAX_CODE_CHARS // 5), encoding="utf-8")

    code = main([str(bin_file), str(big_file)])
    err = capsys.readouterr().err
    assert code == 0
    assert "Skipped binary file" in err
    assert "Skipped oversized file" in err
