"""Tests for the command line: exit codes, output modes and the report file."""

import json
import tempfile
from pathlib import Path

import pytest

from logsentry.cli import main

BURST = "\n".join(
    f"2026-12-21 09:00:{10 * i:02d} user=admin ip=203.0.113.5 result=FAILED" for i in range(6)
)
CLEAN = "2026-12-21 09:00:00 user=sara ip=198.51.100.7 result=SUCCESS\n"


def write(text: str) -> str:
    handle = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False, encoding="utf-8")
    handle.write(text)
    handle.close()
    return handle.name


def test_clean_log_exits_zero(capsys):
    assert main([write(CLEAN)]) == 0
    assert "none above the configured threshold" in capsys.readouterr().out


def test_fail_on_findings_exits_two(capsys):
    assert main([write(BURST), "--fail-on-findings"]) == 2
    assert "Burst from one source" in capsys.readouterr().out


def test_missing_file_exits_one(capsys):
    assert main(["/nonexistent/file.log"]) == 1
    assert "no such file" in capsys.readouterr().err


def test_invalid_window_exits_two(capsys):
    assert main([write(CLEAN), "--window", "0"]) == 2
    assert "window" in capsys.readouterr().err


def test_json_output_parses(capsys):
    assert main([write(BURST), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"][0]["ip"] == "203.0.113.5"


def test_threshold_flag_changes_the_result(capsys):
    path = write(BURST)
    main([path, "--threshold", "10"])
    assert "none above the configured threshold" in capsys.readouterr().out


def test_html_report_is_written(tmp_path, capsys):
    target = tmp_path / "report.html"
    assert main([write(BURST), "--html", str(target)]) == 0
    assert target.is_file()
    assert "203.0.113.5" in target.read_text(encoding="utf-8")
    assert "html report written" in capsys.readouterr().out


def test_version_exits_zero(capsys):
    with pytest.raises(SystemExit) as caught:
        main(["--version"])
    assert caught.value.code == 0
    assert "logsentry" in capsys.readouterr().out
