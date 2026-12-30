"""Tests for the text, JSON and HTML reports."""

import json
from datetime import datetime, timedelta

import pytest

from logsentry.analysis import Analyzer
from logsentry.parser import parse_lines
from logsentry.report import render_html, render_json, render_text

DAY = datetime(2026, 12, 21, 9, 0, 0)


def build(lines):
    analyzer = Analyzer()
    for line_no, raw, entry in parse_lines(lines, "custom", year=2026):
        analyzer.add_line(line_no, raw, entry)
    return analyzer, analyzer.detect()


def log_line(seconds: int, user: str, ip: str, result: str = "FAILED") -> str:
    moment = DAY + timedelta(seconds=seconds)
    return f"{moment:%Y-%m-%d %H:%M:%S} user={user} ip={ip} result={result}"


@pytest.fixture
def report():
    lines = [log_line(10 * i, "admin", "203.0.113.5") for i in range(6)]
    lines.append(log_line(70, "sara", "198.51.100.7"))
    analyzer, findings = build(lines)
    return analyzer, findings


def test_text_report_names_the_rule_and_the_finding(report):
    analyzer, findings = report
    text = render_text(analyzer, findings, 5, False, "sample.log")

    assert "window 2 min / threshold 5" in text
    assert "203.0.113.5" in text
    assert "Burst from one source" in text
    assert "sources by failed logins" in text


def test_text_report_says_nothing_flagged_when_clean():
    analyzer, findings = build([log_line(0, "sara", "198.51.100.7")])
    text = render_text(analyzer, findings, 5, False, "sample.log")

    assert "none above the configured threshold" in text


def test_json_report_has_the_rule_and_the_findings(report):
    analyzer, findings = report
    payload = json.loads(render_json(analyzer, findings, 5, False, "sample.log"))

    assert payload["rule"]["window_minutes"] == 2
    assert payload["rule"]["threshold"] == 5
    assert payload["summary"]["failed"] == 7
    assert payload["findings"][0]["ip"] == "203.0.113.5"


def test_html_report_is_a_whole_document(report):
    analyzer, findings = report
    page = render_html(analyzer, findings, 5, False, "sample.log")

    assert page.startswith("<!doctype html>")
    assert page.rstrip().endswith("</html>")
    assert "<svg" in page
    assert "203.0.113.5" in page


def test_html_report_escapes_untrusted_content(report):
    """The file name is untrusted input; it must never become markup."""
    analyzer, findings = report
    page = render_html(analyzer, findings, 5, False, '<img src=x onerror="alert(1)">')

    assert "<img src=x" not in page
    assert "&lt;img src=x" in page


def test_usernames_cannot_smuggle_markup_into_a_report():
    """The parser refuses the characters before the report ever sees them."""
    hostile = log_line(0, "<script>alert(1)</script>", "203.0.113.5")
    analyzer, findings = build([hostile] * 6)

    assert analyzer.parsed == 0
    assert findings == []


def test_html_report_is_self_contained(report):
    analyzer, findings = report
    page = render_html(analyzer, findings, 5, False, "sample.log")

    assert "<link" not in page
    assert "http://" not in page
    assert "https://" not in page
    assert "<script" not in page
