"""Tests for the week 2 rule: repeated failed logins, per source and per account.

Every test builds its log by hand, so the case it describes is the only thing in
the file. The last two tests run the same rules over the shipped sample log.
"""

from datetime import datetime, timedelta

import pytest

from logsentry import analysis
from logsentry.analysis import Analyzer
from logsentry.parser import parse_lines

DAY = datetime(2026, 12, 21, 9, 0, 0)


def analyse(lines, window_minutes=2, threshold=5):
    """Feed hand-written log lines through the analyzer and return the findings."""
    analyzer = Analyzer(
        window=timedelta(minutes=window_minutes),
        threshold=threshold,
    )
    for line_no, raw, entry in parse_lines(lines, "custom", year=2026):
        analyzer.add_line(line_no, raw, entry)
    return analyzer, analyzer.detect()


def line(moment: datetime, user: str, ip: str, result: str = "FAILED") -> str:
    return f"{moment:%Y-%m-%d %H:%M:%S} user={user} ip={ip} result={result}"


def bursts(findings):
    return [finding for finding in findings if finding.kind == "brute_force"]


def account_findings(findings):
    return [f for f in findings if f.kind == "account_brute_force"]


def sprays(findings):
    return [finding for finding in findings if finding.kind == "password_spray"]


# -- the case that must be flagged -------------------------------------------


def test_burst_of_five_inside_two_minutes_is_flagged():
    lines = [line(DAY + timedelta(seconds=20 * i), "admin", "203.0.113.5") for i in range(5)]
    _analyzer, findings = analyse(lines)

    assert len(bursts(findings)) == 1
    finding = bursts(findings)[0]
    assert finding.ip == "203.0.113.5"
    assert finding.count == 5
    assert finding.severity == "medium"


def test_burst_of_ten_is_high_severity():
    lines = [line(DAY + timedelta(seconds=10 * i), "admin", "203.0.113.5") for i in range(10)]
    _analyzer, findings = analyse(lines)

    assert bursts(findings)[0].severity == "high"


# -- the cases that must not be flagged --------------------------------------


def test_five_failures_spread_over_an_hour_are_not_flagged():
    """The acceptance case from the brief: same count, far apart in time."""
    lines = [
        line(DAY + timedelta(minutes=15 * i), "sara", "198.51.100.42") for i in range(5)
    ]
    _analyzer, findings = analyse(lines)

    assert findings == []


def test_four_failures_inside_the_window_are_not_flagged():
    lines = [line(DAY + timedelta(seconds=10 * i), "admin", "203.0.113.5") for i in range(4)]
    _analyzer, findings = analyse(lines)

    assert findings == []


def test_successes_alone_are_not_flagged():
    lines = [
        line(DAY + timedelta(seconds=5 * i), "admin", "203.0.113.5", "SUCCESS")
        for i in range(10)
    ]
    _analyzer, findings = analyse(lines)

    assert findings == []


def test_scattered_failures_from_one_source_are_not_flagged():
    """Five failures from one source, but never five inside the window."""
    times = [0, 30, 60, 90, 300, 330, 360, 390, 720]
    lines = [line(DAY + timedelta(seconds=s), "admin", "203.0.113.5") for s in times]
    _analyzer, findings = analyse(lines)

    assert bursts(findings) == []


# -- the window itself -------------------------------------------------------


def test_window_boundary_counts_a_gap_of_exactly_the_window():
    times = [0, 30, 60, 90, 120]
    lines = [line(DAY + timedelta(seconds=s), "admin", "203.0.113.5") for s in times]
    _analyzer, findings = analyse(lines)

    assert len(bursts(findings)) == 1
    assert bursts(findings)[0].count == 5


def test_one_second_past_the_window_breaks_the_burst():
    times = [0, 30, 60, 90, 121]
    lines = [line(DAY + timedelta(seconds=s), "admin", "203.0.113.5") for s in times]
    _analyzer, findings = analyse(lines)

    assert bursts(findings) == []


def test_wider_window_flags_what_the_default_does_not():
    times = [0, 60, 120, 180, 240]
    lines = [line(DAY + timedelta(seconds=s), "admin", "203.0.113.5") for s in times]

    assert bursts(analyse(lines)[1]) == []
    assert len(bursts(analyse(lines, window_minutes=5)[1])) == 1


def test_lower_threshold_flags_fewer_failures():
    lines = [line(DAY + timedelta(seconds=10 * i), "admin", "203.0.113.5") for i in range(3)]

    assert analyse(lines)[1] == []
    assert len(bursts(analyse(lines, threshold=3)[1])) == 1


# -- per account -------------------------------------------------------------


def test_account_guessed_from_two_sources_is_flagged():
    """Neither source crosses the rule on its own; the account does."""
    lines = []
    for i in range(3):
        lines.append(line(DAY + timedelta(seconds=20 * i), "backup", "198.51.100.9"))
        lines.append(line(DAY + timedelta(seconds=20 * i + 8), "backup", "198.51.100.10"))
    _analyzer, findings = analyse(lines)

    assert bursts(findings) == []
    accounts = account_findings(findings)
    assert len(accounts) == 1
    assert accounts[0].user == "backup"
    assert accounts[0].count == 6
    assert accounts[0].sources == 2


def test_single_source_account_burst_is_reported_once():
    """One source hammering one account is a burst, not a burst plus a copy."""
    lines = [line(DAY + timedelta(seconds=10 * i), "admin", "203.0.113.5") for i in range(6)]
    _analyzer, findings = analyse(lines)

    assert len(bursts(findings)) == 1
    assert account_findings(findings) == []


def test_account_failures_spread_over_an_hour_are_not_flagged():
    lines = [
        line(DAY + timedelta(minutes=12 * i), "sara", f"198.51.100.{20 + i}")
        for i in range(5)
    ]
    _analyzer, findings = analyse(lines)

    assert findings == []


# -- password spraying -------------------------------------------------------


def test_spray_of_many_accounts_from_one_source_is_flagged():
    names = ["nour", "youssef", "salma", "khaled", "mona", "hoda"]
    lines = [line(DAY + timedelta(seconds=12 * i), name, "192.0.2.200") for i, name in enumerate(names)]
    _analyzer, findings = analyse(lines)

    spray = sprays(findings)
    assert len(spray) == 1
    assert spray[0].ip == "192.0.2.200"
    assert spray[0].count == len(names)


def test_repeated_attempts_on_one_account_are_not_spraying():
    lines = [line(DAY + timedelta(seconds=10 * i), "admin", "192.0.2.200") for i in range(6)]
    _analyzer, findings = analyse(lines)

    assert sprays(findings) == []


def test_spray_outside_the_window_is_not_flagged():
    names = ["nour", "youssef", "salma", "khaled", "mona", "hoda"]
    lines = [line(DAY + timedelta(minutes=10 * i), name, "192.0.2.200") for i, name in enumerate(names)]
    _analyzer, findings = analyse(lines)

    assert sprays(findings) == []


# -- compromise --------------------------------------------------------------


def test_success_after_failures_is_flagged():
    lines = [line(DAY + timedelta(seconds=10 * i), "admin", "203.0.113.5") for i in range(5)]
    lines.append(line(DAY + timedelta(seconds=80), "admin", "203.0.113.5", "SUCCESS"))
    _analyzer, findings = analyse(lines)

    kinds = {finding.kind for finding in findings}
    assert "success_after_failures" in kinds


def test_success_long_after_the_failures_is_not_a_compromise():
    lines = [line(DAY + timedelta(seconds=10 * i), "admin", "203.0.113.5") for i in range(5)]
    lines.append(line(DAY + timedelta(minutes=40), "admin", "203.0.113.5", "SUCCESS"))
    _analyzer, findings = analyse(lines)

    assert "success_after_failures" not in {finding.kind for finding in findings}


# -- the settings live in one place ------------------------------------------


def test_settings_are_module_level_and_used_as_defaults():
    assert analysis.WINDOW_MINUTES == 2
    assert analysis.FAILURE_THRESHOLD == 5
    assert analysis.DEFAULT_WINDOW_MINUTES == analysis.WINDOW_MINUTES
    assert analysis.DEFAULT_THRESHOLD == analysis.FAILURE_THRESHOLD

    analyzer = Analyzer()
    assert analyzer.window == timedelta(minutes=analysis.WINDOW_MINUTES)
    assert analyzer.threshold == analysis.FAILURE_THRESHOLD
    assert analyzer.spray_accounts == analysis.SPRAY_MIN_ACCOUNTS


# -- the shipped sample log --------------------------------------------------


@pytest.fixture(scope="module")
def sample():
    path = analysis.__file__.rsplit("/logsentry/", 1)[0] + "/sample_auth.log"
    analyzer = Analyzer()
    for line_no, raw, entry in parse_lines(open(path, encoding="utf-8"), "auto", year=2026):
        analyzer.add_line(line_no, raw, entry)
    return analyzer.detect()


def test_sample_flags_the_planted_burst(sample):
    assert "203.0.113.77" in {finding.ip for finding in bursts(sample)}


def test_sample_does_not_flag_the_spread_out_source(sample):
    """198.51.100.42 fails five times over an hour: present, never flagged."""
    assert "198.51.100.42" not in {finding.ip for finding in sample}


def test_sample_flags_the_distributed_account(sample):
    accounts = {finding.user for finding in account_findings(sample)}
    assert "backup" in accounts


def test_sample_flags_the_spray(sample):
    assert "192.0.2.200" in {finding.ip for finding in sprays(sample)}
