"""Tests for logsentry.parser: the two formats, and what must be rejected."""

from datetime import datetime

import pytest

from logsentry import parser

CUSTOM = "2026-12-20 08:14:02 user=ahmed ip=192.168.1.24 result=SUCCESS"
SSHD_FAIL = (
    "Dec 20 02:13:08 web01 sshd[9000]: Failed password for invalid user admin "
    "from 192.168.1.66 port 51000 ssh2"
)
SSHD_OK = (
    "Dec 20 02:19:41 web01 sshd[9050]: Accepted password for admin "
    "from 192.168.1.66 port 51234 ssh2"
)


def test_custom_line_parses():
    entry = parser.parse_custom(CUSTOM, 1)
    assert entry is not None
    assert entry.user == "ahmed"
    assert entry.ip == "192.168.1.24"
    assert entry.result == "SUCCESS"
    assert entry.timestamp == datetime(2026, 12, 20, 8, 14, 2)
    assert entry.source == "custom"
    assert entry.line_no == 1


def test_custom_failed_line_parses():
    entry = parser.parse_custom(
        "2026-12-20 08:14:02 user=ahmed ip=192.168.1.24 result=FAILED", 1
    )
    assert entry is not None
    assert entry.result == "FAILED"


@pytest.mark.parametrize(
    "line",
    [
        # impossible date and time
        "2026-13-45 99:99:99 user=nour ip=192.168.1.5 result=FAILED",
        # octet above 255
        "2026-12-20 06:02:44 user=omar ip=192.168.1.300 result=FAILED",
        # result outside the two values the log can carry
        "2026-12-20 05:31:02 user=mona ip=192.168.1.77 result=UNKNOWN",
        # trailing field: the line is not the shape it claims to be
        CUSTOM + " extra",
        # empty user
        "2026-12-20 06:44:19 user= ip=192.168.1.5 result=FAILED",
    ],
)
def test_custom_line_rejected(line):
    assert parser.parse_custom(line, 1) is None


def test_sshd_failed_line_parses():
    entry = parser.parse_sshd(SSHD_FAIL, 1, year=2026)
    assert entry is not None
    assert entry.user == "admin"
    assert entry.ip == "192.168.1.66"
    assert entry.result == "FAILED"
    assert entry.source == "sshd"
    assert entry.timestamp == datetime(2026, 12, 20, 2, 13, 8)


def test_sshd_accepted_line_parses():
    entry = parser.parse_sshd(SSHD_OK, 1, year=2026)
    assert entry is not None
    assert entry.result == "SUCCESS"


def test_sshd_impossible_date_rejected():
    line = "Feb 31 02:13:08 web01 sshd[9000]: Failed password for admin from 10.0.0.1 port 22 ssh2"
    assert parser.parse_sshd(line, 1, year=2026) is None


def test_auto_detects_each_line():
    entries = list(parser.parse_lines([CUSTOM, SSHD_FAIL], "auto", year=2026))
    assert [entry.source for _no, _raw, entry in entries] == ["custom", "sshd"]


def test_forced_format_ignores_the_other():
    entries = list(parser.parse_lines([CUSTOM, SSHD_FAIL], "custom", year=2026))
    assert entries[0][2] is not None
    assert entries[1][2] is None


def test_blank_lines_are_skipped():
    entries = list(parser.parse_lines(["", "   ", CUSTOM], "auto", year=2026))
    assert len(entries) == 1
    assert entries[0][0] == 3
