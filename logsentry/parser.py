"""Line parsers for authentication logs.

Two formats are supported and detected line by line:

``custom``
    2026-12-20 08:14:02 user=ahmed ip=192.168.1.24 result=SUCCESS

``sshd``
    Dec 20 08:14:02 web01 sshd[4021]: Failed password for invalid user admin
    from 192.168.1.66 port 51234 ssh2

Syslog timestamps carry no year, so the year is supplied by the caller.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterator

# ---------------------------------------------------------------------------
# The patterns validate rather than merely match. The easy version of this is
# \d+ everywhere, which accepts 2026-13-45 99:99:99 and 192.168.1.300 - lines
# that are corruption, not log entries. A parser that accepts them produces a
# summary nobody should trust, so every field is bounded.
# ---------------------------------------------------------------------------

_MONTH = r"(?:0[1-9]|1[0-2])"
_DAY = r"(?:0[1-9]|[12]\d|3[01])"
_HOUR = r"(?:[01]\d|2[0-3])"
_MIN_OR_SEC = r"[0-5]\d"
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4 = rf"{_OCTET}(?:\.{_OCTET}){{3}}"
_USER = r"[A-Za-z0-9_.\-]{1,32}"

CUSTOM_PATTERN = re.compile(
    rf"^(?P<timestamp>\d{{4}}-{_MONTH}-{_DAY}\s+{_HOUR}:{_MIN_OR_SEC}:{_MIN_OR_SEC})"
    rf"\s+user=(?P<user>{_USER})"
    rf"\s+ip=(?P<ip>{_IPV4})"
    rf"\s+result=(?P<result>SUCCESS|FAILED)$"
)

_SSHD_HEAD = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d)\s+"
    r"(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s+(?P<message>.+)$"
)

_SSHD_FAILED = re.compile(
    rf"^Failed password for (?:invalid user )?(?P<user>{_USER})"
    rf" from (?P<ip>{_IPV4}) port (?P<port>\d{{1,5}})"
)
_SSHD_ACCEPTED = re.compile(
    rf"^Accepted (?:password|publickey) for (?P<user>{_USER})"
    rf" from (?P<ip>{_IPV4}) port (?P<port>\d{{1,5}})"
)

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

FORMATS = ("auto", "custom", "sshd")


@dataclass(frozen=True)
class LogEntry:
    """One authentication event, parsed and validated."""

    line_no: int
    timestamp: datetime
    user: str
    ip: str
    result: str  # "SUCCESS" | "FAILED"
    source: str  # "custom" | "sshd"


def parse_custom(line: str, line_no: int) -> LogEntry | None:
    match = CUSTOM_PATTERN.match(line)
    if match is None:
        return None
    fields = match.groupdict()
    return LogEntry(
        line_no=line_no,
        timestamp=datetime.strptime(fields["timestamp"], "%Y-%m-%d %H:%M:%S"),
        user=fields["user"],
        ip=fields["ip"],
        result=fields["result"],
        source="custom",
    )


def parse_sshd(line: str, line_no: int, year: int) -> LogEntry | None:
    head = _SSHD_HEAD.match(line)
    if head is None:
        return None

    month = _MONTHS.get(head.group("month"))
    if month is None:
        return None

    message = head.group("message")
    failed = _SSHD_FAILED.match(message)
    accepted = _SSHD_ACCEPTED.match(message)
    match = failed or accepted
    if match is None:
        return None

    hour, minute, second = (int(part) for part in head.group("time").split(":"))
    try:
        timestamp = datetime(
            year, month, int(head.group("day")), hour, minute, second
        )
    except ValueError:
        return None

    return LogEntry(
        line_no=line_no,
        timestamp=timestamp,
        user=match.group("user"),
        ip=match.group("ip"),
        result="FAILED" if failed else "SUCCESS",
        source="sshd",
    )


def parse_line(line: str, line_no: int, fmt: str, year: int) -> LogEntry | None:
    """Parse one line with the requested format, or return None."""
    if fmt in ("auto", "custom"):
        entry = parse_custom(line, line_no)
        if entry is not None or fmt == "custom":
            return entry
    if fmt in ("auto", "sshd"):
        return parse_sshd(line, line_no, year)
    return None


def parse_lines(
    lines, fmt: str = "auto", year: int | None = None
) -> Iterator[tuple[int, str, LogEntry | None]]:
    """Yield (line_no, raw_line, entry_or_None) for every non-blank line."""
    if year is None:
        year = datetime.now().year

    for line_no, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line:
            continue
        yield line_no, line, parse_line(line, line_no, fmt, year)


def iter_entries(
    path: str, fmt: str = "auto", year: int | None = None
) -> Iterator[tuple[int, str, LogEntry | None]]:
    """Yield (line_no, raw_line, entry_or_None) for every non-blank line.

    The file is streamed, never loaded whole, so a multi-gigabyte log behaves
    the same as a small one.
    """
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        yield from parse_lines(handle, fmt, year)
