"""Tests for logsentry.parser."""

import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from logsentry import parser  # noqa: E402

CUSTOM = "2026-12-20 08:14:02 user=ahmed ip=192.168.1.24 result=SUCCESS"
SSHD_FAIL = (
    "Dec 20 02:13:08 web01 sshd[9000]: Failed password for invalid user admin "
    "from 192.168.1.66 port 51000 ssh2"
)
SSHD_OK = (
    "Dec 20 02:19:41 web01 sshd[9050]: Accepted password for admin "
    "from 192.168.1.66 port 51234 ssh2"
)


def write(text: str) -> str:
    handle = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False, encoding="utf-8")
    handle.write(text)
    handle.close()
    return handle.name


class TestCustomFormat(unittest.TestCase):
    def test_valid_line(self):
        entry = parser.parse_custom(CUSTOM, 1)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.user, "ahmed")
        self.assertEqual(entry.ip, "192.168.1.24")
        self.assertEqual(entry.result, "SUCCESS")
        self.assertEqual(entry.timestamp, datetime(2026, 12, 20, 8, 14, 2))
        self.assertEqual(entry.source, "custom")
        self.assertEqual(entry.line_no, 1)

    def test_impossible_date_rejected(self):
        bad = "2026-13-45 99:99:99 user=nour ip=192.168.1.5 result=FAILED"
        self.assertIsNone(parser.parse_custom(bad, 1))

    def test_octet_above_255_rejected(self):
        bad = "2026-12-20 06:02:44 user=omar ip=192.168.1.300 result=FAILED"
        self.assertIsNone(parser.parse_custom(bad, 1))

    def test_unknown_result_rejected(self):
        bad = "2026-12-20 05:31:02 user=mona ip=192.168.1.77 result=UNKNOWN"
        self.assertIsNone(parser.parse_custom(bad, 1))

    def test_trailing_field_rejected(self):
        self.assertIsNone(parser.parse_custom(CUSTOM + " extra", 1))

    def test_empty_user_rejected(self):
        self.assertIsNone(
            parser.parse_custom("2026-12-20 06:44:19 user= ip=192.168.1.5 result=FAILED", 1)
        )


class TestSshdFormat(unittest.TestCase):
    def test_failed_line(self):
        entry = parser.parse_sshd(SSHD_FAIL, 1, 2026)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.user, "admin")
        self.assertEqual(entry.ip, "192.168.1.66")
        self.assertEqual(entry.result, "FAILED")
        self.assertEqual(entry.timestamp, datetime(2026, 12, 20, 2, 13, 8))

    def test_accepted_line(self):
        entry = parser.parse_sshd(SSHD_OK, 1, 2026)
        self.assertEqual(entry.result, "SUCCESS")
        self.assertEqual(entry.user, "admin")

    def test_year_comes_from_argument(self):
        entry = parser.parse_sshd(SSHD_OK, 1, 2019)
        self.assertEqual(entry.timestamp.year, 2019)

    def test_non_auth_sshd_line_rejected(self):
        noise = "Dec 20 09:02:11 web01 sshd[4009]: Received disconnect from 192.168.1.7 port 40012:11: Bye Bye"
        self.assertIsNone(parser.parse_sshd(noise, 1, 2026))

    def test_bad_day_rejected(self):
        bad = "Feb 31 02:13:08 web01 sshd[9000]: Failed password for admin from 192.168.1.66 port 51000 ssh2"
        self.assertIsNone(parser.parse_sshd(bad, 1, 2026))

    def test_bad_octet_rejected(self):
        bad = "Dec 20 02:13:08 web01 sshd[9000]: Failed password for admin from 10.0.0.300 port 51000 ssh2"
        self.assertIsNone(parser.parse_sshd(bad, 1, 2026))


class TestAutoDetect(unittest.TestCase):
    def test_auto_handles_both_formats(self):
        path = write(f"{CUSTOM}\n{SSHD_FAIL}\n")
        results = list(parser.iter_entries(path, fmt="auto", year=2026))
        self.assertEqual(len(results), 2)
        self.assertEqual({entry.source for _, _, entry in results}, {"custom", "sshd"})

    def test_forced_format_ignores_other_lines(self):
        path = write(f"{CUSTOM}\n{SSHD_FAIL}\n")
        results = list(parser.iter_entries(path, fmt="custom", year=2026))
        self.assertEqual(len(results), 2)
        self.assertIsNone(results[1][2])

    def test_blank_lines_skipped(self):
        path = write(f"{CUSTOM}\n\n\n{SSHD_FAIL}\n")
        results = list(parser.iter_entries(path, fmt="auto", year=2026))
        self.assertEqual(len(results), 2)

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            list(parser.iter_entries("/tmp/logsentry-no-such-file.log"))


if __name__ == "__main__":
    unittest.main()
