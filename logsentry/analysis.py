"""Streaming aggregation and simple detection over parsed log entries.

Memory stays bounded by the number of distinct sources and accounts plus the
failures seen, not by the size of the file: entries are folded into counters as
they are read and never kept as a list.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .parser import LogEntry

DEFAULT_WINDOW_MINUTES = 5
DEFAULT_THRESHOLD = 5
MAX_MALFORMED_KEPT = 500


@dataclass(frozen=True)
class Finding:
    """A pattern in the log worth an analyst's attention."""

    kind: str
    severity: str
    ip: str
    user: str | None
    count: int
    first_seen: datetime
    last_seen: datetime
    detail: str


@dataclass
class Analyzer:
    window: timedelta = timedelta(minutes=DEFAULT_WINDOW_MINUTES)
    threshold: int = DEFAULT_THRESHOLD

    total_lines: int = 0
    parsed: int = 0
    successes: int = 0
    failures: int = 0

    first_event: datetime | None = None
    last_event: datetime | None = None

    by_source: Counter = field(default_factory=Counter)
    failures_by_ip: Counter = field(default_factory=Counter)
    failures_by_user: Counter = field(default_factory=Counter)
    successes_by_ip: Counter = field(default_factory=Counter)
    users: set = field(default_factory=set)
    ips: set = field(default_factory=set)
    malformed: list = field(default_factory=list)
    _malformed_total: int = 0

    _failure_times: dict = field(default_factory=lambda: defaultdict(list))
    _users_by_ip_failed: dict = field(default_factory=lambda: defaultdict(Counter))
    _first_success: dict = field(default_factory=dict)

    # -- ingestion ---------------------------------------------------------

    def add_line(self, line_no: int, raw: str, entry: LogEntry | None) -> None:
        self.total_lines += 1

        if entry is None:
            self._malformed_total += 1
            if len(self.malformed) < MAX_MALFORMED_KEPT:
                self.malformed.append((line_no, raw))
            return

        self.parsed += 1
        self.by_source[entry.source] += 1
        self.users.add(entry.user)
        self.ips.add(entry.ip)

        if self.first_event is None or entry.timestamp < self.first_event:
            self.first_event = entry.timestamp
        if self.last_event is None or entry.timestamp > self.last_event:
            self.last_event = entry.timestamp

        if entry.result == "SUCCESS":
            self.successes += 1
            self.successes_by_ip[entry.ip] += 1
            self._first_success.setdefault(entry.ip, entry.timestamp)
        else:
            self.failures += 1
            self.failures_by_ip[entry.ip] += 1
            self.failures_by_user[entry.user] += 1
            self._failure_times[entry.ip].append(entry.timestamp)
            self._users_by_ip_failed[entry.ip][entry.user] += 1

    @property
    def malformed_total(self) -> int:
        return self._malformed_total

    # -- reporting ---------------------------------------------------------

    @property
    def success_rate(self) -> float:
        if not self.parsed:
            return 0.0
        return round(self.successes / self.parsed * 100, 1)

    def summary(self, top: int = 5) -> dict:
        return {
            "total_lines": self.total_lines,
            "parsed": self.parsed,
            "successful": self.successes,
            "failed": self.failures,
            "success_rate": self.success_rate,
            "malformed": self.malformed_total,
            "first_event": self.first_event.isoformat(sep=" ") if self.first_event else None,
            "last_event": self.last_event.isoformat(sep=" ") if self.last_event else None,
            "unique_users": len(self.users),
            "unique_ips": len(self.ips),
            "by_source": dict(self.by_source),
            "top_failed_ips": self.failures_by_ip.most_common(top),
            "top_failed_users": self.failures_by_user.most_common(top),
        }

    # -- detection ---------------------------------------------------------

    def detect(self) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._detect_bursts())
        findings.extend(self._detect_compromise())
        findings.sort(key=lambda f: (-f.count, f.first_seen))
        return findings

    def _detect_bursts(self) -> list[Finding]:
        """Most failures from one source inside any window of `window`."""
        findings = []
        for ip, times in self._failure_times.items():
            if len(times) < self.threshold:
                continue
            times = sorted(times)
            best_count, best_start, best_end = 0, 0, 0
            start = 0
            for end, moment in enumerate(times):
                while moment - times[start] > self.window:
                    start += 1
                if end - start + 1 > best_count:
                    best_count = end - start + 1
                    best_start, best_end = start, end
            if best_count < self.threshold:
                continue

            window_start = times[best_start]
            window_end = times[best_end]
            targets = self._users_by_ip_failed.get(ip, Counter())
            top_targets = ", ".join(
                f"{name} ({count})" for name, count in targets.most_common(3)
            )
            findings.append(
                Finding(
                    kind="brute_force",
                    severity="high" if best_count >= self.threshold * 2 else "medium",
                    ip=ip,
                    user=None,
                    count=best_count,
                    first_seen=window_start,
                    last_seen=window_end,
                    detail=(
                        f"{best_count} failed logins from {ip} within "
                        f"{int(self.window.total_seconds() // 60)} minutes"
                        + (f", mostly against {top_targets}" if top_targets else "")
                    ),
                )
            )
        return findings

    def _detect_compromise(self) -> list[Finding]:
        """A source that failed repeatedly and then authenticated successfully.

        The failures must sit inside the window immediately before the success.
        Cumulative failures over a whole day are background noise, not a
        compromise: an ordinary workstation mistypes a password all day.
        """
        findings = []
        for ip, first_success in self._first_success.items():
            cutoff = first_success - self.window
            prior = [
                t
                for t in self._failure_times.get(ip, [])
                if cutoff <= t <= first_success
            ]
            if len(prior) < self.threshold:
                continue
            findings.append(
                Finding(
                    kind="success_after_failures",
                    severity="high",
                    ip=ip,
                    user=None,
                    count=len(prior),
                    first_seen=min(prior),
                    last_seen=first_success,
                    detail=(
                        f"{len(prior)} failed logins from {ip} in the "
                        f"{int(self.window.total_seconds() // 60)} minutes before a "
                        f"successful login at {first_success.isoformat(sep=' ')}"
                    ),
                )
            )
        return findings
